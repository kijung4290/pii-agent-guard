// 비파괴적 에이전트 설정 병합(Herdr·Orca·Paseo 기존 훅 보존), PATH Shim 생성, 진단(doctor), 완전 제거(uninstall).
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { PACKAGE_ROOT, getPaths, isAsciiPath } from './paths.mjs';
import { getSelfInvoke, isStandaloneExe, readAssetText } from './runtime.mjs';
import { ensureLocalCA } from './cert.mjs';
import {
  DEFAULT_INSTALL_PROFILE,
  VALID_AGENTS,
  VALID_DOCK_APPS,
  VALID_IDES,
  loadPolicy,
  normalizeInstallProfile,
  savePolicy,
} from './policy.mjs';

export const HOOK_MARKER = 'pii-agent-guard';
export const NO_PROXY_VALUE = 'localhost,127.0.0.1,::1,*.local';
export const PROXY_ENV_KEYS = [
  'HTTPS_PROXY',
  'HTTP_PROXY',
  'NO_PROXY',
  'NODE_EXTRA_CA_CERTS',
  'SSL_CERT_FILE',
  'CODEX_CA_CERTIFICATE',
];

function ensureDir(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
}

function readJsonSafe(filePath, fallback = {}) {
  if (!fs.existsSync(filePath)) return fallback;
  const raw = fs.readFileSync(filePath, 'utf8').trim();
  return raw ? JSON.parse(raw) : fallback;
}

function backupFile(filePath, backupDir) {
  if (!fs.existsSync(filePath)) return null;
  fs.mkdirSync(backupDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const name = path.basename(filePath);
  const dest = path.join(backupDir, `${name}.${stamp}.bak`);
  fs.copyFileSync(filePath, dest);
  return dest;
}

function ensureAsciiEntry(paths) {
  fs.mkdirSync(paths.shimsDir, { recursive: true });
  const entryFile = path.join(paths.shimsDir, 'pii-guard-entry.mjs');
  const realCli = path.join(PACKAGE_ROOT, 'bin', 'pii-guard.mjs');
  // 비ASCII 경로를 안전하게 유니코드 이스케이프로 직렬화해 Windows CMD/PowerShell 5.1 인코딩 깨짐을 원천 차단
  const escaped = JSON.stringify(realCli).replace(/[\u0080-\uFFFF]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
  const code = `import { pathToFileURL } from 'node:url';\nawait import(pathToFileURL(${escaped}).href);\n`;
  fs.writeFileSync(entryFile, code, 'utf8');
  return entryFile;
}

function formatSelfCommand(paths, extraArgs = []) {
  if (isStandaloneExe()) {
    return [`"${process.execPath}"`, ...extraArgs].join(' ');
  }
  const entryPath = ensureAsciiEntry(paths);
  return [`"${process.execPath}"`, `"${entryPath}"`, ...extraArgs].join(' ');
}

function hookCommandFor(agent, paths) {
  return formatSelfCommand(paths, ['hook', '--agent', agent]);
}

function isOurHookEntry(entry) {
  if (!entry || typeof entry !== 'object') return false;
  const match = (s) => typeof s === 'string' && (
    s.includes('pii-guard.mjs')
    || s.includes('pii-guard-entry.mjs')
    || s.includes('pii-guard.exe')
  );
  if (match(entry.command)) return true;
  if (Array.isArray(entry.hooks)) {
    return entry.hooks.some((h) => match(h?.command));
  }
  return false;
}

/**
 * 기존 배열의 훅(예: Herdr 상태 감지 훅)을 보존하면서 우리 항목만 제거한 뒤 맨 앞에 삽입한다.
 */
function upsertHookGroup(list, newEntry) {
  const existing = Array.isArray(list) ? list.filter((e) => !isOurHookEntry(e)) : [];
  return [newEntry, ...existing];
}

function removeOurHooks(list) {
  if (!Array.isArray(list)) return [];
  return list.filter((e) => !isOurHookEntry(e));
}

export function installClaudeConfig(paths, proxyUrl, ca) {
  const data = readJsonSafe(paths.claudeSettings, {});
  const backup = backupFile(paths.claudeSettings, paths.backupDir);

  if (!data.hooks || typeof data.hooks !== 'object') data.hooks = {};
  const cmd = hookCommandFor('claude', paths);

  data.hooks.UserPromptSubmit = upsertHookGroup(data.hooks.UserPromptSubmit, {
    hooks: [{ type: 'command', command: cmd, timeout: 15 }],
  });
  data.hooks.PreToolUse = upsertHookGroup(data.hooks.PreToolUse, {
    matcher: 'Read|Grep|Bash',
    hooks: [{ type: 'command', command: cmd, timeout: 15 }],
  });

  if (!data.env || typeof data.env !== 'object') data.env = {};
  data.env.HTTPS_PROXY = proxyUrl;
  data.env.HTTP_PROXY = proxyUrl;
  data.env.NO_PROXY = NO_PROXY_VALUE;
  data.env.NODE_EXTRA_CA_CERTS = ca.caCertFile;
  data.env.SSL_CERT_FILE = ca.caBundleFile;
  data.env.CODEX_CA_CERTIFICATE = ca.caBundleFile;

  ensureDir(paths.claudeSettings);
  fs.writeFileSync(paths.claudeSettings, JSON.stringify(data, null, 2), 'utf8');
  return { file: paths.claudeSettings, backup };
}

export function uninstallClaudeConfig(paths) {
  if (!fs.existsSync(paths.claudeSettings)) return false;
  const data = readJsonSafe(paths.claudeSettings, {});
  backupFile(paths.claudeSettings, paths.backupDir);

  if (data.hooks && typeof data.hooks === 'object') {
    for (const ev of ['UserPromptSubmit', 'PreToolUse']) {
      if (Array.isArray(data.hooks[ev])) {
        const cleaned = removeOurHooks(data.hooks[ev]);
        if (cleaned.length) data.hooks[ev] = cleaned;
        else delete data.hooks[ev];
      }
    }
    if (!Object.keys(data.hooks).length) delete data.hooks;
  }

  if (data.env && typeof data.env === 'object') {
    const policy = loadPolicy();
    const guardProxy = `http://127.0.0.1:${policy.prefs?.proxyPort || 18765}`;
    const snap = readEnvSnapshot(paths);
    const appliedProxy = snap?.applied?.HTTPS_PROXY || guardProxy;
    for (const key of PROXY_ENV_KEYS) {
      const val = String(data.env[key] || '');
      const isOurs = val === guardProxy
        || val === appliedProxy
        || val === NO_PROXY_VALUE
        || val === paths.caCertFile
        || val === paths.caBundleFile
        || val.includes('pii-agent-guard');
      if (isOurs) {
        delete data.env[key];
      }
    }
    if (!Object.keys(data.env).length) delete data.env;
  }

  fs.writeFileSync(paths.claudeSettings, JSON.stringify(data, null, 2), 'utf8');
  return true;
}

export function installCodexConfig(paths) {
  const data = readJsonSafe(paths.codexHooks, {});
  const backup = backupFile(paths.codexHooks, paths.backupDir);

  if (!data.hooks || typeof data.hooks !== 'object') data.hooks = {};
  const cmd = hookCommandFor('codex', paths);

  data.hooks.UserPromptSubmit = upsertHookGroup(data.hooks.UserPromptSubmit, {
    hooks: [{ type: 'command', command: cmd, timeout: 15 }],
  });
  data.hooks.PreToolUse = upsertHookGroup(data.hooks.PreToolUse, {
    matcher: 'Read|Bash|Grep',
    hooks: [{ type: 'command', command: cmd, timeout: 15 }],
  });

  ensureDir(paths.codexHooks);
  fs.writeFileSync(paths.codexHooks, JSON.stringify(data, null, 2), 'utf8');
  return { file: paths.codexHooks, backup };
}

export function uninstallCodexConfig(paths) {
  if (!fs.existsSync(paths.codexHooks)) return false;
  const data = readJsonSafe(paths.codexHooks, {});
  backupFile(paths.codexHooks, paths.backupDir);

  if (data.hooks && typeof data.hooks === 'object') {
    for (const ev of ['UserPromptSubmit', 'PreToolUse']) {
      if (Array.isArray(data.hooks[ev])) {
        const cleaned = removeOurHooks(data.hooks[ev]);
        if (cleaned.length) data.hooks[ev] = cleaned;
        else delete data.hooks[ev];
      }
    }
  }
  fs.writeFileSync(paths.codexHooks, JSON.stringify(data, null, 2), 'utf8');
  return true;
}

export function installAntigravityConfig(paths) {
  const data = readJsonSafe(paths.antigravityHooks, {});
  const backup = backupFile(paths.antigravityHooks, paths.backupDir);
  const cmd = hookCommandFor('antigravity', paths);

  data[HOOK_MARKER] = {
    enabled: true,
    PreInvocation: [{ type: 'command', command: cmd, timeout: 15 }],
    PreToolUse: [
      {
        matcher: 'read_file|run_command',
        hooks: [{ type: 'command', command: cmd, timeout: 15 }],
      },
    ],
  };

  ensureDir(paths.antigravityHooks);
  fs.writeFileSync(paths.antigravityHooks, JSON.stringify(data, null, 2), 'utf8');
  return { file: paths.antigravityHooks, backup };
}

export function uninstallAntigravityConfig(paths) {
  if (!fs.existsSync(paths.antigravityHooks)) return false;
  const data = readJsonSafe(paths.antigravityHooks, {});
  backupFile(paths.antigravityHooks, paths.backupDir);
  delete data[HOOK_MARKER];
  fs.writeFileSync(paths.antigravityHooks, JSON.stringify(data, null, 2), 'utf8');
  return true;
}

function getIdeExtensionRoots(userHome) {
  return {
    vscode: [path.join(userHome, '.vscode', 'extensions')],
    antigravity: [
      path.join(userHome, '.antigravity', 'extensions'),
      path.join(userHome, '.antigravity-ide', 'extensions'),
    ],
    cursor: [path.join(userHome, '.cursor', 'extensions')],
    windsurf: [path.join(userHome, '.windsurf', 'extensions')],
  };
}

function hasCommandInPath(cmd) {
  try {
    const tool = process.platform === 'win32' ? 'where.exe' : 'which';
    const r = spawnSync(tool, [cmd], { encoding: 'utf8', timeout: 3000, windowsHide: true });
    return r.status === 0 && Boolean((r.stdout || '').trim());
  } catch {
    return false;
  }
}

/**
 * 현재 PC에 설치된 AI 에이전트 · VS Code 계열 IDE · 오케스트레이터/데스크톱 앱을 자동 감지한다.
 */
export function detectInstalledEnvironment(paths = getPaths()) {
  const home = paths.userHome;
  const localApp = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const running = detectRunningOrchestrators();

  const agents = [];
  if (
    fs.existsSync(path.join(home, '.claude'))
    || fs.existsSync(path.join(appData, 'Claude'))
    || fs.existsSync(path.join(home, 'Library', 'Application Support', 'Claude'))
    || fs.existsSync(path.join(home, '.config', 'Claude'))
    || fs.existsSync('/Applications/Claude.app')
    || hasCommandInPath('claude')
  ) agents.push('claude');

  if (
    fs.existsSync(path.join(home, '.codex'))
    || hasCommandInPath('codex')
  ) agents.push('codex');

  if (
    fs.existsSync(path.join(home, '.gemini'))
    || fs.existsSync(path.join(home, '.antigravity'))
    || fs.existsSync(path.join(home, '.antigravity-ide'))
    || fs.existsSync(path.join(localApp, 'Programs', 'antigravity'))
    || fs.existsSync('/Applications/Antigravity.app')
  ) agents.push('antigravity');

  const ideRoots = getIdeExtensionRoots(home);
  const ides = [];
  if (
    ideRoots.vscode.some((d) => fs.existsSync(d))
    || fs.existsSync(path.join(localApp, 'Programs', 'Microsoft VS Code'))
    || fs.existsSync('/Applications/Visual Studio Code.app')
    || fs.existsSync(path.join(home, '.config', 'Code'))
  ) {
    ides.push('vscode');
  }
  if (
    ideRoots.antigravity.some((d) => fs.existsSync(d))
    || fs.existsSync(path.join(localApp, 'Programs', 'antigravity'))
    || fs.existsSync('/Applications/Antigravity.app')
  ) {
    ides.push('antigravity');
  }
  if (
    ideRoots.cursor.some((d) => fs.existsSync(d))
    || fs.existsSync(path.join(home, '.cursor'))
    || fs.existsSync(path.join(localApp, 'Programs', 'cursor'))
    || fs.existsSync('/Applications/Cursor.app')
    || fs.existsSync(path.join(home, '.config', 'Cursor'))
  ) {
    ides.push('cursor');
  }
  if (
    ideRoots.windsurf.some((d) => fs.existsSync(d))
    || fs.existsSync(path.join(appData, 'Windsurf'))
    || fs.existsSync('/Applications/Windsurf.app')
    || fs.existsSync(path.join(home, '.config', 'Windsurf'))
  ) {
    ides.push('windsurf');
  }

  const dockApps = [];
  if (
    running.includes('herdr')
    || fs.existsSync(path.join(home, '.herdr'))
    || fs.existsSync(path.join(localApp, 'Programs', 'herdr-app'))
    || fs.existsSync(path.join(localApp, 'herdr-core'))
    || fs.existsSync('/Applications/Herdr.app')
  ) dockApps.push('herdr');

  if (
    running.includes('orca')
    || fs.existsSync(path.join(home, '.orca'))
    || fs.existsSync(path.join(appData, 'orca'))
    || fs.existsSync(path.join(localApp, 'Orca'))
    || fs.existsSync('/Applications/Orca.app')
  ) dockApps.push('orca');

  if (
    running.includes('paseo')
    || fs.existsSync(path.join(home, '.paseo'))
    || fs.existsSync(path.join(appData, 'paseo'))
  ) dockApps.push('paseo');

  if (
    fs.existsSync(path.join(appData, 'Claude'))
    || fs.existsSync(path.join(localApp, 'Claude'))
    || fs.existsSync(path.join(home, 'Library', 'Application Support', 'Claude'))
    || fs.existsSync('/Applications/Claude.app')
  ) {
    dockApps.push('claude');
  }
  if (fs.existsSync(path.join(home, '.codex', 'packages', 'app-server-daemon'))) {
    dockApps.push('codex');
  }
  dockApps.push('terminal');

  return {
    agents: agents.length ? agents : [...VALID_AGENTS],
    ides,
    dockApps: dockApps.length ? dockApps : ['terminal'],
    runningOrchestrators: running,
  };
}

/**
 * Herdr · Orca · Paseo 등 백그라운드 데몬이 셸 프로파일을 건너뛰고 에이전트를 실행해도
 * 반드시 로컬 DLP 프록시를 경유하도록 PATH 최상단 Shim 래퍼를 생성한다.
 */
export function installShims(paths, proxyUrl, ca, commands = ['claude', 'codex']) {
  fs.mkdirSync(paths.shimsDir, { recursive: true });
  const created = [];

  for (const name of commands) {
    if (process.platform === 'win32') {
      const shimCmd = path.join(paths.shimsDir, `${name}.cmd`);
      const cmdScript = [
        '@echo off',
        'setlocal',
        `set "HTTPS_PROXY=${proxyUrl}"`,
        `set "HTTP_PROXY=${proxyUrl}"`,
        `set "NO_PROXY=${NO_PROXY_VALUE}"`,
        `set "NODE_EXTRA_CA_CERTS=${ca.caCertFile}"`,
        `set "SSL_CERT_FILE=${ca.caBundleFile}"`,
        `set "CODEX_CA_CERTIFICATE=${ca.caBundleFile}"`,
        `set "SHIM_DIR=${paths.shimsDir}"`,
        `for /f "delims=" %%I in ('where ${name}.exe ${name}.cmd ${name}.bat 2^>nul') do (`,
        '  echo %%~dpI | findstr /I /C:"%SHIM_DIR%" >nul',
        '  if errorlevel 1 (',
        '    call "%%I" %*',
        '    exit /b %ERRORLEVEL%',
        '  )',
        ')',
        `echo [PII Agent Guard] 원본 ${name} 실행 파일을 찾을 수 없습니다. 1>&2`,
        'exit /b 127',
        '',
      ].join('\r\n');
      fs.writeFileSync(shimCmd, cmdScript, 'utf8');
      created.push(shimCmd);

      // PowerShell(.ps1)에서도 npm의 claude.ps1보다 먼저 잡히도록 동시 생성
      const shimPs1 = path.join(paths.shimsDir, `${name}.ps1`);
      const psScript = [
        `$env:HTTPS_PROXY = '${proxyUrl}'`,
        `$env:HTTP_PROXY = '${proxyUrl}'`,
        `$env:NO_PROXY = '${NO_PROXY_VALUE}'`,
        `$env:NODE_EXTRA_CA_CERTS = '${ca.caCertFile.replace(/'/g, "''")}'`,
        `$env:SSL_CERT_FILE = '${ca.caBundleFile.replace(/'/g, "''")}'`,
        `$env:CODEX_CA_CERTIFICATE = '${ca.caBundleFile.replace(/'/g, "''")}'`,
        `$shimDir = '${paths.shimsDir.replace(/'/g, "''")}'`,
        `$targets = @(where.exe ${name}.exe ${name}.cmd ${name}.bat 2>$null | Where-Object { $_ -and -not $_.ToLower().StartsWith($shimDir.ToLower()) })`,
        `if ($targets.Count -eq 0) { [Console]::Error.WriteLine('[PII Agent Guard] 원본 ${name} 실행 파일을 찾을 수 없습니다.'); exit 127 }`,
        `& $targets[0] @args`,
        `exit $LASTEXITCODE`,
        '',
      ].join('\r\n');
      fs.writeFileSync(shimPs1, psScript, 'utf8');
      created.push(shimPs1);
    } else {
      const shimFile = path.join(paths.shimsDir, name);
      const script = [
        '#!/usr/bin/env sh',
        `export HTTPS_PROXY="${proxyUrl}"`,
        `export HTTP_PROXY="${proxyUrl}"`,
        `export NO_PROXY="${NO_PROXY_VALUE}"`,
        `export NODE_EXTRA_CA_CERTS="${ca.caCertFile}"`,
        `export SSL_CERT_FILE="${ca.caBundleFile}"`,
        `export CODEX_CA_CERTIFICATE="${ca.caBundleFile}"`,
        `CLEAN_PATH=$(printf '%s' "$PATH" | tr ':' '\\n' | grep -Fvx "${paths.shimsDir}" | paste -sd ':' -)`,
        `REAL_BIN=$(PATH="$CLEAN_PATH" command -v ${name})`,
        `if [ -z "$REAL_BIN" ]; then echo "[PII Agent Guard] 원본 ${name} 실행 파일을 찾을 수 없습니다." >&2; exit 127; fi`,
        'exec "$REAL_BIN" "$@"',
        '',
      ].join('\n');
      fs.writeFileSync(shimFile, script, { encoding: 'utf8', mode: 0o755 });
      created.push(shimFile);
    }
  }

  // 어디서나 `pii-guard` 명령으로 실행할 수 있도록 단축 실행 파일 생성
  const invoke = getSelfInvoke(paths, PACKAGE_ROOT);
  if (process.platform === 'win32') {
    const cliCmd = path.join(paths.shimsDir, 'pii-guard.cmd');
    const cmdLine = invoke.prefixArgs.length
      ? `"${invoke.bin}" "${invoke.prefixArgs[0]}" %*`
      : `"${invoke.bin}" %*`;
    fs.writeFileSync(cliCmd, `@echo off\r\n${cmdLine}\r\n`, 'utf8');

    const cliPs1 = path.join(paths.shimsDir, 'pii-guard.ps1');
    const psLine = invoke.prefixArgs.length
      ? `& '${invoke.bin.replace(/'/g, "''")}' '${invoke.prefixArgs[0].replace(/'/g, "''")}' @args`
      : `& '${invoke.bin.replace(/'/g, "''")}' @args`;
    fs.writeFileSync(cliPs1, `\uFEFF${psLine}\r\nexit $LASTEXITCODE\r\n`, 'utf8');
    created.push(cliCmd, cliPs1);
  } else {
    const cliSh = path.join(paths.shimsDir, 'pii-guard');
    const shLine = invoke.prefixArgs.length
      ? `exec "${invoke.bin}" "${invoke.prefixArgs[0]}" "$@"`
      : `exec "${invoke.bin}" "$@"`;
    fs.writeFileSync(cliSh, `#!/usr/bin/env sh\n${shLine}\n`, { encoding: 'utf8', mode: 0o755 });
    created.push(cliSh);
  }

  return created;
}

export function uninstallShims(paths) {
  if (fs.existsSync(paths.shimsDir)) {
    fs.rmSync(paths.shimsDir, { recursive: true, force: true });
    return true;
  }
  return false;
}

function getEnvSnapshotFile(paths) {
  return path.join(paths.dataDir, 'env-snapshot.json');
}

export function readEnvSnapshot(paths) {
  return readJsonSafe(getEnvSnapshotFile(paths), null);
}

/**
 * 스냅샷 기반 정밀 원복 계획 계산 (순수 함수 — 단위 테스트 가능).
 * - 현재 값이 제품이 기록한 정확한 값(applied[key])과 일치할 때만 설치 전 original[key]로 복원한다.
 * - 사용자가 값을 직접 변경했거나 다른 로컬 프록시(예: 127.0.0.1:4000)를 쓰면 절대 건드리지 않는다.
 * - PATH는 제품 shimsDir 항목만 제거하고 기존 순서를 그대로 보존한다.
 */
export function computeEnvRestorePlan(currentEnv, snapshot, fallbackInfo = {}) {
  const actions = {};
  const skipped = [];
  const applied = snapshot?.applied || {};
  const original = snapshot?.original || {};

  for (const key of PROXY_ENV_KEYS) {
    const cur = currentEnv[key] ?? null;
    if (cur === null || cur === '') continue;

    let matchesApplied = false;
    if (Object.prototype.hasOwnProperty.call(applied, key) && applied[key]) {
      matchesApplied = cur === applied[key];
    } else {
      // 구버전(스냅샷 없음) 업그레이드 폴백: 정확한 제품 포트/경로만 판별 (127.0.0.1:* 일괄 삭제 금지)
      const fbProxy = fallbackInfo.proxyUrl || '';
      matchesApplied = (
        (fbProxy && cur === fbProxy)
        || (fallbackInfo.caCertFile && cur === fallbackInfo.caCertFile)
        || (fallbackInfo.caBundleFile && cur === fallbackInfo.caBundleFile)
        || cur === NO_PROXY_VALUE
        || cur.includes('pii-agent-guard')
      );
    }

    if (matchesApplied) {
      const origEntry = original[key];
      actions[key] = origEntry && origEntry.existed ? origEntry.value : null;
    } else {
      skipped.push(key);
    }
  }

  let nextPath;
  const shimsDir = snapshot?.shimsDir || fallbackInfo.shimsDir || '';
  if (shimsDir && typeof currentEnv.Path === 'string') {
    const parts = currentEnv.Path.split(';').filter((p) => p !== '');
    const filtered = parts.filter((p) => p.toLowerCase() !== shimsDir.toLowerCase());
    if (filtered.length !== parts.length) {
      nextPath = filtered.join(';');
    }
  }

  return { actions, nextPath, skipped };
}

function readWindowsUserEnvMap() {
  const ps = [
    `$keys = @('Path','HTTPS_PROXY','HTTP_PROXY','NO_PROXY','NODE_EXTRA_CA_CERTS','SSL_CERT_FILE','CODEX_CA_CERTIFICATE')`,
    `$out = [ordered]@{}`,
    `foreach ($k in $keys) { $out[$k] = [Environment]::GetEnvironmentVariable($k, 'User') }`,
    `$out | ConvertTo-Json -Compress`,
  ].join('; ');
  const raw = execFileSync('powershell', ['-NoProfile', '-Command', ps], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  return raw ? JSON.parse(raw) : {};
}

function writeWindowsUserEnvChanges(changes) {
  const lines = [];
  for (const [k, v] of Object.entries(changes)) {
    if (v === null || v === undefined) {
      lines.push(`[Environment]::SetEnvironmentVariable('${k}', $null, 'User')`);
    } else {
      lines.push(`[Environment]::SetEnvironmentVariable('${k}', '${String(v).replace(/'/g, "''")}', 'User')`);
    }
  }
  if (!lines.length) return;
  execFileSync('powershell', ['-NoProfile', '-Command', lines.join('; ')], { stdio: 'pipe' });
}

/**
 * Windows 사용자 환경변수(HKCU\Environment)에 shimsDir(PATH 최앞단) 및/또는 프록시 변수를 선택적으로 등록·복원한다.
 * 최초 설치 전 값은 env-snapshot.json에 보존하며, 업데이트/재실행 시 최초 백업을 덮어쓰지 않는다.
 */
export function applyWindowsUserEnv(paths, proxyUrl, ca, { addPath = true, setProxyEnv = true } = {}) {
  if (process.platform !== 'win32') return { applied: false, reason: 'Windows 전용 옵션입니다.' };
  if (process.env.PII_GUARD_SKIP_SYS_ENV === '1') {
    return { applied: true, addPath, setProxyEnv, skippedForTest: true };
  }

  const currentEnv = readWindowsUserEnvMap();
  const snapFile = getEnvSnapshotFile(paths);
  let snapshot = readEnvSnapshot(paths);
  if (!snapshot || !snapshot.original) {
    const original = {};
    for (const k of PROXY_ENV_KEYS) {
      const val = currentEnv[k];
      original[k] = { existed: val !== null && val !== undefined && val !== '', value: val ?? null };
    }
    snapshot = {
      version: 1,
      createdAt: new Date().toISOString(),
      shimsDir: paths.shimsDir,
      original,
      applied: {},
    };
  }

  const desiredProxyValues = {
    HTTPS_PROXY: proxyUrl,
    HTTP_PROXY: proxyUrl,
    NO_PROXY: NO_PROXY_VALUE,
    NODE_EXTRA_CA_CERTS: ca.caCertFile,
    SSL_CERT_FILE: ca.caBundleFile,
    CODEX_CA_CERTIFICATE: ca.caBundleFile,
  };

  const changes = {};
  const curPath = typeof currentEnv.Path === 'string' ? currentEnv.Path : '';
  const parts = curPath ? curPath.split(';').filter((p) => p && p.toLowerCase() !== paths.shimsDir.toLowerCase()) : [];
  if (addPath) {
    changes.Path = [paths.shimsDir, ...parts].join(';');
    snapshot.shimsDir = paths.shimsDir;
  } else {
    changes.Path = parts.join(';');
  }

  if (setProxyEnv) {
    for (const [k, v] of Object.entries(desiredProxyValues)) {
      changes[k] = v;
      snapshot.applied[k] = v;
    }
  } else {
    const plan = computeEnvRestorePlan(currentEnv, snapshot, {
      proxyUrl,
      caCertFile: ca.caCertFile,
      caBundleFile: ca.caBundleFile,
      shimsDir: paths.shimsDir,
    });
    for (const [k, v] of Object.entries(plan.actions)) {
      changes[k] = v;
      delete snapshot.applied[k];
    }
  }

  writeWindowsUserEnvChanges(changes);
  ensureDir(snapFile);
  fs.writeFileSync(snapFile, JSON.stringify(snapshot, null, 2), 'utf8');
  return { applied: true, addPath, setProxyEnv };
}

export function removeWindowsUserEnv(paths) {
  if (process.platform !== 'win32') return { removed: false, restored: [], skipped: [] };
  if (process.env.PII_GUARD_SKIP_SYS_ENV === '1') {
    return { removed: true, restored: [], skipped: [], skippedForTest: true };
  }
  const currentEnv = readWindowsUserEnvMap();
  const snapshot = readEnvSnapshot(paths);
  const policy = loadPolicy();
  const plan = computeEnvRestorePlan(currentEnv, snapshot, {
    proxyUrl: `http://127.0.0.1:${policy.prefs?.proxyPort || 18765}`,
    caCertFile: paths.caCertFile,
    caBundleFile: paths.caBundleFile,
    shimsDir: paths.shimsDir,
  });

  const changes = { ...plan.actions };
  if (plan.nextPath !== undefined) {
    changes.Path = plan.nextPath;
  }
  writeWindowsUserEnvChanges(changes);
  return {
    removed: true,
    restored: Object.keys(plan.actions),
    pathCleaned: plan.nextPath !== undefined,
    skipped: plan.skipped,
  };
}

const PROFILE_START = '# >>> pii-agent-guard >>>';
const PROFILE_END = '# <<< pii-agent-guard <<<';

function getPowerShellProfilePaths(userHome) {
  return [
    path.join(userHome, 'Documents', 'WindowsPowerShell', 'Microsoft.PowerShell_profile.ps1'),
    path.join(userHome, 'Documents', 'PowerShell', 'Microsoft.PowerShell_profile.ps1'),
  ];
}

function stripProfileBlock(content) {
  const re = new RegExp(`\\r?\\n?${PROFILE_START}[\\s\\S]*?${PROFILE_END}\\r?\\n?`, 'g');
  return content.replace(re, '\n').replace(/^\n+/, '');
}

/**
 * Windows PowerShell(5.1 및 7+) 시작 시 프록시·플로팅 위젯 자동 기동 및 짧은 사용법 배너 출력 블록 등록.
 * 비대화형 스크립트 실행에는 영향이 없도록 대화형 ConsoleHost에서만 실행한다.
 */
export function installShellAutoStart(paths) {
  if (process.platform !== 'win32') return [];
  const invoke = getSelfInvoke(paths, PACKAGE_ROOT);
  const checkTarget = invoke.prefixArgs[0] || invoke.bin;
  const runLine = invoke.prefixArgs.length
    ? `  & '${invoke.bin.replace(/'/g, "''")}' '${invoke.prefixArgs[0].replace(/'/g, "''")}' ensure`
    : `  & '${invoke.bin.replace(/'/g, "''")}' ensure`;
  const block = [
    PROFILE_START,
    `if ([Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost' -and (Test-Path '${checkTarget.replace(/'/g, "''")}')) {`,
    `  $__piiShims = '${paths.shimsDir.replace(/'/g, "''")}'`,
    '  if (-not ($env:Path -like "*$__piiShims*")) { $env:Path = "$__piiShims;$env:Path" }',
    runLine,
    '}',
    PROFILE_END,
  ].join('\r\n');

  const updated = [];
  for (const prof of getPowerShellProfilePaths(paths.userHome)) {
    fs.mkdirSync(path.dirname(prof), { recursive: true });
    const prev = fs.existsSync(prof) ? fs.readFileSync(prof, 'utf8').replace(/^\uFEFF/, '') : '';
    const cleaned = stripProfileBlock(prev).trimEnd();
    const next = cleaned ? `${cleaned}\r\n\r\n${block}\r\n` : `${block}\r\n`;
    // PowerShell 5.1 UTF-8 호환을 위해 BOM 포함 저장
    fs.writeFileSync(prof, `\uFEFF${next}`, 'utf8');
    updated.push(prof);
  }
  return updated;
}

function getUnixShellProfilePaths(userHome, platform = process.platform) {
  const candidates = [
    path.join(userHome, '.zshrc'),
    path.join(userHome, '.bashrc'),
    path.join(userHome, '.profile'),
  ];
  const targets = candidates.filter((p) => fs.existsSync(p));
  if (!targets.length) {
    targets.push(platform === 'darwin' ? path.join(userHome, '.zshrc') : path.join(userHome, '.bashrc'));
  }
  return [...new Set(targets)];
}

/**
 * macOS / Linux 셸 프로필(~/.zshrc, ~/.bashrc, ~/.profile)에 선택한 옵션(PATH, 프록시/CA 환경변수, 대화형 배너)만
 * 마커 블록(# >>> pii-agent-guard >>>)으로 안전하게 기록한다. 제거 시 블록 전체를 깔끔히 복원한다.
 */
export function installUnixShellEnv(paths, proxyUrl, ca, { addPath = true, setProxyEnv = true, shellProfile = true } = {}, platform = process.platform) {
  if (!addPath && !setProxyEnv && !shellProfile) {
    uninstallUnixShellEnv(paths);
    return [];
  }
  const invoke = getSelfInvoke(paths, PACKAGE_ROOT);
  const runCmd = invoke.prefixArgs.length
    ? `"${invoke.bin}" "${invoke.prefixArgs[0]}" ensure`
    : `"${invoke.bin}" ensure`;

  const lines = [PROFILE_START];
  if (addPath) {
    lines.push(`__pii_shims="${paths.shimsDir}"`);
    lines.push('if [ -d "$__pii_shims" ]; then');
    lines.push('  case ":$PATH:" in *":$__pii_shims:"*) ;; *) export PATH="$__pii_shims:$PATH" ;; esac');
    lines.push('fi');
    lines.push('if [ -d "$HOME/.local/bin" ]; then');
    lines.push('  case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac');
    lines.push('fi');
  }
  if (setProxyEnv) {
    lines.push(`if [ -f "${ca.caCertFile}" ]; then`);
    lines.push(`  export HTTPS_PROXY="${proxyUrl}"`);
    lines.push(`  export HTTP_PROXY="${proxyUrl}"`);
    lines.push(`  export NO_PROXY="${NO_PROXY_VALUE}"`);
    lines.push(`  export NODE_EXTRA_CA_CERTS="${ca.caCertFile}"`);
    lines.push(`  export SSL_CERT_FILE="${ca.caBundleFile}"`);
    lines.push(`  export CODEX_CA_CERTIFICATE="${ca.caBundleFile}"`);
    lines.push('fi');
  }
  if (shellProfile) {
    lines.push('case "$-" in');
    lines.push('  *i*)');
    lines.push(`    if [ -x "${invoke.bin}" ] && [ -d "${paths.shimsDir}" ]; then`);
    lines.push(`      ${runCmd}`);
    lines.push('    fi');
    lines.push('    ;;');
    lines.push('esac');
  }
  lines.push(PROFILE_END);
  const block = lines.join('\n');

  const updated = [];
  for (const prof of getUnixShellProfilePaths(paths.userHome, platform)) {
    fs.mkdirSync(path.dirname(prof), { recursive: true });
    const prev = fs.existsSync(prof) ? fs.readFileSync(prof, 'utf8') : '';
    const cleaned = stripProfileBlock(prev).trimEnd();
    const next = cleaned ? `${cleaned}\n\n${block}\n` : `${block}\n`;
    fs.writeFileSync(prof, next, 'utf8');
    updated.push(prof);
  }
  return updated;
}

export function uninstallUnixShellEnv(paths) {
  const candidates = [
    path.join(paths.userHome, '.zshrc'),
    path.join(paths.userHome, '.bashrc'),
    path.join(paths.userHome, '.profile'),
    path.join(paths.userHome, '.bash_profile'),
  ];
  const removed = [];
  for (const prof of candidates) {
    if (!fs.existsSync(prof)) continue;
    const prev = fs.readFileSync(prof, 'utf8');
    if (!prev.includes(PROFILE_START)) continue;
    const cleaned = stripProfileBlock(prev).trimEnd();
    fs.writeFileSync(prof, cleaned ? `${cleaned}\n` : '', 'utf8');
    removed.push(prof);
  }
  return removed;
}

export function uninstallShellAutoStart(paths) {
  if (process.platform !== 'win32') {
    return uninstallUnixShellEnv(paths);
  }
  const removed = [];
  for (const prof of getPowerShellProfilePaths(paths.userHome)) {
    if (!fs.existsSync(prof)) continue;
    const prev = fs.readFileSync(prof, 'utf8').replace(/^\uFEFF/, '');
    if (!prev.includes(PROFILE_START)) continue;
    const cleaned = stripProfileBlock(prev).trimEnd();
    fs.writeFileSync(prof, cleaned ? `\uFEFF${cleaned}\r\n` : '', 'utf8');
    removed.push(prof);
  }
  return removed;
}

function getMacLaunchAgentPath(userHome) {
  return path.join(userHome, 'Library', 'LaunchAgents', 'com.pii-agent-guard.daemon.plist');
}

function getLinuxAutostartPath(userHome) {
  return path.join(userHome, '.config', 'autostart', 'pii-agent-guard.desktop');
}

function xmlEscape(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function installLoginAutoStart(paths, platform = process.platform) {
  const invoke = getSelfInvoke(paths, PACKAGE_ROOT);
  if (platform === 'win32') {
    const cmd = invoke.prefixArgs.length
      ? `"${invoke.bin}" "${invoke.prefixArgs[0]}" ensure --quiet`
      : `"${invoke.bin}" ensure --quiet`;
    const ps = `Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'PIIAgentGuard' -Value '${cmd.replace(/'/g, "''")}'`;
    execFileSync('powershell', ['-NoProfile', '-Command', ps], { stdio: 'ignore' });
    return true;
  }

  if (platform === 'darwin') {
    const plistPath = getMacLaunchAgentPath(paths.userHome);
    const progArgs = [invoke.bin, ...invoke.prefixArgs, 'ensure', '--quiet'];
    const plist = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      '<dict>',
      '  <key>Label</key><string>com.pii-agent-guard.daemon</string>',
      '  <key>ProgramArguments</key>',
      '  <array>',
      ...progArgs.map((a) => `    <string>${xmlEscape(a)}</string>`),
      '  </array>',
      '  <key>RunAtLoad</key><true/>',
      '</dict>',
      '</plist>',
      '',
    ].join('\n');
    ensureDir(plistPath);
    fs.writeFileSync(plistPath, plist, 'utf8');
    if (process.platform === 'darwin' && process.env.PII_GUARD_SKIP_SYS_ENV !== '1') {
      try { spawnSync('launchctl', ['unload', plistPath], { stdio: 'ignore', timeout: 3000 }); } catch {}
      try { spawnSync('launchctl', ['load', plistPath], { stdio: 'ignore', timeout: 3000 }); } catch {}
    }
    return plistPath;
  }

  if (platform === 'linux') {
    const desktopPath = getLinuxAutostartPath(paths.userHome);
    const execCmd = [invoke.bin, ...invoke.prefixArgs, 'ensure', '--quiet']
      .map((a) => (/\s/.test(a) ? `"${a}"` : a))
      .join(' ');
    const desktop = [
      '[Desktop Entry]',
      'Type=Application',
      'Name=PII Agent Guard',
      'Comment=AI 코딩 에이전트 개인정보 로컬 필터',
      `Exec=${execCmd}`,
      'Terminal=false',
      'X-GNOME-Autostart-enabled=true',
      '',
    ].join('\n');
    ensureDir(desktopPath);
    fs.writeFileSync(desktopPath, desktop, 'utf8');
    return desktopPath;
  }
  return false;
}

export function uninstallLoginAutoStart(paths = getPaths(), platform = process.platform) {
  if (platform === 'win32') {
    try {
      const ps = "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'PIIAgentGuard' -ErrorAction SilentlyContinue";
      execFileSync('powershell', ['-NoProfile', '-Command', ps], { stdio: 'ignore' });
      return true;
    } catch {
      return false;
    }
  }
  if (platform === 'darwin') {
    const plistPath = getMacLaunchAgentPath(paths.userHome);
    if (fs.existsSync(plistPath)) {
      if (process.platform === 'darwin' && process.env.PII_GUARD_SKIP_SYS_ENV !== '1') {
        try { spawnSync('launchctl', ['unload', plistPath], { stdio: 'ignore', timeout: 3000 }); } catch {}
      }
      fs.unlinkSync(plistPath);
      return true;
    }
    return false;
  }
  if (platform === 'linux') {
    const desktopPath = getLinuxAutostartPath(paths.userHome);
    if (fs.existsSync(desktopPath)) {
      fs.unlinkSync(desktopPath);
      return true;
    }
    return false;
  }
  return false;
}

const VSCODE_EXT_ID = 'local.pii-agent-guard-statusbar';
const VSCODE_EXT_VER = '0.1.0';
const VSCODE_EXT_FOLDER = `${VSCODE_EXT_ID}-${VSCODE_EXT_VER}`;

function toVscodePosixPath(winPath) {
  const norm = winPath.replace(/\\/g, '/');
  if (/^[A-Za-z]:\//.test(norm)) {
    return `/${norm[0].toLowerCase()}${norm.slice(1)}`;
  }
  return norm;
}

function installExtensionToRoot(extRoot, srcDir) {
  if (!fs.existsSync(extRoot)) return null;
  if (!isStandaloneExe() && !fs.existsSync(srcDir)) return null;
  const destDir = path.join(extRoot, VSCODE_EXT_FOLDER);
  fs.mkdirSync(destDir, { recursive: true });
  for (const name of ['package.json', 'extension.js']) {
    const content = readAssetText(`vscode/${name}`, path.join(srcDir, name));
    fs.writeFileSync(path.join(destDir, name), content, 'utf8');
  }

  // 최신 VS Code 계열 IDE(VS Code·Antigravity·Cursor·Windsurf)는 extensions.json에 등록되어 있어야 로컬 확장을 로드한다.
  const extJsonFile = path.join(extRoot, 'extensions.json');
  try {
    const list = fs.existsSync(extJsonFile) ? JSON.parse(fs.readFileSync(extJsonFile, 'utf8')) : [];
    const filtered = Array.isArray(list) ? list.filter((e) => e?.identifier?.id !== VSCODE_EXT_ID) : [];
    filtered.push({
      identifier: { id: VSCODE_EXT_ID },
      version: VSCODE_EXT_VER,
      location: {
        $mid: 1,
        path: toVscodePosixPath(destDir),
        scheme: 'file',
      },
      relativeLocation: VSCODE_EXT_FOLDER,
      metadata: {
        isApplicationScoped: false,
        isMachineScoped: false,
        isBuiltin: false,
        installedTimestamp: Date.now(),
        pinned: false,
        source: 'vsix',
      },
    });
    fs.writeFileSync(extJsonFile, JSON.stringify(filtered), 'utf8');
  } catch {
    // extensions.json 갱신 실패 시에도 파일 설치는 유지
  }

  return destDir;
}

function uninstallExtensionFromRoot(extRoot) {
  const destDir = path.join(extRoot, VSCODE_EXT_FOLDER);
  let removed = false;
  if (fs.existsSync(destDir)) {
    fs.rmSync(destDir, { recursive: true, force: true });
    removed = true;
  }
  const extJsonFile = path.join(extRoot, 'extensions.json');
  if (fs.existsSync(extJsonFile)) {
    try {
      const list = JSON.parse(fs.readFileSync(extJsonFile, 'utf8'));
      if (Array.isArray(list)) {
        const filtered = list.filter((e) => e?.identifier?.id !== VSCODE_EXT_ID);
        if (filtered.length !== list.length) {
          fs.writeFileSync(extJsonFile, JSON.stringify(filtered), 'utf8');
          removed = true;
        }
      }
    } catch {}
  }
  return removed;
}

/**
 * 선택된 VS Code 계열 IDE(VS Code·Antigravity IDE·Cursor·Windsurf)에 네이티브 하단 상태바 확장을 설치하고,
 * 선택 해제된 IDE에서는 기존 확장을 깔끔하게 제거한다.
 */
export function installIdeExtensions(paths, targetIdes = VALID_IDES) {
  const srcDir = path.join(PACKAGE_ROOT, 'vscode-extension');
  const roots = getIdeExtensionRoots(paths.userHome);
  const selected = new Set(Array.isArray(targetIdes) ? targetIdes : VALID_IDES);
  const installed = {};
  const installedNames = [];

  for (const ide of VALID_IDES) {
    const ideRoots = roots[ide] || [];
    if (selected.has(ide)) {
      const dirs = [];
      for (const extRoot of ideRoots) {
        // Cursor처럼 상위 폴더(~/.cursor)만 있고 extensions가 아직 없는 경우 자동 생성
        const parentDir = path.dirname(extRoot);
        if (!fs.existsSync(extRoot) && ide === 'cursor' && fs.existsSync(parentDir)) {
          fs.mkdirSync(extRoot, { recursive: true });
        }
        const dest = installExtensionToRoot(extRoot, srcDir);
        if (dest) dirs.push(dest);
      }
      if (dirs.length) {
        installed[ide] = dirs;
        installedNames.push(ide);
      }
    } else {
      for (const extRoot of ideRoots) {
        uninstallExtensionFromRoot(extRoot);
      }
    }
  }
  return { installed, installedNames };
}

export function uninstallIdeExtensions(paths, targetIdes = VALID_IDES) {
  const roots = getIdeExtensionRoots(paths.userHome);
  const removed = [];
  for (const ide of targetIdes) {
    for (const extRoot of roots[ide] || []) {
      if (uninstallExtensionFromRoot(extRoot)) removed.push(ide);
    }
  }
  return [...new Set(removed)];
}

export function installVscodeExtension(paths) {
  const res = installIdeExtensions(paths, ['vscode']);
  return res.installed.vscode?.[0] || null;
}

export function uninstallVscodeExtension(paths) {
  return uninstallIdeExtensions(paths, ['vscode']).length > 0;
}

/**
 * 실행 중인 위젯(widget.ps1)이 즉시 읽을 수 있도록 도킹·스타일 설정 파일(widget-dock.json)을 동기화한다.
 */
export function syncWidgetDockConfig(paths, profile) {
  const dockFile = path.join(paths.dataDir, 'widget-dock.json');
  const prev = readJsonSafe(dockFile, {});
  const next = {
    dockToApps: typeof prev.dockToApps === 'boolean' ? prev.dockToApps : true,
    dockCorner: profile.dockCorner || prev.dockCorner || 'BottomRight',
    widgetStyle: profile.widgetStyle || prev.widgetStyle || 'statusbar',
    dockApps: Array.isArray(profile.dockApps) ? profile.dockApps : [...VALID_DOCK_APPS],
    hideOnNativeIde: typeof profile.hideOnNativeIde === 'boolean' ? profile.hideOnNativeIde : true,
    installedNativeIdes: Array.isArray(profile.installedNativeIdes) ? profile.installedNativeIdes : [],
  };
  ensureDir(dockFile);
  fs.writeFileSync(dockFile, JSON.stringify(next, null, 2), 'utf8');
  return dockFile;
}

export function initAll(options = {}) {
  const {
    mode,
    action,
    port,
    setUserEnv = false,
    addPath,
    setProxyEnv,
    shellProfile,
    autostart,
    agents,
    ides,
    dockApps,
    widgetStyle,
    dockCorner,
    hideOnNativeIde,
    preserveProfile = false,
    autoDetect = false,
  } = options;

  const paths = getPaths();
  let state = loadPolicy();
  const prevProfile = normalizeInstallProfile(state.prefs.installProfile, DEFAULT_INSTALL_PROFILE);
  const detected = autoDetect ? detectInstalledEnvironment(paths) : null;

  const nextProfile = normalizeInstallProfile({
    agents: agents ?? (preserveProfile ? prevProfile.agents : (detected ? detected.agents : prevProfile.agents)),
    ides: ides ?? (preserveProfile ? prevProfile.ides : (detected ? detected.ides : prevProfile.ides)),
    dockApps: dockApps ?? (preserveProfile ? prevProfile.dockApps : (detected ? detected.dockApps : prevProfile.dockApps)),
    addPath: typeof addPath === 'boolean' ? addPath : prevProfile.addPath,
    setProxyEnv: typeof setProxyEnv === 'boolean' ? setProxyEnv : prevProfile.setProxyEnv,
    shellProfile: typeof shellProfile === 'boolean' ? shellProfile : prevProfile.shellProfile,
    autostart: typeof autostart === 'boolean' ? autostart : prevProfile.autostart,
    widgetStyle: widgetStyle || prevProfile.widgetStyle,
    dockCorner: dockCorner || prevProfile.dockCorner,
    hideOnNativeIde: typeof hideOnNativeIde === 'boolean' ? hideOnNativeIde : prevProfile.hideOnNativeIde,
  }, prevProfile);

  if (mode) {
    state.prefs.mode = mode;
    state.prefs.sensitiveAlone = mode !== 'normal';
    state.prefs.blockUnreadableFiles = mode === 'strict';
  }
  if (action && ['mask', 'block'].includes(action)) {
    state.prefs.action = action;
  }
  if (port) state.prefs.proxyPort = Number(port);

  const proxyUrl = `http://127.0.0.1:${state.prefs.proxyPort}`;
  const ca = ensureLocalCA();

  const agentSet = new Set(nextProfile.agents);
  const claude = agentSet.has('claude')
    ? installClaudeConfig(paths, proxyUrl, ca)
    : { file: paths.claudeSettings, skipped: true, removed: uninstallClaudeConfig(paths) };
  const codex = agentSet.has('codex')
    ? installCodexConfig(paths)
    : { file: paths.codexHooks, skipped: true, removed: uninstallCodexConfig(paths) };
  const antigravity = agentSet.has('antigravity')
    ? installAntigravityConfig(paths)
    : { file: paths.antigravityHooks, skipped: true, removed: uninstallAntigravityConfig(paths) };

  const shimCommands = ['claude', 'codex'].filter((c) => agentSet.has(c));
  const shims = installShims(paths, proxyUrl, ca, shimCommands);

  let shellProfiles = [];
  if (process.platform === 'win32') {
    if (nextProfile.shellProfile) {
      shellProfiles = installShellAutoStart(paths);
    } else {
      uninstallShellAutoStart(paths);
    }
  } else {
    shellProfiles = installUnixShellEnv(paths, proxyUrl, ca, {
      addPath: nextProfile.addPath,
      setProxyEnv: nextProfile.setProxyEnv,
      shellProfile: nextProfile.shellProfile,
    });
  }

  const ideResult = installIdeExtensions(paths, nextProfile.ides);
  nextProfile.installedNativeIdes = ideResult.installedNames;
  state.prefs.installProfile = nextProfile;
  state = savePolicy(state);

  const widgetDockFile = syncWidgetDockConfig(paths, nextProfile);

  let userEnv = { applied: false };
  const shouldApplyUserEnv = setUserEnv || typeof addPath === 'boolean' || typeof setProxyEnv === 'boolean' || preserveProfile;
  if (process.platform === 'win32') {
    if (shouldApplyUserEnv && (setUserEnv || typeof addPath === 'boolean' || typeof setProxyEnv === 'boolean' || (preserveProfile && (nextProfile.addPath || nextProfile.setProxyEnv)))) {
      userEnv = applyWindowsUserEnv(paths, proxyUrl, ca, {
        addPath: nextProfile.addPath,
        setProxyEnv: nextProfile.setProxyEnv,
      });
    }
  } else {
    userEnv = {
      applied: shellProfiles.length > 0,
      addPath: nextProfile.addPath,
      setProxyEnv: nextProfile.setProxyEnv,
      files: shellProfiles,
    };
  }

  let loginAutoStart = nextProfile.autostart;
  if (typeof autostart === 'boolean' || preserveProfile) {
    if (process.env.PII_GUARD_SKIP_SYS_ENV !== '1') {
      if (nextProfile.autostart) {
        loginAutoStart = installLoginAutoStart(paths);
      } else {
        uninstallLoginAutoStart(paths);
        loginAutoStart = false;
      }
    }
  }

  return {
    proxyUrl,
    mode: state.prefs.mode,
    action: state.prefs.action,
    profile: nextProfile,
    ca,
    claude,
    codex,
    antigravity,
    shims,
    shellProfiles,
    vscodeExtension: ideResult.installed.vscode?.[0] || null,
    ideExtensions: ideResult.installed,
    installedNativeIdes: ideResult.installedNames,
    widgetDockFile,
    loginAutoStart,
    userEnv,
    runningOrchestrators: detectRunningOrchestrators(),
  };
}

function stopWidgetProcess(paths) {
  if (process.platform !== 'win32' || process.env.PII_GUARD_SKIP_SYS_ENV === '1') return false;
  let stopped = false;
  const pidFile = path.join(paths.dataDir, 'widget.pid');
  if (fs.existsSync(pidFile)) {
    try {
      const pid = Number(fs.readFileSync(pidFile, 'utf8').trim());
      if (pid > 0) {
        process.kill(pid);
        stopped = true;
      }
    } catch {}
  }
  try {
    spawnSync('powershell', [
      '-NoProfile',
      '-Command',
      "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.CommandLine -like '*pii-guard-widget.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }",
    ], { stdio: 'ignore', timeout: 5000 });
  } catch {}
  return stopped;
}

export function uninstallAll({ keepPolicy = false, removeUserEnv = false } = {}) {
  const paths = getPaths();
  const runningApps = detectRunningParentApps();
  stopWidgetProcess(paths);
  const claude = uninstallClaudeConfig(paths);
  const codex = uninstallCodexConfig(paths);
  const antigravity = uninstallAntigravityConfig(paths);
  const shims = uninstallShims(paths);
  const shellProfiles = uninstallShellAutoStart(paths);
  const ideExtensions = uninstallIdeExtensions(paths, VALID_IDES);
  const vscodeExtension = ideExtensions.includes('vscode');
  const loginAutoStart = removeUserEnv && process.env.PII_GUARD_SKIP_SYS_ENV !== '1' ? uninstallLoginAutoStart(paths) : false;
  const userEnv = removeUserEnv ? removeWindowsUserEnv(paths) : { removed: false, skippedBecauseFlag: true };

  if (fs.existsSync(paths.certDir)) {
    fs.rmSync(paths.certDir, { recursive: true, force: true });
  }
  if (!keepPolicy && fs.existsSync(paths.dataDir)) {
    fs.rmSync(paths.dataDir, { recursive: true, force: true });
  }
  return {
    claude,
    codex,
    antigravity,
    shims,
    shellProfiles,
    vscodeExtension,
    ideExtensions,
    loginAutoStart,
    userEnv,
    runningApps,
  };
}

/**
 * 실행 중인 Herdr / Orca / Paseo 데몬 감지 (재시작 안내용)
 */
export function detectRunningOrchestrators() {
  const found = [];
  try {
    if (process.platform === 'win32') {
      const res = spawnSync('tasklist', ['/FO', 'CSV', '/NH'], { encoding: 'utf8', timeout: 5000 });
      const text = (res.stdout || '').toLowerCase();
      for (const name of ['herdr', 'orca', 'paseo']) {
        if (text.includes(name)) found.push(name);
      }
    } else {
      const res = spawnSync('ps', ['-A', '-o', 'comm='], { encoding: 'utf8', timeout: 5000 });
      const text = (res.stdout || '').toLowerCase();
      for (const name of ['herdr', 'orca', 'paseo']) {
        if (text.includes(name)) found.push(name);
      }
    }
  } catch {
    // 프로세스 조회 실패는 무시
  }
  return found;
}

/**
 * 제거·환경변수 변경 시 이전 환경변수를 계속 상속하고 있을 수 있는 실행 중인 부모 앱 감지.
 * 기존 작업은 절대 강제 종료하지 않고, 재시작 안내 대상만 수집한다.
 */
export function detectRunningParentApps() {
  const targets = [
    { match: 'herdr-app', label: 'Herdr 앱 (herdr-app)' },
    { match: 'herdr-core', label: 'Herdr 백그라운드 코어 (herdr-core)' },
    { match: 'orca', label: 'Orca' },
    { match: 'paseo', label: 'Paseo' },
    { match: 'code.exe', label: 'VS Code' },
    { match: 'antigravity', label: 'Antigravity IDE' },
    { match: 'cursor.exe', label: 'Cursor' },
    { match: 'windsurf', label: 'Windsurf' },
    { match: 'claude.exe', label: 'Claude Desktop' },
    { match: 'codex', label: 'Codex 앱 / 데몬' },
    { match: 'case-assistant', label: '사례관리 비서실' },
    { match: 'windowsterminal', label: 'Windows 터미널' },
  ];
  const found = [];
  try {
    if (process.platform === 'win32') {
      const res = spawnSync('tasklist', ['/FO', 'CSV', '/NH'], { encoding: 'utf8', timeout: 5000 });
      const text = (res.stdout || '').toLowerCase();
      for (const t of targets) {
        if (text.includes(t.match)) found.push(t.label);
      }
    } else {
      const res = spawnSync('ps', ['-A', '-o', 'comm='], { encoding: 'utf8', timeout: 5000 });
      const text = (res.stdout || '').toLowerCase();
      for (const t of targets) {
        if (text.includes(t.match.replace(/\.exe$/, ''))) found.push(t.label);
      }
    }
  } catch {}
  return [...new Set(found)];
}

export async function runDoctor(daemonStatus) {
  const paths = getPaths();
  const state = loadPolicy();
  const profile = normalizeInstallProfile(state.prefs.installProfile, DEFAULT_INSTALL_PROFILE);
  const agentSet = new Set(profile.agents);

  const claudeData = readJsonSafe(paths.claudeSettings, {});
  const codexData = readJsonSafe(paths.codexHooks, {});
  const agyData = readJsonSafe(paths.antigravityHooks, {});

  const checks = [
    {
      name: 'CA 인증서 ASCII 경로',
      ok: isAsciiPath(paths.caCertFile),
      detail: paths.caCertFile,
    },
    {
      name: '로컬 CA 인증서 및 번들',
      ok: fs.existsSync(paths.caCertFile) && fs.existsSync(paths.caBundleFile),
      detail: fs.existsSync(paths.caCertFile) ? '생성됨' : '미생성 (pii-guard init 필요)',
    },
    {
      name: '로컬 DLP 프록시 데몬',
      ok: Boolean(daemonStatus?.running),
      detail: daemonStatus?.running ? `실행 중 (${daemonStatus.proxyUrl}, PID ${daemonStatus.pid})` : '중지됨 (pii-guard start 필요)',
    },
    {
      name: 'Claude Code 훅·프록시 설정',
      ok: !agentSet.has('claude') || (Array.isArray(claudeData.hooks?.UserPromptSubmit) && claudeData.hooks.UserPromptSubmit.some(isOurHookEntry)),
      detail: agentSet.has('claude') ? paths.claudeSettings : '선택 안 함 (맞춤 설정에서 제외)',
    },
    {
      name: 'Codex 훅 설정',
      ok: !agentSet.has('codex') || (Array.isArray(codexData.hooks?.UserPromptSubmit) && codexData.hooks.UserPromptSubmit.some(isOurHookEntry)),
      detail: agentSet.has('codex') ? paths.codexHooks : '선택 안 함 (맞춤 설정에서 제외)',
    },
    {
      name: 'Antigravity 훅 설정',
      ok: !agentSet.has('antigravity') || Boolean(agyData[HOOK_MARKER]?.enabled),
      detail: agentSet.has('antigravity') ? paths.antigravityHooks : '선택 안 함 (맞춤 설정에서 제외)',
    },
    {
      name: 'PATH Shim 래퍼 (Herdr·Orca·Paseo 대응)',
      ok: fs.existsSync(paths.shimsDir),
      detail: paths.shimsDir,
    },
    {
      name: 'IDE 네이티브 하단 상태바 확장',
      ok: true,
      detail: profile.installedNativeIdes.length ? profile.installedNativeIdes.join(', ') : '설치된 대상 없음',
    },
    {
      name: '하단 도킹 위젯 스타일',
      ok: true,
      detail: `${profile.widgetStyle} (${profile.dockCorner}) · 대상: ${profile.dockApps.join(', ') || '없음'}`,
    },
  ];

  return {
    mode: state.prefs.mode,
    profile,
    checks,
    runningOrchestrators: detectRunningOrchestrators(),
  };
}
