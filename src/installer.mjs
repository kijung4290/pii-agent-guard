// 비파괴적 에이전트 설정 병합(Herdr·Orca·Paseo 기존 훅 보존), PATH Shim 생성, 진단(doctor), 완전 제거(uninstall).
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { PACKAGE_ROOT, getPaths, isAsciiPath } from './paths.mjs';
import { getSelfInvoke, isStandaloneExe, readAssetText } from './runtime.mjs';
import { ensureLocalCA } from './cert.mjs';
import { loadPolicy, savePolicy } from './policy.mjs';

export const HOOK_MARKER = 'pii-agent-guard';
export const NO_PROXY_VALUE = 'localhost,127.0.0.1,::1,*.local';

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
    for (const key of ['HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'CODEX_CA_CERTIFICATE']) {
      const val = String(data.env[key] || '');
      if (
        val.startsWith('http://127.0.0.1:')
        || val === NO_PROXY_VALUE
        || val === paths.caCertFile
        || val === paths.caBundleFile
        || val.includes('pii-agent-guard')
      ) {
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

/**
 * Windows 사용자 환경변수(HKCU\Environment)에 shimsDir(PATH 최앞단) 및 프록시 변수를 등록한다.
 */
export function applyWindowsUserEnv(paths, proxyUrl, ca) {
  if (process.platform !== 'win32') return { applied: false, reason: 'Windows 전용 옵션입니다.' };
  const ps = [
    `$shims = '${paths.shimsDir.replace(/'/g, "''")}'`,
    `$cur = [Environment]::GetEnvironmentVariable('Path', 'User')`,
    `$parts = @(); if ($cur) { $parts = $cur -split ';' | Where-Object { $_ -and ($_ -ne $shims) } }`,
    `$newPath = (@($shims) + $parts) -join ';'`,
    `[Environment]::SetEnvironmentVariable('Path', $newPath, 'User')`,
    `[Environment]::SetEnvironmentVariable('HTTPS_PROXY', '${proxyUrl}', 'User')`,
    `[Environment]::SetEnvironmentVariable('HTTP_PROXY', '${proxyUrl}', 'User')`,
    `[Environment]::SetEnvironmentVariable('NO_PROXY', '${NO_PROXY_VALUE}', 'User')`,
    `[Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', '${ca.caCertFile.replace(/'/g, "''")}', 'User')`,
    `[Environment]::SetEnvironmentVariable('SSL_CERT_FILE', '${ca.caBundleFile.replace(/'/g, "''")}', 'User')`,
    `[Environment]::SetEnvironmentVariable('CODEX_CA_CERTIFICATE', '${ca.caBundleFile.replace(/'/g, "''")}', 'User')`,
  ].join('; ');
  execFileSync('powershell', ['-NoProfile', '-Command', ps], { stdio: 'pipe' });
  return { applied: true };
}

export function removeWindowsUserEnv(paths) {
  if (process.platform !== 'win32') return { removed: false };
  const ps = [
    `$shims = '${paths.shimsDir.replace(/'/g, "''")}'`,
    `$cur = [Environment]::GetEnvironmentVariable('Path', 'User')`,
    `if ($cur) { $parts = $cur -split ';' | Where-Object { $_ -and ($_ -ne $shims) }; [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User') }`,
    `foreach ($k in @('HTTPS_PROXY','HTTP_PROXY','NO_PROXY','NODE_EXTRA_CA_CERTS','SSL_CERT_FILE','CODEX_CA_CERTIFICATE')) {`,
    `  $v = [Environment]::GetEnvironmentVariable($k, 'User')`,
    `  if ($v -and ($v.StartsWith('http://127.0.0.1:') -or $v -eq '${NO_PROXY_VALUE}' -or $v.Contains('pii-agent-guard'))) {`,
    `    [Environment]::SetEnvironmentVariable($k, $null, 'User')`,
    `  }`,
    `}`,
  ].join('; ');
  execFileSync('powershell', ['-NoProfile', '-Command', ps], { stdio: 'pipe' });
  return { removed: true };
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

export function uninstallShellAutoStart(paths) {
  if (process.platform !== 'win32') return [];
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

export function installLoginAutoStart(paths) {
  if (process.platform !== 'win32') return false;
  const invoke = getSelfInvoke(paths, PACKAGE_ROOT);
  const cmd = invoke.prefixArgs.length
    ? `"${invoke.bin}" "${invoke.prefixArgs[0]}" ensure --quiet`
    : `"${invoke.bin}" ensure --quiet`;
  const ps = `Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'PIIAgentGuard' -Value '${cmd.replace(/'/g, "''")}'`;
  execFileSync('powershell', ['-NoProfile', '-Command', ps], { stdio: 'ignore' });
  return true;
}

export function uninstallLoginAutoStart() {
  if (process.platform !== 'win32') return false;
  try {
    const ps = "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'PIIAgentGuard' -ErrorAction SilentlyContinue";
    execFileSync('powershell', ['-NoProfile', '-Command', ps], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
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

export function installVscodeExtension(paths) {
  const srcDir = path.join(PACKAGE_ROOT, 'vscode-extension');
  const extRoot = path.join(paths.userHome, '.vscode', 'extensions');
  if (!fs.existsSync(extRoot)) return null;
  if (!isStandaloneExe() && !fs.existsSync(srcDir)) return null;
  const destDir = path.join(extRoot, VSCODE_EXT_FOLDER);
  fs.mkdirSync(destDir, { recursive: true });
  for (const name of ['package.json', 'extension.js']) {
    const content = readAssetText(`vscode/${name}`, path.join(srcDir, name));
    fs.writeFileSync(path.join(destDir, name), content, 'utf8');
  }

  // 최신 VS Code는 extensions.json에 등록되어 있어야 로컬 확장을 인식·로드한다.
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

export function uninstallVscodeExtension(paths) {
  const extRoot = path.join(paths.userHome, '.vscode', 'extensions');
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

export function initAll({ mode, port, setUserEnv = false, autostart = false } = {}) {
  const paths = getPaths();
  let state = loadPolicy();
  if (mode) {
    state.prefs.mode = mode;
    state.prefs.sensitiveAlone = mode !== 'normal';
    state.prefs.blockUnreadableFiles = mode === 'strict';
  }
  if (port) state.prefs.proxyPort = Number(port);
  state = savePolicy(state);

  const proxyUrl = `http://127.0.0.1:${state.prefs.proxyPort}`;
  const ca = ensureLocalCA();

  const claude = installClaudeConfig(paths, proxyUrl, ca);
  const codex = installCodexConfig(paths);
  const antigravity = installAntigravityConfig(paths);
  const shims = installShims(paths, proxyUrl, ca);
  const shellProfiles = installShellAutoStart(paths);
  const vscodeExtension = installVscodeExtension(paths);

  let userEnv = { applied: false };
  if (setUserEnv) {
    userEnv = applyWindowsUserEnv(paths, proxyUrl, ca);
  }
  let loginAutoStart = false;
  if (autostart) {
    loginAutoStart = installLoginAutoStart(paths);
  }

  return {
    proxyUrl,
    mode: state.prefs.mode,
    ca,
    claude,
    codex,
    antigravity,
    shims,
    shellProfiles,
    vscodeExtension,
    loginAutoStart,
    userEnv,
    runningOrchestrators: detectRunningOrchestrators(),
  };
}

export function uninstallAll({ keepPolicy = false, removeUserEnv = false } = {}) {
  const paths = getPaths();
  const claude = uninstallClaudeConfig(paths);
  const codex = uninstallCodexConfig(paths);
  const antigravity = uninstallAntigravityConfig(paths);
  const shims = uninstallShims(paths);
  const shellProfiles = uninstallShellAutoStart(paths);
  const vscodeExtension = uninstallVscodeExtension(paths);
  const loginAutoStart = removeUserEnv ? uninstallLoginAutoStart() : false;
  if (removeUserEnv) removeWindowsUserEnv(paths);

  if (fs.existsSync(paths.certDir)) {
    fs.rmSync(paths.certDir, { recursive: true, force: true });
  }
  if (!keepPolicy && fs.existsSync(paths.dataDir)) {
    fs.rmSync(paths.dataDir, { recursive: true, force: true });
  }
  return { claude, codex, antigravity, shims, shellProfiles, vscodeExtension, loginAutoStart };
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

export async function runDoctor(daemonStatus) {
  const paths = getPaths();
  const state = loadPolicy();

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
      ok: Array.isArray(claudeData.hooks?.UserPromptSubmit) && claudeData.hooks.UserPromptSubmit.some(isOurHookEntry),
      detail: paths.claudeSettings,
    },
    {
      name: 'Codex 훅 설정',
      ok: Array.isArray(codexData.hooks?.UserPromptSubmit) && codexData.hooks.UserPromptSubmit.some(isOurHookEntry),
      detail: paths.codexHooks,
    },
    {
      name: 'Antigravity 훅 설정',
      ok: Boolean(agyData[HOOK_MARKER]?.enabled),
      detail: paths.antigravityHooks,
    },
    {
      name: 'PATH Shim 래퍼 (Herdr·Orca·Paseo 대응)',
      ok: fs.existsSync(paths.shimsDir),
      detail: paths.shimsDir,
    },
  ];

  return {
    mode: state.prefs.mode,
    checks,
    runningOrchestrators: detectRunningOrchestrators(),
  };
}
