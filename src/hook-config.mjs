// 에이전트 훅 명령 생성과 Codex 보호 상태 동기화
import fs from 'node:fs';
import path from 'node:path';
import { PACKAGE_ROOT } from './paths.mjs';
import { isStandaloneExe } from './runtime.mjs';

export function readJsonSafe(filePath, fallback = {}) {
  if (!fs.existsSync(filePath)) return fallback;
  const raw = fs.readFileSync(filePath, 'utf8').trim();
  return raw ? JSON.parse(raw) : fallback;
}

export function backupFile(filePath, backupDir) {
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

export function hookCommandFor(agent, paths) {
  const args = [process.execPath];
  if (!isStandaloneExe()) args.push(ensureAsciiEntry(paths));

  // Windows의 Codex는 PowerShell에서 실행한다. 따옴표로 묶은 경로는 & 연산자로 호출한다.
  if (agent === 'codex' && process.platform === 'win32') {
    const quoted = args.map((arg) => `'${arg.replace(/'/g, "''")}'`);
    return `& ${quoted.join(' ')} hook --agent codex`;
  }
  return [...args.map((arg) => `"${arg}"`), 'hook', '--agent', agent].join(' ');
}

const events = ['UserPromptSubmit', 'PreToolUse'];

// 다른 도구가 같은 그룹 안에 있거나 별도의 pii-guard 명령을 써도 그대로 둔다.
function isCodexHook(handler) {
  return typeof handler?.command === 'string'
    && /(?:^|[\\/"'])pii-guard(?:\.exe|(?:-entry)?\.mjs|-(?:linux|darwin)-(?:x64|arm64))?["']?\s+hook\s+--agent\s+codex\s*$/i.test(handler.command);
}

function readCodexConfig(file) {
  const data = readJsonSafe(file);
  const isObject = (v) => v && typeof v === 'object' && !Array.isArray(v);
  if (!isObject(data) || ('hooks' in data && !isObject(data.hooks))
      || events.some((ev) => data.hooks && ev in data.hooks && !Array.isArray(data.hooks[ev]))) {
    throw new Error(`Codex 훅 설정 형식을 확인하세요. ${file}`);
  }
  return data;
}

function guardHandlers(data, ev) {
  return (data.hooks?.[ev] || []).flatMap((group) => Array.isArray(group?.hooks) ? group.hooks.filter(isCodexHook) : []);
}

export function checkCodexHooks(paths, enabled) {
  const data = readCodexConfig(paths.codexHooks);
  const ok = events.every((ev) => {
    const handlers = guardHandlers(data, ev);
    if (!enabled) return handlers.length === 0;
    return handlers.length === 1 && (process.platform !== 'win32' || handlers[0].command.startsWith('& '));
  });
  return { ok, detail: enabled ? paths.codexHooks : (ok ? '보호 일시 중지로 훅 해제됨' : '중지된 보호 훅이 남아 있음') };
}

function withoutGuard(group) {
  if (!Array.isArray(group?.hooks) || !group.hooks.some(isCodexHook)) return [group];
  const hooks = group.hooks.filter((h) => !isCodexHook(h));
  return hooks.length ? [{ ...group, hooks }] : [];
}

function applyCodexHooks(paths, mode, toggle = false) {
  const file = paths.codexHooks;
  const paused = path.join(paths.dataDir, 'codex-hooks.paused');
  const data = readCodexConfig(file);
  const installed = events.some((ev) => guardHandlers(data, ev).length);
  // 기본 정책에도 Codex가 있으므로 실제 설치 기록 없이 켜기만 한 경우 훅을 추가하지 않는다.
  if (toggle && !installed && !fs.existsSync(paused)) return;

  const before = JSON.stringify(data);
  const active = mode === 'active';
  const command = active ? hookCommandFor('codex', paths) : null;
  for (const ev of events) {
    if (!active && !guardHandlers(data, ev).length) continue;
    data.hooks ??= {};
    const groups = (data.hooks[ev] || []).flatMap(withoutGuard);
    if (active) {
      // 기존 그룹 순서를 유지해 다른 도구의 훅 위치가 매번 달라지지 않게 한다.
      const matcher = ev === 'PreToolUse' ? { matcher: 'Read|Bash|Grep' } : {};
      groups.push({ ...matcher, hooks: [{ type: 'command', command, timeout: 15, statusMessage: '개인정보 검사' }] });
    }
    if (groups.length) data.hooks[ev] = groups;
    else delete data.hooks[ev];
  }

  if (mode === 'paused' && !fs.existsSync(paused)) {
    fs.mkdirSync(paths.dataDir, { recursive: true });
    fs.writeFileSync(paused, '', { mode: 0o600 });
  }
  const changed = before !== JSON.stringify(data);
  let backup = null;
  if (changed) {
    if (!toggle) backup = backupFile(file, paths.backupDir);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600, flag: 'wx' });
    try {
      fs.renameSync(tmp, file);
    } finally {
      fs.rmSync(tmp, { force: true });
    }
  }
  if (mode !== 'paused' && fs.existsSync(paused)) fs.unlinkSync(paused);
  return { file, backup, changed, paused: mode === 'paused' };
}

export function installCodexConfig(paths, enabled = true) {
  return applyCodexHooks(paths, enabled ? 'active' : 'paused');
}

export function uninstallCodexConfig(paths) {
  return applyCodexHooks(paths, 'removed').changed;
}

export function toggleCodexHooks(paths, enabled) {
  return applyCodexHooks(paths, enabled ? 'active' : 'paused', true);
}
