// 완성된 단독 실행파일을 실제로 돌려 보는 검사. 임시 홈 폴더만 쓰므로 PC 설정을 바꾸지 않는다.
//   node tools/smoke-binary.mjs dist/pii-guard.exe
//   --real-env : 진짜 사용자 환경변수까지 등록·복원해 본다. 일회용 CI Windows에서만 허용한다.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const bin = path.resolve(process.argv[2] || '');
const realEnv = process.argv.includes('--real-env');
if (!fs.existsSync(bin)) throw new Error(`실행파일을 찾을 수 없습니다: ${bin}`);
if (realEnv && !(process.env.GITHUB_ACTIONS && process.platform === 'win32')) throw new Error('--real-env는 CI Windows에서만 쓸 수 있습니다.');

const { version } = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
// 한글 사용자 이름을 흉내 낸 폴더에서 시험한다.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pii-guard-smoke-'));
const home = path.join(tmp, '홍길동');
fs.mkdirSync(path.join(home, '.claude'), { recursive: true });
const env = { ...process.env, HOME: home, PII_GUARD_USER_HOME: home, PII_GUARD_HOME: path.join(home, 'data'), PII_GUARD_CERT_DIR: path.join(tmp, 'certs'), PII_GUARD_NO_CLIPBOARD: '1' };
if (!realEnv) env.PII_GUARD_SKIP_SYS_ENV = '1';
for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'XDG_CONFIG_HOME']) delete env[name];

const run = (args, { input = '', status = 0 } = {}) => {
  const res = spawnSync(bin, args, { env, input, encoding: 'utf8', timeout: 60000, windowsHide: true });
  assert.equal(res.status, status, `${args.join(' ')} → ${res.status} ${res.signal || ''} ${res.error?.message || ''}\n${res.stdout}\n${res.stderr}`);
  return res.stdout;
};
const health = (port) => new Promise((resolve) => {
  http.get({ host: '127.0.0.1', port, path: '/__health', timeout: 2000 }, (res) => { res.resume(); resolve(res.statusCode); })
    .on('error', () => resolve(0));
});
const powershell = (script) => {
  const res = spawnSync('powershell', ['-NoProfile', '-Command', `[Console]::OutputEncoding=[Text.Encoding]::UTF8; ${script}`], { encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr);
  return res.stdout.trim();
};
const userPath = () => powershell("$k=Get-Item HKCU:\\Environment; $k.GetValueKind('Path').ToString() + '|' + $k.GetValue('Path','','DoNotExpandEnvironmentNames')");
const port = await new Promise((resolve) => {
  const probe = net.createServer().listen(0, '127.0.0.1', () => { const p = probe.address().port; probe.close(() => resolve(p)); });
});

const settings = path.join(home, '.claude', 'settings.json');
const original = { hooks: { UserPromptSubmit: [{ hooks: [{ type: 'command', command: 'herdr-hook' }] }] }, env: { HTTPS_PROXY: 'http://corp.local:8080' } };
fs.writeFileSync(settings, JSON.stringify(original));
let pathBefore = '';
if (realEnv) {
  powershell("New-ItemProperty HKCU:\\Environment -Name Path -PropertyType ExpandString -Force -Value '%USERPROFILE%\\bin;C:\\Users\\홍길동\\도구' | Out-Null");
  pathBefore = userPath();
}

try {
  assert.equal(run(['--version']).trim(), version);

  // 두 번 적용해도 훅은 하나만 있어야 한다.
  const init = ['init', '--port', String(port), '--agents', 'claude,codex', '--ides', 'none', '--set-user-env', '--add-path', '--proxy-env', '--shell-profile'];
  run(init);
  run(init);
  const applied = JSON.parse(fs.readFileSync(settings, 'utf8'));
  assert.equal(applied.hooks.UserPromptSubmit.length, 2, '기존 훅 1개 + 필터 훅 1개');
  assert.ok(applied.hooks.UserPromptSubmit[0].hooks[0].command.includes(path.basename(bin)));
  if (realEnv) assert.equal(userPath(), pathBefore.replace('|', `|${path.join(env.PII_GUARD_HOME, 'shims')};`), '한글 PATH와 %변수%를 보존해야 함');

  // 내장 검출 엔진과 훅
  const sample = path.join(home, '가상_명단.csv');
  fs.writeFileSync(sample, '성명,연락처\n김민수,010-2345-6789\n');
  assert.ok(!run(['scan', sample], { status: 2 }).includes('김민수'));
  const hook = run(['hook', '--agent', 'codex'], { input: JSON.stringify({ hookEventName: 'UserPromptSubmit', prompt: '김민수 씨 010-2345-6789' }) });
  assert.equal(JSON.parse(hook).decision, 'block', '프록시를 거치지 않는 앱에서는 훅이 막아야 함');

  // Codex가 읽는 실제 명령을 셸에서 실행해 공백 경로와 PowerShell 호출 구문까지 검사한다.
  const hookFile = path.join(home, '.codex', 'hooks.json');
  const codexHooks = () => JSON.parse(fs.readFileSync(hookFile, 'utf8')).hooks;
  const active = codexHooks();
  const command = active.UserPromptSubmit[0].hooks[0].command;
  assert.equal(active.PreToolUse[0].hooks[0].command, command);
  const win = process.platform === 'win32';
  const submit = (prompt) => {
    const result = spawnSync(win ? 'powershell.exe' : '/bin/sh',
      win ? ['-NoProfile', '-NonInteractive', '-Command', command] : ['-c', command],
      { env, input: JSON.stringify({ hook_event_name: 'UserPromptSubmit', prompt }), encoding: 'utf8', timeout: 15000, windowsHide: true });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  assert.deepEqual(submit('hello'), {});
  assert.equal(submit('010-2345-6789').decision, 'block');
  run(['off']);
  assert.deepEqual(codexHooks(), {});
  run(['init', '--preserve-profile']);
  assert.deepEqual(codexHooks(), {});

  // 보호 재개 시 훅 복원과 프록시 데몬 시작 및 종료
  run(['on']);
  assert.deepEqual(codexHooks(), active);
  assert.equal(await health(port), 200);
  const doctor = run(['doctor']);
  assert.ok(!doctor.includes('[WARN]'), doctor);
  run(['stop']);
  assert.equal(await health(port), 0, '종료 뒤에는 포트가 닫혀야 함');

  run(['uninstall']);
  assert.deepEqual(JSON.parse(fs.readFileSync(settings, 'utf8')), original, '제거하면 처음 설정과 같아야 함');
  if (realEnv) {
    assert.equal(userPath(), pathBefore);
    assert.equal(powershell("[string](Get-Item HKCU:\\Environment).GetValue('HTTPS_PROXY')"), '');
  }
  const leftovers = ['.bashrc', '.zshrc', '.profile'].map((f) => path.join(home, f)).filter((f) => fs.existsSync(f) && fs.readFileSync(f, 'utf8').includes('pii-agent-guard'));
  assert.deepEqual(leftovers, []);
  console.log(`[실행 검사 통과] ${path.basename(bin)} v${version} (${process.platform}/${process.arch}${realEnv ? ', 실제 환경변수 포함' : ''})`);
} finally {
  spawnSync(bin, ['stop'], { env, timeout: 20000 });
  fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
