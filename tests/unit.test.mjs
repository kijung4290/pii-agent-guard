// 단위 테스트: engine, policy, parser, hook(3종), installer(Herdr 훅 비파괴 병합·제거)
// 나오는 사람·번호는 모두 지어낸 가상 예시입니다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

// 격리된 임시 홈/설정 경로 사용 (실제 PC 설정에 영향 없음)
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pii-guard-unit-'));
process.env.PII_GUARD_HOME = path.join(tmpRoot, 'data');
process.env.PII_GUARD_CERT_DIR = path.join(tmpRoot, 'certs');
process.env.PII_GUARD_USER_HOME = path.join(tmpRoot, 'userhome');
fs.mkdirSync(process.env.PII_GUARD_USER_HOME, { recursive: true });

const { scanText, scanFile } = await import('../src/engine.mjs');
const {
  loadPolicy,
  setAction,
  setMode,
  addAlwaysBlock,
  addException,
} = await import('../src/policy.mjs');
const { decompressBody, extractInspectableContent, isInferencePath } = await import('../src/parser.mjs');
const { evaluateHook } = await import('../src/hook.mjs');
const {
  computeEnvRestorePlan,
  detectInstalledEnvironment,
  initAll,
  installLoginAutoStart,
  installUnixShellEnv,
  runDoctor,
  uninstallAll,
  uninstallLoginAutoStart,
  uninstallUnixShellEnv,
} = await import('../src/installer.mjs');
const { getPaths } = await import('../src/paths.mjs');

let failed = 0;
async function test(name, fn) {
  try {
    await fn();
    console.log('통과', name);
  } catch (err) {
    failed += 1;
    console.error('실패', name, '\n   ', err.stack || err.message);
  }
}

await test('정책 암호화 금고(AES-256-GCM)와 예외 지문(HMAC)은 원문을 디스크에 남기지 않음', async () => {
  addAlwaysBlock('원주행복센터');
  await addException('033-745-1234');
  const rawJson = fs.readFileSync(getPaths().policyFile, 'utf8');
  assert.ok(!rawJson.includes('원주행복센터'), '꼭 막을 말이 평문으로 저장되면 안 됨');
  assert.ok(!rawJson.includes('033-745-1234'), '예외 값이 평문으로 저장되면 안 됨');

  // 일반 모드에서는 예외 적용, 꼭 막을 말은 차단
  setMode('normal');
  let st = loadPolicy();
  assert.equal((await scanText('대표전화 033-745-1234 문의', st)).blocked, false);
  assert.equal((await scanText('원주행복센터 사업 계획', st)).blocked, true);

  // 엄격 모드에서는 예외 무시
  setMode('strict');
  st = loadPolicy();
  assert.equal((await scanText('대표전화 033-745-1234 문의', st)).blocked, true);

  setMode('welfare');
});

await test('파서: 추론 경로 판별, gzip/br 해제, 메타 제외 및 tool_result/이미지 추출', () => {
  assert.equal(isInferencePath('/v1/messages?beta=true'), true);
  assert.equal(isInferencePath('/backend-api/codex/responses'), true);
  assert.equal(isInferencePath('/api/event_logging/v2/batch'), false);

  const sample = JSON.stringify({
    messages: [
      { role: 'system', content: '홍길동 시스템 지침' },
      {
        role: 'user',
        content: [
          { type: 'text', text: '<system-reminder>내부 메타 박영희</system-reminder>' },
          { type: 'text', text: '김민수 씨 010-2345-6789' },
          { type: 'image', source: { type: 'base64', data: 'A'.repeat(300) } },
        ],
      },
    ],
  });
  const gz = zlib.gzipSync(Buffer.from(sample, 'utf8'));
  const br = zlib.brotliCompressSync(Buffer.from(sample, 'utf8'));
  assert.equal(decompressBody(gz, 'gzip').text, sample);
  assert.equal(decompressBody(br, 'br').text, sample);
  assert.equal(decompressBody(Buffer.from([0x01, 0x02, 0xff]), 'gzip').unread, true);

  const extracted = extractInspectableContent(sample);
  assert.equal(extracted.images >= 1, true);
  assert.ok(extracted.texts.some((t) => t.includes('김민수')));
  assert.ok(!extracted.texts.some((t) => t.includes('내부 메타')));
  assert.ok(!extracted.texts.some((t) => t.includes('홍길동')));
});

await test('3종 에이전트 공용 Hook: block 모드 차단 + Antigravity mask 모드 가린 사본 자동 전환', async () => {
  process.env.PII_GUARD_NO_CLIPBOARD = '1';
  setAction('block');
  const st = loadPolicy();
  const piiPrompt = '김민수 씨 연락처 010-2345-6789 정리해줘';

  // Claude Code (block)
  const c1 = await evaluateHook('claude', { hookEventName: 'UserPromptSubmit', prompt: piiPrompt }, st);
  assert.equal(c1.blocked, true);
  assert.equal(c1.exitCode, 2);
  assert.ok(c1.stderr.includes('[이름1]'));

  const cOk = await evaluateHook('claude', { hookEventName: 'UserPromptSubmit', prompt: '오늘 회의 안건 정리해줘' }, st);
  assert.equal(cOk.blocked, false);
  assert.equal(cOk.exitCode, 0);

  // Codex (block)
  const x1 = await evaluateHook('codex', { hookEventName: 'UserPromptSubmit', prompt: piiPrompt }, st);
  assert.equal(x1.blocked, true);
  assert.equal(JSON.parse(x1.stdout).decision, 'block');

  // Antigravity PreInvocation
  const a1 = await evaluateHook('antigravity', { hookEventName: 'PreInvocation', invocationNum: 0, lastUserInput: piiPrompt }, st);
  assert.equal(a1.blocked, true);
  const a1Json = JSON.parse(a1.stdout);
  assert.equal(a1Json.terminationBehavior, 'terminate');
  assert.ok(a1Json.injectSteps[0].errorMessage.userMessage.includes('[이름1]'));

  // 한글 경로 가상 CSV 파일 PreToolUse 차단 (block)
  const csvPath = path.join(tmpRoot, '가상_상담명단.csv');
  fs.writeFileSync(csvPath, '성명,연락처\n김민수,010-2345-6789\n', 'utf8');

  const fRes = await scanFile(csvPath, st);
  assert.equal(fRes.blocked, true);

  const a2 = await evaluateHook('antigravity', { hookEventName: 'PreToolUse', toolCall: { name: 'read_file', args: { Path: csvPath } } }, st);
  assert.equal(a2.blocked, true);
  assert.equal(JSON.parse(a2.stdout).decision, 'deny');

  const x2 = await evaluateHook('codex', { hookEventName: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: csvPath } }, st);
  assert.equal(x2.blocked, true);
  assert.equal(JSON.parse(x2.stdout).hookSpecificOutput.permissionDecision, 'deny');

  // mask 모드: Antigravity read_file은 가린 임시 사본으로 자동 리다이렉트
  setAction('mask');
  const stMask = loadPolicy();
  const aMask = await evaluateHook('antigravity', { hookEventName: 'PreToolUse', toolCall: { name: 'read_file', args: { Path: csvPath } } }, stMask);
  assert.equal(aMask.blocked, false);
  const aMaskJson = JSON.parse(aMask.stdout);
  assert.equal(aMaskJson.decision, 'allow');
  assert.ok(aMaskJson.overwrite?.Path && fs.existsSync(aMaskJson.overwrite.Path));
  const maskedContent = fs.readFileSync(aMaskJson.overwrite.Path, 'utf8');
  assert.ok(!maskedContent.includes('김민수') && !maskedContent.includes('010-2345-6789'), '원문이 남으면 안 됨');
  assert.ok(maskedContent.includes('[이름1]') && maskedContent.includes('[전화번호1]'));
  fs.unlinkSync(aMaskJson.overwrite.Path);
});

await test('설치기 비파괴적 병합: 기존 Herdr 상태 훅 보존 및 uninstall 정밀 제거', async () => {
  const paths = getPaths();
  fs.mkdirSync(path.dirname(paths.claudeSettings), { recursive: true });
  const existingHerdrHook = {
    hooks: [{ type: 'command', command: 'herdr-hook --report-state' }],
  };
  fs.writeFileSync(paths.claudeSettings, JSON.stringify({
    hooks: {
      UserPromptSubmit: [existingHerdrHook],
    },
    customSetting: 'keep-me',
  }, null, 2));

  initAll({ mode: 'welfare', port: 19991 });

  const afterInit = JSON.parse(fs.readFileSync(paths.claudeSettings, 'utf8'));
  assert.equal(afterInit.customSetting, 'keep-me');
  assert.equal(afterInit.hooks.UserPromptSubmit.length, 2, '기존 Herdr 훅과 우리 훅이 함께 존재해야 함');
  assert.ok(afterInit.hooks.UserPromptSubmit[0].hooks[0].command.includes('pii-guard-entry.mjs'), '우리 훅이 최우선(0번)');
  assert.equal(afterInit.hooks.UserPromptSubmit[1].hooks[0].command, 'herdr-hook --report-state', 'Herdr 훅 보존');
  assert.equal(afterInit.env.HTTPS_PROXY, 'http://127.0.0.1:19991');

  const doc = await runDoctor({ running: true, proxyUrl: 'http://127.0.0.1:19991', pid: 1234 });
  assert.ok(doc.checks.every((c) => c.ok), JSON.stringify(doc.checks));

  uninstallAll();
  const afterUninstall = JSON.parse(fs.readFileSync(paths.claudeSettings, 'utf8'));
  assert.equal(afterUninstall.customSetting, 'keep-me');
  assert.equal(afterUninstall.hooks.UserPromptSubmit.length, 1);
  assert.equal(afterUninstall.hooks.UserPromptSubmit[0].hooks[0].command, 'herdr-hook --report-state', '제거 후에도 Herdr 훅 보존');
  assert.equal(afterUninstall.env, undefined, '우리 env만 제거됨');
});

await test('다중 IDE 네이티브 상태바 확장 · 맞춤 프로필 선택 · widget-dock.json 동기화', async () => {
  process.env.PII_GUARD_SKIP_SYS_ENV = '1';
  const paths = getPaths();
  const ideExtRoots = [
    path.join(paths.userHome, '.vscode', 'extensions'),
    path.join(paths.userHome, '.antigravity', 'extensions'),
    path.join(paths.userHome, '.antigravity-ide', 'extensions'),
    path.join(paths.userHome, '.cursor', 'extensions'),
    path.join(paths.userHome, '.windsurf', 'extensions'),
  ];
  for (const dir of ideExtRoots) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'extensions.json'), '[]', 'utf8');
  }

  // 1) 감지 테스트
  const detected = detectInstalledEnvironment(paths);
  assert.ok(detected.ides.includes('vscode') && detected.ides.includes('antigravity') && detected.ides.includes('cursor') && detected.ides.includes('windsurf'));

  // 2) 맞춤 선택: Claude + Antigravity만, IDE는 vscode + antigravity만, 전역 프록시 env 끔, 슬림 상태바
  const res = initAll({
    mode: 'welfare',
    port: 19992,
    agents: ['claude', 'antigravity'],
    ides: ['vscode', 'antigravity'],
    dockApps: ['herdr', 'terminal'],
    widgetStyle: 'statusbar',
    dockCorner: 'BottomLeft',
    setUserEnv: true,
    addPath: true,
    setProxyEnv: false,
    shellProfile: false,
    hideOnNativeIde: true,
  });

  assert.equal(res.claude.skipped, undefined);
  assert.equal(res.codex.skipped, true, '선택하지 않은 Codex는 건너뛰어야 함');
  assert.equal(res.antigravity.skipped, undefined);
  assert.equal(res.userEnv.addPath, true);
  assert.equal(res.userEnv.setProxyEnv, false);
  assert.deepEqual(res.installedNativeIdes.sort(), ['antigravity', 'vscode']);

  // VS Code + Antigravity 양쪽 확장 폴더 및 extensions.json 등록 확인
  for (const dir of [ideExtRoots[0], ideExtRoots[1], ideExtRoots[2]]) {
    const extList = JSON.parse(fs.readFileSync(path.join(dir, 'extensions.json'), 'utf8'));
    assert.ok(extList.some((e) => e.identifier?.id === 'local.pii-agent-guard-statusbar'), `${dir}에 확장 등록 필요`);
  }
  // 선택하지 않은 Cursor / Windsurf는 미설치 확인
  for (const dir of [ideExtRoots[3], ideExtRoots[4]]) {
    const extList = JSON.parse(fs.readFileSync(path.join(dir, 'extensions.json'), 'utf8'));
    assert.equal(extList.length, 0);
  }

  // widget-dock.json 동기화 확인
  const dock = JSON.parse(fs.readFileSync(res.widgetDockFile, 'utf8'));
  assert.equal(dock.widgetStyle, 'statusbar');
  assert.equal(dock.dockCorner, 'BottomLeft');
  assert.deepEqual(dock.dockApps, ['herdr', 'terminal']);
  assert.equal(dock.hideOnNativeIde, true);
  assert.deepEqual(dock.installedNativeIdes.sort(), ['antigravity', 'vscode']);

  // 3) preserveProfile: 업데이트 재적용 시 기존 맞춤 선택 보존
  const res2 = initAll({ preserveProfile: true });
  assert.deepEqual(res2.profile.agents, ['claude', 'antigravity']);
  assert.equal(res2.profile.setProxyEnv, false);
  assert.equal(res2.profile.widgetStyle, 'statusbar');

  // doctor가 선택 안 한 Codex를 경고하지 않아야 함
  const doc = await runDoctor({ running: true, proxyUrl: 'http://127.0.0.1:19992', pid: 4321 });
  assert.ok(doc.checks.every((c) => c.ok), JSON.stringify(doc.checks));

  // 전체 제거 시 모든 IDE 확장이 깨끗이 제거되어야 함
  uninstallAll();
  for (const dir of ideExtRoots) {
    const extList = JSON.parse(fs.readFileSync(path.join(dir, 'extensions.json'), 'utf8'));
    assert.equal(extList.length, 0, `${dir}에서 확장 제거 필요`);
  }
  delete process.env.PII_GUARD_SKIP_SYS_ENV;
});

await test('환경변수 스냅샷 정밀 원복: 다른 로컬 프록시·기존 CA·사용자 변경·PATH 순서 보존', () => {
  const snapshot = {
    shimsDir: 'C:\\Users\\Test\\AppData\\Local\\pii-agent-guard\\shims',
    original: {
      HTTPS_PROXY: { existed: true, value: 'http://corp-proxy.local:8080' },
      HTTP_PROXY: { existed: false, value: null },
      NO_PROXY: { existed: false, value: null },
      NODE_EXTRA_CA_CERTS: { existed: true, value: 'C:\\corp\\root.pem' },
      SSL_CERT_FILE: { existed: false, value: null },
      CODEX_CA_CERTIFICATE: { existed: false, value: null },
    },
    applied: {
      HTTPS_PROXY: 'http://127.0.0.1:18765',
      HTTP_PROXY: 'http://127.0.0.1:18765',
      NO_PROXY: 'localhost,127.0.0.1,::1,*.local',
      NODE_EXTRA_CA_CERTS: 'C:\\Users\\Test\\AppData\\Local\\pii-agent-guard\\certs\\ca.pem',
      SSL_CERT_FILE: 'C:\\Users\\Test\\AppData\\Local\\pii-agent-guard\\certs\\ca-bundle.pem',
      CODEX_CA_CERTIFICATE: 'C:\\Users\\Test\\AppData\\Local\\pii-agent-guard\\certs\\ca-bundle.pem',
    },
  };

  // 사용자가 HTTP_PROXY만 다른 로컬 프록시(127.0.0.1:4000)로 바꾼 상황
  const currentEnv = {
    Path: 'C:\\Users\\Test\\AppData\\Local\\pii-agent-guard\\shims;C:\\Tools;C:\\Program Files\\nodejs',
    HTTPS_PROXY: 'http://127.0.0.1:18765',
    HTTP_PROXY: 'http://127.0.0.1:4000',
    NO_PROXY: 'localhost,127.0.0.1,::1,*.local',
    NODE_EXTRA_CA_CERTS: 'C:\\Users\\Test\\AppData\\Local\\pii-agent-guard\\certs\\ca.pem',
    SSL_CERT_FILE: 'C:\\Users\\Test\\AppData\\Local\\pii-agent-guard\\certs\\ca-bundle.pem',
    CODEX_CA_CERTIFICATE: 'C:\\Users\\Test\\AppData\\Local\\pii-agent-guard\\certs\\ca-bundle.pem',
  };

  const plan = computeEnvRestorePlan(currentEnv, snapshot);
  assert.equal(plan.actions.HTTPS_PROXY, 'http://corp-proxy.local:8080', '설치 전 원래 프록시 복원');
  assert.equal(plan.actions.NODE_EXTRA_CA_CERTS, 'C:\\corp\\root.pem', '설치 전 원래 CA 복원');
  assert.equal(plan.actions.SSL_CERT_FILE, null, '원래 없던 변수는 삭제');
  assert.equal(Object.prototype.hasOwnProperty.call(plan.actions, 'HTTP_PROXY'), false, '사용자가 바꾼 127.0.0.1:4000은 건드리면 안 됨');
  assert.ok(plan.skipped.includes('HTTP_PROXY'));
  assert.equal(plan.nextPath, 'C:\\Tools;C:\\Program Files\\nodejs', 'shims만 제거하고 기존 PATH 순서 유지');

  // 구버전(스냅샷 없음) 폴백에서도 다른 로컬 프록시(127.0.0.1:4000)는 보존해야 함
  const fbPlan = computeEnvRestorePlan(
    { HTTPS_PROXY: 'http://127.0.0.1:4000', HTTP_PROXY: 'http://127.0.0.1:18765' },
    null,
    { proxyUrl: 'http://127.0.0.1:18765' },
  );
  assert.equal(Object.prototype.hasOwnProperty.call(fbPlan.actions, 'HTTPS_PROXY'), false);
  assert.equal(fbPlan.actions.HTTP_PROXY, null);
});

await test('macOS · Linux 셸 프로필(~/.zshrc·~/.bashrc) 및 로그인 자동실행(LaunchAgent·XDG) 생성/제거', () => {
  process.env.PII_GUARD_SKIP_SYS_ENV = '1';
  const paths = getPaths();
  const zshrc = path.join(paths.userHome, '.zshrc');
  fs.writeFileSync(zshrc, '# 기존 사용자 설정\nexport EDITOR=vim\n', 'utf8');

  const fakeCa = { caCertFile: '/tmp/ca.pem', caBundleFile: '/tmp/ca-bundle.pem' };
  const updated = installUnixShellEnv(paths, 'http://127.0.0.1:18765', fakeCa, {
    addPath: true,
    setProxyEnv: true,
    shellProfile: true,
  }, 'darwin');
  assert.ok(updated.includes(zshrc));
  const content = fs.readFileSync(zshrc, 'utf8');
  assert.ok(content.includes('export EDITOR=vim'), '기존 사용자 설정 보존');
  assert.ok(content.includes('HTTPS_PROXY="http://127.0.0.1:18765"'));
  assert.ok(content.includes('CODEX_CA_CERTIFICATE="/tmp/ca-bundle.pem"'));
  assert.ok(content.includes('# >>> pii-agent-guard >>>'));

  // 전역 프록시 해제 시 블록에서 HTTPS_PROXY가 빠져야 함
  installUnixShellEnv(paths, 'http://127.0.0.1:18765', fakeCa, {
    addPath: true,
    setProxyEnv: false,
    shellProfile: false,
  }, 'darwin');
  const contentNoProxy = fs.readFileSync(zshrc, 'utf8');
  assert.ok(!contentNoProxy.includes('HTTPS_PROXY='));
  assert.ok(contentNoProxy.includes('__pii_shims='));

  uninstallUnixShellEnv(paths);
  const restored = fs.readFileSync(zshrc, 'utf8');
  assert.ok(restored.includes('export EDITOR=vim'));
  assert.ok(!restored.includes('pii-agent-guard'));

  // macOS LaunchAgent plist 생성 및 제거
  const plist = installLoginAutoStart(paths, 'darwin');
  assert.ok(typeof plist === 'string' && fs.existsSync(plist));
  assert.ok(fs.readFileSync(plist, 'utf8').includes('com.pii-agent-guard.daemon'));
  assert.equal(uninstallLoginAutoStart(paths, 'darwin'), true);
  assert.equal(fs.existsSync(plist), false);

  // Linux XDG autostart desktop 생성 및 제거
  const desktop = installLoginAutoStart(paths, 'linux');
  assert.ok(typeof desktop === 'string' && fs.existsSync(desktop));
  assert.ok(fs.readFileSync(desktop, 'utf8').includes('[Desktop Entry]'));
  assert.equal(uninstallLoginAutoStart(paths, 'linux'), true);
  assert.equal(fs.existsSync(desktop), false);
  delete process.env.PII_GUARD_SKIP_SYS_ENV;
});

await test('실시간 업데이터: 모의 GitHub Releases SHA-256 검증 교체 및 변조 차단', async () => {
  const http = await import('node:http');
  const { checkForUpdate, applyUpdate, getPlatformAssetName, sha256Buffer } = await import('../src/updater.mjs');

  assert.equal(getPlatformAssetName('win32', 'x64'), 'pii-guard.exe');
  assert.equal(getPlatformAssetName('darwin', 'arm64'), 'pii-guard-darwin-arm64');
  assert.equal(getPlatformAssetName('darwin', 'x64'), 'pii-guard-darwin-x64');
  assert.equal(getPlatformAssetName('linux', 'x64'), 'pii-guard-linux-x64');

  const binName = getPlatformAssetName();
  const fakeNewBin = Buffer.from('FAKE_NEW_EXE_v9_9_9');
  const goodHash = sha256Buffer(fakeNewBin);
  let serveBadHash = false;

  const mockGh = http.createServer((req, res) => {
    const port = mockGh.address().port;
    if (req.url === '/releases/latest') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        tag_name: 'v9.9.9',
        html_url: `http://127.0.0.1:${port}/release`,
        assets: [
          { name: binName, browser_download_url: `http://127.0.0.1:${port}/${binName}`, size: fakeNewBin.length },
          { name: 'SHA256SUMS.txt', browser_download_url: `http://127.0.0.1:${port}/SHA256SUMS.txt` },
        ],
      }));
      return;
    }
    if (req.url === `/${binName}`) {
      res.writeHead(200);
      res.end(fakeNewBin);
      return;
    }
    if (req.url === '/SHA256SUMS.txt') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`${serveBadHash ? '0'.repeat(64) : goodHash}  ${binName}\n`);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((r) => mockGh.listen(0, '127.0.0.1', r));
  const port = mockGh.address().port;
  const apiUrl = `http://127.0.0.1:${port}/releases/latest`;
  const fakeTarget = path.join(tmpRoot, 'mock-pii-guard.exe');
  fs.writeFileSync(fakeTarget, 'OLD_EXE_v0_2_0');

  try {
    const info = await checkForUpdate({ apiUrl });
    assert.equal(info.hasUpdate, true);
    assert.equal(info.latestVersion, '9.9.9');

    // 변조된 체크섬은 반드시 실패해야 함
    serveBadHash = true;
    await assert.rejects(() => applyUpdate({ apiUrl, targetExe: fakeTarget, skipRestart: true }), /SHA-256 무결성 검증 실패/);
    assert.equal(fs.readFileSync(fakeTarget, 'utf8'), 'OLD_EXE_v0_2_0', '검증 실패 시 원본 보존');

    // 정상 체크섬은 원자적 교체 성공
    serveBadHash = false;
    const res = await applyUpdate({ apiUrl, targetExe: fakeTarget, skipRestart: true });
    assert.equal(res.updated, true);
    assert.equal(fs.readFileSync(fakeTarget, 'utf8'), 'FAKE_NEW_EXE_v9_9_9');
    assert.equal(fs.readFileSync(`${fakeTarget}.old`, 'utf8'), 'OLD_EXE_v0_2_0');
  } finally {
    mockGh.close();
  }
});

fs.rmSync(tmpRoot, { recursive: true, force: true });
if (failed) {
  console.error(`\n실패 ${failed}건`);
  process.exit(1);
}
console.log('\n단위 테스트 모두 통과');
