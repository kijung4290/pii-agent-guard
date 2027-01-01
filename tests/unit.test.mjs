// 단위 테스트: engine, policy, parser, hook(3종), installer(Herdr 훅 비파괴 병합·제거)
// 나오는 사람·번호는 모두 지어낸 가상 예시입니다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn, spawnSync } from 'node:child_process';

// 격리된 임시 홈/설정 경로 사용 (실제 PC 설정에 영향 없음)
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pii-guard-unit-'));
process.env.PII_GUARD_HOME = path.join(tmpRoot, 'data');
process.env.PII_GUARD_CERT_DIR = path.join(tmpRoot, 'certs');
process.env.PII_GUARD_USER_HOME = path.join(tmpRoot, 'userhome');
// 시험을 돌리는 PC의 환경변수·로그인 자동 실행·실행 중인 위젯을 건드리지 않는다.
process.env.PII_GUARD_SKIP_SYS_ENV = '1';
fs.mkdirSync(process.env.PII_GUARD_USER_HOME, { recursive: true });

const { scanText, scanFile } = await import('../src/engine.mjs');
const {
  loadPolicy,
  setEnabled,
  setAction,
  setMode,
  addAlwaysBlock,
  addException,
  todayKey,
} = await import('../src/policy.mjs');
const { decompressBody, extractInspectableContent, isInferencePath, maskInspectableContent, splitMeta } = await import('../src/parser.mjs');
const { evaluateHook, extractAtMentionedFiles } = await import('../src/hook.mjs');
const {
  computeEnvRestorePlan,
  detectInstalledEnvironment,
  initAll,
  installClaudeConfig,
  installCodexConfig,
  installLoginAutoStart,
  installShellAutoStart,
  installShims,
  installUnixShellEnv,
  readWindowsUserEnvMap,
  runDoctor,
  uninstallAll,
  uninstallClaudeConfig,
  uninstallCodexConfig,
  uninstallLoginAutoStart,
  uninstallShellAutoStart,
  uninstallUnixShellEnv,
  writeWindowsUserEnvChanges,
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

await test('@파일 멘션 사전 검사: Antigravity 가린 사본 자동 생성(조사·공백경로 포함) 및 Claude/Codex block 차단', async () => {
  process.env.PII_GUARD_NO_CLIPBOARD = '1';
  const workDir = path.join(tmpRoot, 'at-mention-test');
  const subDir = path.join(workDir, '공백 폴더');
  fs.mkdirSync(subDir, { recursive: true });

  const piiCsv = path.join(workDir, '가상_상담명단.csv');
  const spaceTxt = path.join(subDir, '가상 메모.txt');
  const cleanTxt = path.join(workDir, '안건.txt');
  fs.writeFileSync(piiCsv, '성명,연락처\n김민수,010-2345-6789\n', 'utf8');
  fs.writeFileSync(spaceTxt, '박영희 선생님 010-9876-5432 상담 기록\n', 'utf8');
  fs.writeFileSync(cleanTxt, '이번 주 회의 안건: 행사 일정 조율\n', 'utf8');

  // 1) 파싱 정확도: 조사 붙은 경로, 공백 따옴표 경로 인식 / 이메일·존재하지 않는 @토큰 제외
  const parsed = extractAtMentionedFiles('user@example.com 말고 @가상_상담명단.csv를 보고 @"공백 폴더/가상 메모.txt"와 @없는파일.txt 비교해줘', workDir);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].absPath, piiCsv);
  assert.equal(parsed[1].absPath, spaceTxt);

  // 2) Antigravity mask 모드: @파일에 개인정보가 있으면 원문 전송 중지 + 가린 사본 생성 + @사본경로 안내
  setAction('mask');
  const stMask = loadPolicy();
  const agyAt = await evaluateHook('antigravity', {
    hookEventName: 'PreInvocation',
    invocationNum: 0,
    cwd: workDir,
    lastUserInput: '@가상_상담명단.csv를 보고 @"공백 폴더/가상 메모.txt" 요약해줘',
  }, stMask);
  assert.equal(agyAt.blocked, true);
  assert.equal(agyAt.maskedFiles.length, 2);
  const agyMsg = JSON.parse(agyAt.stdout).injectSteps[0].errorMessage.userMessage;
  assert.ok(agyMsg.includes('가상_상담명단.csv') && agyMsg.includes('가상 메모.txt'));
  for (const mf of agyAt.maskedFiles) {
    assert.ok(fs.existsSync(mf), '가린 사본 파일 존재 확인');
    const txt = fs.readFileSync(mf, 'utf8');
    assert.ok(!txt.includes('김민수') && !txt.includes('박영희') && !txt.includes('010-2345-6789'));
    assert.ok(txt.includes('[이름1]') && txt.includes('[전화번호1]'));
    assert.ok(agyMsg.includes(mf), '안내 메시지에 가린 사본 경로 포함');
    fs.unlinkSync(mf);
  }

  // 3) 깨끗한 @파일과 없는 @파일은 오탐 차단 없이 통과
  const agyClean = await evaluateHook('antigravity', {
    hookEventName: 'PreInvocation',
    invocationNum: 0,
    cwd: workDir,
    lastUserInput: '@안건.txt와 @types/node 참고해서 정리해줘',
  }, stMask);
  assert.equal(agyClean.blocked, false);

  // 4) block 모드: Antigravity·Claude·Codex 모두 사본 생성 없이 즉시 차단
  setAction('block');
  const stBlock = loadPolicy();
  const agyBlk = await evaluateHook('antigravity', {
    hookEventName: 'PreInvocation',
    invocationNum: 0,
    cwd: workDir,
    lastUserInput: '@가상_상담명단.csv 정리해줘',
  }, stBlock);
  assert.equal(agyBlk.blocked, true);
  assert.equal(agyBlk.maskedFiles.length, 0);

  const claudeBlk = await evaluateHook('claude', {
    hookEventName: 'UserPromptSubmit',
    cwd: workDir,
    prompt: '@가상_상담명단.csv 분석해줘',
  }, stBlock);
  assert.equal(claudeBlk.blocked, true);
  assert.equal(claudeBlk.exitCode, 2);
  assert.ok(claudeBlk.stderr.includes('가상_상담명단.csv'));

  const codexBlk = await evaluateHook('codex', {
    hookEventName: 'UserPromptSubmit',
    cwd: workDir,
    prompt: '@가상_상담명단.csv 분석해줘',
  }, stBlock);
  assert.equal(codexBlk.blocked, true);
  assert.equal(JSON.parse(codexBlk.stdout).decision, 'block');

  setAction('mask');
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

await test('Codex 보호 중지와 재개 시 기존 혼합 그룹 보존, 이전 명령 교체, 훅 중복 방지', async () => {
  const paths = getPaths();
  const file = paths.codexHooks;
  const read = () => JSON.parse(fs.readFileSync(file, 'utf8'));
  const other = { type: 'command', command: 'herdr-hook --report-state' };
  const legacy = { type: 'command', command: '"C:\\PII Agent Guard\\pii-guard.exe" hook --agent codex' };
  const status = { type: 'command', command: '"C:\\PII Agent Guard\\pii-guard.exe" status' };
  const original = {
    description: '그대로 유지',
    hooks: { UserPromptSubmit: [{ hooks: [other, status] }], Stop: [{ hooks: [other] }] },
  };
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(original));
  setEnabled(false);
  setEnabled(true);
  assert.deepEqual(read(), original, '설치 없이 토글한 경우 새 훅을 추가하지 않음');

  const old = read();
  old.hooks.UserPromptSubmit[0].hooks.unshift(legacy);
  old.hooks.PreToolUse = [{ matcher: 'Read|Bash|Grep', hooks: [legacy] }];
  fs.writeFileSync(file, JSON.stringify(old));
  setEnabled(false);
  setEnabled(false);
  assert.deepEqual(read(), original);
  assert.equal((await evaluateHook('codex', { prompt: '010-0000-0000' })).stdout, '{}');

  // 보호 중지 중 업데이트해도 훅을 다시 등록하지 않는다.
  const result = initAll({ preserveProfile: true, ides: [] });
  assert.equal(result.codex.paused, true);
  assert.deepEqual(read(), original);
  const doctor = await runDoctor({ running: true });
  assert.equal(doctor.checks.find((c) => c.name === 'Codex 훅 설정').ok, true);
  setEnabled(true);
  const active = read();
  assert.deepEqual(active.hooks.UserPromptSubmit[0], original.hooks.UserPromptSubmit[0]);
  assert.equal(active.hooks.UserPromptSubmit.length, 2);
  assert.equal(active.hooks.PreToolUse.length, 1);
  const handler = active.hooks.UserPromptSubmit[1].hooks[0];
  assert.deepEqual(active.hooks.PreToolUse[0].hooks, [handler]);
  assert.equal(handler.statusMessage, '개인정보 검사');
  assert.equal(handler.command.startsWith('& '), process.platform === 'win32');
  assert.match(handler.command, /hook --agent codex$/);
  setEnabled(true);
  assert.deepEqual(read(), active);
  setEnabled(false);
  uninstallCodexConfig(paths);
  setEnabled(true);
  assert.deepEqual(read(), original, '중지한 채 제거하면 다시 켜도 복원하지 않음');
  uninstallAll();
});

await test('Codex 보호 중지 상태로 처음 설치한 뒤 복원하고 손상된 설정은 덮어쓰지 않음', async () => {
  const paths = getPaths();
  fs.rmSync(paths.codexHooks, { force: true });
  setEnabled(false);
  installCodexConfig(paths, false);
  assert.equal(fs.existsSync(paths.codexHooks), false);
  setEnabled(true);
  assert.ok(JSON.parse(fs.readFileSync(paths.codexHooks, 'utf8')).hooks.PreToolUse.length);
  for (const raw of ['{', '[]', '{"hooks":{"PreToolUse":{}}}']) {
    fs.writeFileSync(paths.codexHooks, raw);
    assert.throws(() => installCodexConfig(paths, false));
    assert.equal(fs.readFileSync(paths.codexHooks, 'utf8'), raw);
  }
  fs.rmSync(paths.codexHooks);
});

await test('다중 IDE 네이티브 상태바 확장 · 맞춤 프로필 선택 · widget-dock.json 동기화', async () => {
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
  setEnabled(false);
  setEnabled(true);
  assert.equal(fs.existsSync(paths.codexHooks), false, 'Codex를 제외했다면 토글해도 훅 파일을 만들지 않음');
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

  // Ubuntu처럼 ~/.profile이 ~/.bashrc를 다시 부르는 환경에서 상태 안내가 두 번 나오지 않아야 함
  fs.rmSync(zshrc, { force: true });
  for (const name of ['.bashrc', '.profile']) fs.writeFileSync(path.join(paths.userHome, name), '# 기존\n');
  installUnixShellEnv(paths, 'http://127.0.0.1:18765', fakeCa, {}, 'linux');
  const count = (name) => fs.readFileSync(path.join(paths.userHome, name), 'utf8').split(' ensure').length - 1;
  assert.deepEqual([count('.bashrc'), count('.profile')], [1, 0]);
  assert.ok(fs.readFileSync(path.join(paths.userHome, '.profile'), 'utf8').includes('HTTPS_PROXY='));
  uninstallUnixShellEnv(paths);
  for (const name of ['.bashrc', '.profile']) {
    assert.equal(fs.readFileSync(path.join(paths.userHome, name), 'utf8'), '# 기존\n');
    fs.rmSync(path.join(paths.userHome, name));
  }
});

const PII = '김민수 씨 010-2345-6789';

await test('자동 메타 안팎의 사용자 자료(@파일 첨부·작업 중 메시지·메타 뒤의 글)는 빠짐없이 가림', async () => {
  setMode('welfare');
  setAction('mask');
  const st = loadPolicy();
  const run = async (content) => {
    const body = JSON.stringify({ messages: [{ role: 'user', content }] });
    const { texts } = extractInspectableContent(body);
    const masked = await maskInspectableContent(body, async (chunk) => {
      const r = await scanText(chunk, st);
      return { changed: r.blocked, masked: r.masked };
    });
    return { found: texts.some((t) => t.includes('김민수')), output: JSON.parse(masked.output).messages[0].content, raw: masked.output };
  };
  const reminder = (text) => `<system-reminder>\n${text}\n</system-reminder>`;
  const leaks = {
    '메타 뒤에 이어진 글': `${reminder('오늘 날짜 안내')}\n${PII} 정리해줘`,
    '여러 메타 뒤의 글': `<environment_context>\n<cwd>C:/a</cwd>\n</environment_context>\n${reminder('안내')}\n${PII}`,
    '@파일 첨부': reminder(`Result of calling the Read tool:\n1\t성명,연락처\n2\t${PII}`),
    '줄 번호가 붙은 파일 내용': reminder(`Note: 상담.csv\n   12→${PII}`),
    '작업 중에 보낸 메시지': reminder(`The user sent a new message while you were working:\n${PII}`),
    '닫히지 않은 태그': `<system-reminder>${PII}`,
    'AGENTS.md 뒤의 글': `# AGENTS.md instructions\n<INSTRUCTIONS>지침</INSTRUCTIONS>\n${PII}`,
  };
  for (const [name, content] of Object.entries(leaks)) {
    const res = await run(content);
    assert.ok(res.found, `${name}: 차단 모드 검사 대상에 들어가야 함`);
    assert.ok(!res.raw.includes('김민수') && !res.raw.includes('010-2345-6789'), `${name}: 원문이 남으면 안 됨`);
  }
  // 매 요청에 붙는 지침·문맥은 그대로 둔다(가리면 지침이 훼손되고, 차단 모드에서는 모든 요청이 막힘)
  const context = reminder(`As you answer the user's questions, you can use the following context:\n# claudeMd\n1\t담당 ${PII}`);
  const kept = await run(`${context}\n오늘 할 일 알려줘`);
  assert.equal(kept.found, false);
  assert.equal(kept.output, `${context}\n오늘 할 일 알려줘`);
  // 나눈 조각을 이으면 원문과 같아야 함
  for (const text of ['', '  ', '글', ...Object.values(leaks)]) assert.equal(splitMeta(text).map((p) => p.text).join(''), text);
});

await test('가림전송 모드: 프록시를 거치지 않는 앱에서는 훅이 직접 차단', async () => {
  setAction('mask');
  const st = loadPolicy();
  const saved = Object.fromEntries(['HTTPS_PROXY', 'https_proxy'].map((k) => [k, process.env[k]]));
  const ask = (agent) => evaluateHook(agent, { hookEventName: 'UserPromptSubmit', prompt: PII }, st);
  try {
    for (const k of Object.keys(saved)) delete process.env[k];
    assert.equal((await ask('codex')).blocked, true);
    assert.equal((await ask('claude')).blocked, true);
    process.env.HTTPS_PROXY = 'http://127.0.0.1:4000';
    assert.equal((await ask('codex')).blocked, true, '다른 로컬 프록시는 이 제품이 아님');
    process.env.HTTPS_PROXY = `http://127.0.0.1:${st.prefs.proxyPort}`;
    assert.equal((await ask('codex')).blocked, false, '프록시가 가리므로 통과');
    assert.equal((await ask('claude')).blocked, false);
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

await test('settings.json: 확장자 없는 실행본의 훅도 중복 없이 제거하고, 설치 전 env 값을 되돌림', () => {
  const paths = getPaths();
  fs.mkdirSync(path.dirname(paths.claudeSettings), { recursive: true });
  const unixHooks = ['/home/u/.local/bin/pii-guard', '/Users/u/Downloads/pii-guard-darwin-arm64', 'C:\\Users\\u\\Downloads\\pii-guard (1).exe']
    .map((file) => ({ hooks: [{ type: 'command', command: `"${file}" hook --agent claude` }] }));
  const otherHook = { hooks: [{ type: 'command', command: 'notify --name my-pii-guard-notes' }] };
  const before = { HTTPS_PROXY: 'http://corp-proxy.local:8080', NODE_EXTRA_CA_CERTS: '/corp/root.pem', FOO: '1' };
  fs.writeFileSync(paths.claudeSettings, JSON.stringify({ hooks: { UserPromptSubmit: [...unixHooks, otherHook] }, env: before }));
  const ca = { caCertFile: paths.caCertFile, caBundleFile: paths.caBundleFile };
  // 포트를 바꿔 두 번 적용해도 처음 값만 원본으로 남아야 함
  installClaudeConfig(paths, 'http://127.0.0.1:19001', ca);
  installClaudeConfig(paths, 'http://127.0.0.1:19002', ca);
  const applied = JSON.parse(fs.readFileSync(paths.claudeSettings, 'utf8'));
  assert.equal(applied.hooks.UserPromptSubmit.length, 2, '우리 훅 1개 + 다른 훅 1개');
  assert.equal(applied.env.HTTPS_PROXY, 'http://127.0.0.1:19002');
  uninstallClaudeConfig(paths);
  const after = JSON.parse(fs.readFileSync(paths.claudeSettings, 'utf8'));
  assert.deepEqual(after.hooks.UserPromptSubmit, [otherHook]);
  assert.deepEqual(after.env, before);
});

await test('재부팅 뒤 남은 PID를 다른 프로그램이 쓰고 있으면 종료하지 않음', async () => {
  const { stopDaemon } = await import('../src/daemon.mjs');
  const other = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
  let exited = false;
  other.on('exit', () => { exited = true; });
  const { runtimeFile } = getPaths();
  fs.mkdirSync(path.dirname(runtimeFile), { recursive: true });
  fs.writeFileSync(runtimeFile, JSON.stringify({ pid: other.pid, port: 1, controlToken: 'x' }));
  try {
    const res = await stopDaemon();
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(res.stopped, false);
    assert.equal(exited, false, '무관한 프로세스를 종료하면 안 됨');
    assert.equal(fs.existsSync(runtimeFile), false);
  } finally {
    other.kill();
  }
});

await test('통계 날짜는 PC 시각을 따름', () => {
  assert.equal(todayKey(new Date(2026, 11, 30, 8, 30)), '2026-12-30');
  assert.equal(todayKey(new Date(2026, 0, 2, 0, 1)), '2026-01-02');
});

if (process.platform === 'win32') {
  await test('Windows: 터미널 자동 시작은 위젯을 재사용하고 직접 요청한 설정만 전달', async () => {
    const { isWidgetRunning, launchWidget } = await import('../src/widget.mjs');
    const { dataDir, shimsDir } = getPaths();
    const starting = path.join(dataDir, 'widget.start');
    const setup = path.join(dataDir, 'widget.setup');
    const show = path.join(dataDir, 'widget.show');
    const widget = path.join(shimsDir, 'pii-guard-widget.ps1');
    fs.mkdirSync(shimsDir, { recursive: true });
    fs.writeFileSync(starting, '');
    assert.equal(launchWidget({ automatic: true }).launched, false, '이미 시작 중');
    fs.unlinkSync(starting);

    // 실제 위젯과 같은 Windows 파일 잠금만 잡고 창을 띄우지 않는다.
    const owner = spawn('powershell.exe', ['-NoProfile', '-Command', [
      "$f = [IO.File]::Open((Join-Path $env:PII_GUARD_HOME 'widget.lock'), 'OpenOrCreate', 'ReadWrite', 'None')",
      "[Console]::WriteLine('ready')",
      "Start-Sleep -Seconds 20",
    ].join('; ')], { windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] });
    const closed = new Promise((resolve) => owner.once('close', resolve));
    try {
      await Promise.race([new Promise((resolve) => owner.stdout.once('data', resolve)), closed]);
      assert.equal(isWidgetRunning(dataDir), true);
      for (let i = 0; i < 10; i++) assert.equal(launchWidget({ automatic: true }).launched, false);
      for (const file of [widget, starting, setup, show]) assert.equal(fs.existsSync(file), false, file);
      assert.equal(launchWidget({ openSetup: true }).launched, false);
      assert.equal(fs.existsSync(setup), true);
      assert.equal(fs.existsSync(show), false);
      assert.equal(launchWidget().launched, false);
      assert.equal(fs.existsSync(show), true);

      // 동시에 도착한 두 번째 스크립트는 초기화와 PID 변경 전에 조용히 종료한다.
      const src = path.resolve(import.meta.dirname, '../src/widget.ps1');
      fs.writeFileSync(widget, '\uFEFF' + fs.readFileSync(src, 'utf8').replace(/^\uFEFF/, ''));
      const result = spawnSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', widget, '-CliBin', process.execPath, '-DataDir', dataDir],
      { windowsHide: true, timeout: 8000, encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(fs.existsSync(path.join(dataDir, 'widget.pid')), false);
    } finally {
      owner.kill();
      await closed;
    }
    assert.equal(isWidgetRunning(dataDir), false, '비정상 종료 뒤에는 남은 파일이 실행을 막지 않음');
  });

  await test('Windows: 한글 폴더의 래퍼가 원본을 한 번만 부르고 인수·입력·종료 코드를 그대로 전달', () => {
    const paths = { ...getPaths(), shimsDir: path.join(tmpRoot, '홍길동', 'shims') };
    installShims(paths, 'http://127.0.0.1:1', { caCertFile: 'C:\\c\\ca.pem', caBundleFile: 'C:\\c\\b.pem' }, ['claude']);
    const real = path.join(tmpRoot, '홍길동', 'real');
    fs.mkdirSync(real, { recursive: true });
    fs.writeFileSync(path.join(real, 'claude.cmd'), '@echo off\r\necho ARG=%1\r\necho PROXY=%HTTPS_PROXY%\r\nfindstr "^"\r\nexit /b 3\r\n');
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'path'));
    env.Path = [paths.shimsDir, real, path.join(process.env.SystemRoot, 'System32'), path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0')].join(';');
    const opt = { env, encoding: 'latin1', cwd: process.env.SystemRoot, timeout: 20000, input: 'STDIN-OK\r\n' };
    const cmd = spawnSync('cmd.exe', ['/d', '/s', '/c', '"claude "50%^ A""'], { ...opt, windowsVerbatimArguments: true });
    assert.equal(cmd.status, 3, `cmd 종료 코드 ${cmd.status} ${cmd.error?.code || ''} ${cmd.stderr}`);
    assert.equal(cmd.stdout.split('ARG=').length - 1, 1, '원본은 한 번만 실행');
    assert.ok(cmd.stdout.includes('ARG="50%^ A"') && cmd.stdout.includes('PROXY=http://127.0.0.1:1') && cmd.stdout.includes('STDIN-OK'), cmd.stdout);
    const ps = spawnSync('powershell', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "'PIPE-OK' | claude A; exit $LASTEXITCODE"], opt);
    assert.equal(ps.status, 3, `ps 종료 코드 ${ps.status} ${ps.stderr}`);
    assert.ok(ps.stdout.includes('ARG=A') && ps.stdout.includes('PIPE-OK'), ps.stdout);
  });

  await test('Windows: 한글이 든 PATH와 %변수% 표현, 값 종류를 그대로 보존', () => {
    // 실제 사용자 환경변수 대신 시험용 레지스트리 키를 쓴다.
    const regKey = `HKCU:\\Software\\pii-agent-guard-test-${process.pid}`;
    const ps = (script) => spawnSync('powershell', ['-NoProfile', '-Command', script], { encoding: 'utf8' });
    const value = "C:\\Users\\홍길동\\bin;%USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps;D:\\It's\\뷁";
    ps(`New-Item -Path '${regKey}' -Force | Out-Null`);
    try {
      writeWindowsUserEnvChanges({ Path: value, HTTP_PROXY: 'http://127.0.0.1:1' }, { regKey });
      const read = readWindowsUserEnvMap(regKey);
      assert.equal(read.Path, value);
      assert.equal(read.PathKind, 'ExpandString');
      assert.equal(read.HTTP_PROXY, 'http://127.0.0.1:1');
      assert.equal(read.NO_PROXY, null);
      writeWindowsUserEnvChanges({ Path: read.Path, HTTP_PROXY: null }, { regKey, pathKind: read.PathKind });
      const again = readWindowsUserEnvMap(regKey);
      assert.deepEqual([again.Path, again.PathKind, again.HTTP_PROXY], [value, 'ExpandString', null]);
    } finally {
      ps(`Remove-Item -Path '${regKey}' -Recurse -Force`);
    }
  });

  await test('Windows: PowerShell 프로필은 CP949·UTF-16이어도 원래 바이트를 보존', () => {
    const paths = { ...getPaths(), userHome: path.join(tmpRoot, '프로필'), shimsDir: path.join(tmpRoot, '홍길동', 'shims') };
    const [prof, other] = ['WindowsPowerShell', 'PowerShell'].map((d) => path.join(paths.userHome, 'Documents', d, 'Microsoft.PowerShell_profile.ps1'));
    const samples = [
      Buffer.from([0x23, 0x20, 0xc7, 0xd1, 0xb1, 0xdb, 0x0d, 0x0a]), // CP949 "# 한글"
      Buffer.from([0x23, 0x20, 0xb0, 0xa0, 0x0d, 0x0a]), // 마지막 바이트가 0xA0
      Buffer.from('\uFEFF# 한글\r\n', 'utf8'),
      Buffer.from('\uFEFF# 한글\r\n', 'utf16le'),
    ];
    for (const original of samples) {
      fs.mkdirSync(path.dirname(prof), { recursive: true });
      fs.writeFileSync(prof, original);
      installShellAutoStart(paths);
      installShellAutoStart(paths);
      const installed = fs.readFileSync(prof);
      assert.ok(installed.subarray(0, original.length).equals(original), '원래 내용은 그대로 앞에 남아야 함');
      const text = installed.toString(installed[0] === 0xff ? 'utf16le' : 'latin1');
      assert.equal(text.split('# >>> pii-agent-guard >>>').length - 1, 1, '블록은 하나만');
      const parsed = spawnSync('powershell', ['-NoProfile', '-Command', "$e=$null;$t=$null;[void][Management.Automation.Language.Parser]::ParseFile($env:PROF,[ref]$t,[ref]$e);$e.Count"], { encoding: 'utf8', env: { ...process.env, PROF: prof } });
      assert.equal(parsed.stdout.trim(), '0', '프로필 구문 오류가 없어야 함');
      uninstallShellAutoStart(paths);
      assert.ok(fs.readFileSync(prof).equals(original), '제거하면 원래 바이트와 같아야 함');
      assert.equal(fs.existsSync(other), false, '설치 전에 없던 프로필은 남기지 않음');
    }
    // 한글 경로가 블록 안에서 올바르게 풀리는지 확인
    installShellAutoStart(paths);
    const line = fs.readFileSync(other, 'latin1').split(/\r?\n/).find((l) => l.includes('$__piiShims ='));
    assert.ok(/^[\x20-\x7e]+$/.test(line), '블록은 ASCII만 써야 함');
    const shown = spawnSync('powershell', ['-NoProfile', '-Command', `[Console]::OutputEncoding=[Text.Encoding]::UTF8; ${line.trim()}; $__piiShims`], { encoding: 'utf8' });
    assert.equal(shown.stdout.trim(), paths.shimsDir);
    uninstallShellAutoStart(paths);
  });

  await test('Windows: install.ps1은 irm | iex로 해석되고 BOM이 없어야 함', () => {
    const file = path.resolve(import.meta.dirname, '..', 'installer', 'install.ps1');
    assert.notEqual(fs.readFileSync(file)[0], 0xef);
    const r = spawnSync('powershell', ['-NoProfile', '-Command', "$s=[IO.File]::ReadAllText($env:F,[Text.Encoding]::UTF8);$e=$null;$t=$null;$a=[Management.Automation.Language.Parser]::ParseInput($s,[ref]$t,[ref]$e);\"$($e.Count) $($a.ParamBlock.Parameters.Count)\""], { encoding: 'utf8', env: { ...process.env, F: file } });
    assert.equal(r.stdout.trim(), '0 11');
  });
}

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
  let omitSums = false;

  const mockGh = http.createServer((req, res) => {
    const port = mockGh.address().port;
    if (req.url === '/releases/latest') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        tag_name: 'v9.9.9',
        html_url: `http://127.0.0.1:${port}/release`,
        assets: [
          { name: binName, browser_download_url: `http://127.0.0.1:${port}/${binName}`, size: fakeNewBin.length },
          ...(omitSums ? [] : [{ name: 'SHA256SUMS.txt', browser_download_url: `http://127.0.0.1:${port}/SHA256SUMS.txt` }]),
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

    // 체크섬 파일이 없는 릴리스도 교체하지 않아야 함
    serveBadHash = false;
    omitSums = true;
    await assert.rejects(() => applyUpdate({ apiUrl, targetExe: fakeTarget, skipRestart: true }), /SHA256SUMS\.txt가 없어/);
    assert.equal(fs.readFileSync(fakeTarget, 'utf8'), 'OLD_EXE_v0_2_0');
    omitSums = false;

    // 정상 체크섬은 원자적 교체 성공
    const res = await applyUpdate({ apiUrl, targetExe: fakeTarget, skipRestart: true });
    assert.equal(res.updated, true);
    assert.equal(fs.readFileSync(fakeTarget, 'utf8'), 'FAKE_NEW_EXE_v9_9_9');
    assert.equal(fs.readFileSync(`${fakeTarget}.old`, 'utf8'), 'OLD_EXE_v0_2_0');
    assert.equal(fs.existsSync(`${fakeTarget}.new`), false);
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
