#!/usr/bin/env node
// PII Agent Guard CLI 진입점
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { runHookCli } from '../src/hook.mjs';
import { scanFile } from '../src/engine.mjs';
import {
  addAlwaysBlock,
  addException,
  loadPolicy,
  readStats,
  removeAlwaysBlock,
  removeException,
  savePolicy,
  setAction,
  setEnabled,
  setMode,
  todayKey,
} from '../src/policy.mjs';
import { launchWidget } from '../src/widget.mjs';
import { runTuiBar } from '../src/tui-bar.mjs';
import { APP_VERSION, isStandaloneExe } from '../src/runtime.mjs';
import { applyUpdate, checkForUpdate, cleanupOldBinary } from '../src/updater.mjs';
import { detectInstalledEnvironment, initAll, runDoctor, uninstallAll } from '../src/installer.mjs';
import { getPaths } from '../src/paths.mjs';
import {
  fetchRecentBlocked,
  getDaemonStatus,
  runProxyForeground,
  startDaemon,
  stopDaemon,
} from '../src/daemon.mjs';

const args = process.argv.slice(2);
const cmd = args[0] || 'help';

function flagValue(name) {
  const idx = args.indexOf(name);
  return idx >= 0 && args[idx + 1] && !args[idx + 1].startsWith('--') ? args[idx + 1] : undefined;
}
function hasFlag(name) {
  return args.includes(name);
}
function parseCsvFlag(name) {
  const raw = flagValue(name);
  if (raw === undefined) return undefined;
  const clean = raw.trim().toLowerCase();
  if (!clean || clean === 'none' || clean === '-') return [];
  return clean.split(',').map((s) => s.trim()).filter(Boolean);
}
function parseBoolPair(yesFlag, noFlag) {
  if (hasFlag(yesFlag)) return true;
  if (hasFlag(noFlag)) return false;
  return undefined;
}

function printHelp() {
  console.log(`
========================================================================
  PII Agent Guard v${APP_VERSION} — AI 코딩 에이전트 개인정보 로컬 필터
  (Claude Code · Codex · Antigravity / Herdr · Orca · Paseo · VS Code)
========================================================================

[화면 오른쪽 아래 플로팅 토글 위젯 버튼 안내]
  - PII 필터 (드래그) : 원하는 화면 위치로 끌어서 이동 (위치 자동 저장)
  - ON / OFF         : 에이전트 재시작 없이 즉시 보호 켜기 / 끄기
  - 가림전송 / 차단  : 개인정보를 [이름1]로 가려 보낼지, 전송을 아예 막을지 전환
  - 사회복지/엄격/일반: 보호 강도 전환 (사회복지: 사례·요양번호·단독 민감정보 포함)
  - 기록 N           : 최근 5분간 가림·차단 내역 확인 및 가린 문장 복사
  - ?                : 사용방법 도움말 창 열기
  - —                : 위젯 숨기기 (작업표시줄 방패 아이콘으로 다시 열기)

[터미널 자주 쓰는 명령어]
  pii-guard on                         보호 켜기 (프록시 자동 시작)
  pii-guard off                        보호 잠시 끄기 (재시작 없이 즉시 해제)
  pii-guard setup                      내 PC 환경 맞춤 설정 창 열기 (에이전트·IDE·환경변수·위젯)
  pii-guard detect                     설치된 에이전트·IDE·오케스트레이터 자동 감지
  pii-guard bar                        Herdr·Orca·터미널 내장형 토글 바 실행 ([Space] ON/OFF)
  pii-guard widget                     창 하단 밀착 상태바 / 플로팅 위젯 열기
  pii-guard status                     현재 보호 상태·모드·오늘 처리 건수 보기
  pii-guard recent                     최근 5분간 가림·차단된 문장 확인
  pii-guard policy action <mask|block> 가림전송(mask) / 전송차단(block) 전환
  pii-guard policy mode <normal|welfare|strict>  보호 모드 변경
  pii-guard policy images <on|off>     이미지 첨부 차단 켜기/끄기
  pii-guard policy block-add <단어>    꼭 막을 말 추가 (암호화 저장)
  pii-guard policy allow-add <단어>    검사하지 않을 말 추가 (원문 미저장)
  pii-guard scan <파일경로>            로컬 파일(HWP·DOCX·XLSX·CSV 등) 사전 검사
  pii-guard update [--check]           GitHub 최신 릴리스 확인 및 실시간 자동 업데이트
  pii-guard doctor                     프록시·인증서·3종 훅·Herdr/Orca/Paseo 진단
  pii-guard uninstall --remove-user-env  기존 훅을 보존하며 완전 제거

[맞춤 초기 설정 예시 (본인 사용 환경만 선택)]
  pii-guard init --auto-detect --set-user-env
  pii-guard init --agents claude,antigravity --ides vscode,antigravity --no-proxy-env --widget-style statusbar

[작동 방식 참고]
  - Claude Code · Codex: 가림전송 모드에서 [이름1], [전화번호1]로 자동 치환해 전송
    (원문은 AI 서버로 전송되지 않음). 이미지는 안전을 위해 기본 차단.
  - Antigravity: 파일 읽기(read_file)는 가린 사본으로 자동 전환, 직접 입력 프롬프트는
    전송을 멈추고 가린 문장을 클립보드에 자동 복사(Ctrl+V로 바로 붙여넣기).
`.trim());
}

function printStartupBanner(st, policy) {
  const enabled = policy.prefs.enabled !== false;
  const action = (policy.prefs.action || 'mask') === 'mask' ? '가림전송' : '전송차단';
  const modeMap = { welfare: '사회복지', strict: '엄격', normal: '일반' };
  const mode = modeMap[policy.prefs.mode] || policy.prefs.mode;
  const stateLabel = enabled
    ? (st.running ? `켜짐 (${action} · ${mode})` : '잠금 (프록시 시작 중)')
    : '꺼짐 (일시 중지)';
  console.log('');
  console.log(`[PII Agent Guard] 상태: ${stateLabel} | 프록시: ${st.running ? st.proxyUrl : '중지됨'}`);
  console.log('  끄기/켜기: pii-guard off / on | 앱내부바(Herdr/Orca): pii-guard bar | 위젯: pii-guard widget | 도움말: pii-guard help');
  console.log('  방식 전환: pii-guard policy action mask(가림전송) / block(전송차단) | 모드: normal / welfare / strict');
  console.log('');
}

async function runInteractiveCliSetup() {
  const paths = getPaths();
  const detected = detectInstalledEnvironment(paths);
  const current = loadPolicy();
  const prof = current.prefs.installProfile || {};

  console.log('\n================================================================');
  console.log(`  PII Agent Guard v${APP_VERSION} — 환경 맞춤 설정 마법사 (${process.platform})`);
  console.log('================================================================');
  console.log('엔터를 누르면 괄호 안 기본값(현재 PC 자동 감지)이 적용됩니다.\n');

  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const askList = async (label, defList, validHint) => {
      const defStr = defList.length ? defList.join(',') : 'none';
      const ans = (await rl.question(`${label} [${defStr}] (${validHint}, 미사용=none): `)).trim();
      const raw = ans || defStr;
      if (raw.toLowerCase() === 'none' || raw === '-') return [];
      return raw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    };
    const askYesNo = async (label, defBool) => {
      const hint = defBool ? 'Y/n' : 'y/N';
      const ans = (await rl.question(`${label} [${hint}]: `)).trim().toLowerCase();
      if (!ans) return defBool;
      return ans === 'y' || ans === 'yes' || ans === '1';
    };

    const agents = await askList('1. 보호할 AI 에이전트', detected.agents, 'claude,codex,antigravity');
    const ides = await askList('2. 네이티브 하단 상태바 설치할 IDE', detected.ides, 'vscode,antigravity,cursor,windsurf');
    const addPath = await askYesNo('3. PATH에 pii-guard 및 에이전트 래퍼(Shim) 등록할까요?', true);
    const setProxyEnv = await askYesNo('4. 전역 프록시·CA 환경변수(HTTPS_PROXY 등)를 등록할까요? (Claude만 쓰면 n 가능)', agents.includes('codex') || detected.dockApps.includes('herdr') || detected.dockApps.includes('orca'));
    const shellProfile = await askYesNo('5. 터미널 시작 시 상태 배너 및 자동 확인을 켤까요?', true);
    const autostart = await askYesNo('6. 로그인 시 백그라운드 개인정보 필터를 자동 시작할까요?', true);
    const modeAns = (await rl.question(`7. 기본 보호 모드 [${current.prefs.mode || 'welfare'}] (welfare / strict / normal): `)).trim().toLowerCase();
    const mode = ['welfare', 'strict', 'normal'].includes(modeAns) ? modeAns : (current.prefs.mode || 'welfare');
    const actAns = (await rl.question(`8. 기본 처리 방식 [${current.prefs.action || 'mask'}] (mask=가림전송 / block=전송차단): `)).trim().toLowerCase();
    const action = ['mask', 'block'].includes(actAns) ? actAns : (current.prefs.action || 'mask');

    const res = initAll({
      mode,
      action,
      agents,
      ides,
      dockApps: detected.dockApps,
      widgetStyle: prof.widgetStyle || 'statusbar',
      setUserEnv: true,
      addPath,
      setProxyEnv,
      shellProfile,
      autostart,
    });
    const st = await startDaemon();
    console.log('\n[적용 완료] 선택한 환경에 맞춰 설정을 완료했습니다.');
    console.log(`  - 보호 모드 / 방식: ${res.mode} / ${res.action === 'mask' ? '가림전송' : '전송차단'}`);
    console.log(`  - 프록시 상태: ${st.proxyUrl} (PID ${st.pid})`);
    console.log(`  - 에이전트: ${res.profile.agents.join(', ') || '없음'}`);
    console.log(`  - IDE 네이티브 하단 바: ${res.installedNativeIdes.join(', ') || '없음'}`);
    if (res.shellProfiles?.length) {
      console.log(`  - 셸 프로필 반영: ${res.shellProfiles.join(', ')}`);
      console.log('  - 새 터미널을 열거나 `source ~/.zshrc` (또는 `source ~/.bashrc`)를 실행해 반영하세요.');
    }
  } finally {
    rl.close();
  }
}

async function main() {
  cleanupOldBinary();
  switch (cmd) {
    case '--version':
    case '-v':
    case 'version': {
      console.log(APP_VERSION);
      return;
    }

    case 'update': {
      const repo = flagValue('--repo');
      const asJson = hasFlag('--json');
      if (hasFlag('--check')) {
        const info = await checkForUpdate({ repo });
        if (asJson) {
          console.log(JSON.stringify(info));
        } else if (info.hasUpdate) {
          console.log(`[새 버전 있음] 현재 v${info.currentVersion} → 최신 v${info.latestVersion}`);
          console.log(`  릴리스: ${info.releaseUrl}`);
          console.log('  업데이트 적용: pii-guard update');
        } else {
          console.log(`[최신 버전] 현재 v${info.currentVersion} (${info.reason || '업데이트가 없습니다.'})`);
        }
        return;
      }
      const res = await applyUpdate({ repo, force: hasFlag('--force') });
      if (asJson) {
        console.log(JSON.stringify(res));
      } else if (res.alreadyLatest) {
        console.log(`[최신 버전] 이미 최신 버전(v${res.currentVersion})입니다.`);
      } else if (res.needsManual) {
        console.log(`[안내] v${res.latestVersion} 릴리스가 있습니다: ${res.releaseUrl}`);
        console.log(`  ${res.message}`);
      } else if (res.updated) {
        console.log(`[업데이트 완료] v${res.currentVersion} → v${res.latestVersion} 교체 및 재기동을 완료했습니다.`);
      }
      return;
    }

    case 'hook': {
      await runHookCli(flagValue('--agent'));
      return;
    }

    case 'detect': {
      const info = detectInstalledEnvironment(getPaths());
      if (hasFlag('--json')) {
        console.log(JSON.stringify(info, null, 2));
        return;
      }
      console.log('=== 현재 PC에서 감지된 AI 개발 환경 ===');
      console.log(`  - AI 에이전트: ${info.agents.join(', ') || '없음'}`);
      console.log(`  - 네이티브 하단 상태바 지원 IDE: ${info.ides.join(', ') || '없음'}`);
      console.log(`  - 창 하단 도킹 대상 앱: ${info.dockApps.join(', ') || '없음'}`);
      if (info.runningOrchestrators.length) {
        console.log(`  - 실행 중인 오케스트레이터: ${info.runningOrchestrators.join(', ')}`);
      }
      return;
    }

    case 'setup': {
      if (process.platform === 'win32' && !hasFlag('--cli')) {
        const res = launchWidget({ openSetup: true });
        console.log(`[환경 맞춤 설정] 사용 환경 · 환경변수 · 상태바 설정 창을 열었습니다 (${res.script}).`);
        return;
      }
      await runInteractiveCliSetup();
      return;
    }

    case 'init': {
      const addPath = parseBoolPair('--add-path', '--no-path');
      const setProxyEnv = parseBoolPair('--proxy-env', '--no-proxy-env');
      const shellProfile = parseBoolPair('--shell-profile', '--no-shell-profile');
      const autostart = parseBoolPair('--autostart', '--no-autostart');
      const hideOnNativeIde = parseBoolPair('--hide-on-native-ide', '--show-on-native-ide');

      const res = initAll({
        mode: flagValue('--mode'),
        action: flagValue('--action'),
        port: flagValue('--port'),
        agents: parseCsvFlag('--agents'),
        ides: parseCsvFlag('--ides'),
        dockApps: parseCsvFlag('--dock-apps'),
        widgetStyle: flagValue('--widget-style'),
        dockCorner: flagValue('--dock-corner'),
        setUserEnv: hasFlag('--set-user-env'),
        addPath,
        setProxyEnv,
        shellProfile,
        autostart,
        hideOnNativeIde,
        autoDetect: hasFlag('--auto-detect'),
        preserveProfile: hasFlag('--preserve-profile'),
      });
      if (hasFlag('--json')) {
        console.log(JSON.stringify({
          mode: res.mode,
          action: res.action,
          proxyUrl: res.proxyUrl,
          profile: res.profile,
          installedNativeIdes: res.installedNativeIdes,
          userEnv: res.userEnv,
        }, null, 2));
        return;
      }
      console.log('[완료] PII Agent Guard 환경 맞춤 설정이 완료되었습니다.');
      console.log(`  - 보호 모드 / 방식: ${res.mode} / ${res.action === 'mask' ? '가림전송' : '전송차단'}`);
      console.log(`  - 로컬 프록시 주소: ${res.proxyUrl}`);
      console.log(`  - 로컬 CA 인증서: ${res.ca.caCertFile}`);
      console.log(`  - 선택된 AI 에이전트: ${res.profile.agents.join(', ') || '없음'}`);
      console.log(`  - Claude Code 설정: ${res.claude.skipped ? '선택 안 함 (미적용)' : res.claude.file}`);
      console.log(`  - Codex 훅 설정: ${res.codex.skipped ? '선택 안 함 (미적용)' : res.codex.file}`);
      console.log(`  - Antigravity 훅 설정: ${res.antigravity.skipped ? '선택 안 함 (미적용)' : res.antigravity.file}`);
      console.log(`  - PATH Shim 폴더: ${res.shims.length ? path.dirname(res.shims[0]) : '없음'}`);
      console.log(`  - 네이티브 하단 상태바 확장 설치: ${res.installedNativeIdes.length ? res.installedNativeIdes.join(', ') + ' (해당 IDE 재시작/새로고침 후 표시)' : '없음'}`);
      console.log(`  - 하단 상태바 위젯: ${res.profile.widgetStyle} (${res.profile.dockCorner}) · 도킹 앱: ${res.profile.dockApps.join(', ') || '없음'}`);
      if (res.userEnv.applied) {
        if (process.platform === 'win32') {
          console.log(`  - Windows 사용자 환경변수: PATH=${res.userEnv.addPath ? '등록' : '미등록'}, 전역 프록시·CA=${res.userEnv.setProxyEnv ? '등록' : '미등록'}`);
        } else {
          console.log(`  - 셸 프로필 환경변수(${(res.userEnv.files || []).join(', ')}): PATH=${res.userEnv.addPath ? '등록' : '미등록'}, 전역 프록시·CA=${res.userEnv.setProxyEnv ? '등록' : '미등록'}`);
        }
      } else {
        console.log('\n[Herdr · Orca · Paseo · Codex 전역 적용 안내]');
        console.log('  `pii-guard init --set-user-env` 또는 `pii-guard setup`에서 환경변수 등록을 켤 수 있습니다.');
      }
      if (res.runningOrchestrators.length) {
        console.log(`\n[주의] 실행 중인 오케스트레이터 감지: ${res.runningOrchestrators.join(', ')}`);
        console.log('  새 환경변수 반영을 위해 해당 데몬/앱을 한 번 재시작해 주세요.');
      }
      console.log('\n다음 명령으로 보호를 시작하세요: pii-guard start');
      return;
    }

    case 'ensure': {
      // 터미널 시작 시 자동 호출: 프록시와 플로팅 위젯이 꺼져 있으면 기동하고 짧은 사용법 배너 출력
      const st = await startDaemon();
      if (process.platform === 'win32' && !hasFlag('--no-widget')) {
        try { launchWidget({ automatic: true }); } catch {}
      }
      if (!hasFlag('--quiet')) {
        printStartupBanner(st, loadPolicy());
      }
      return;
    }

    case 'guide':
    case 'help':
    case '--help':
    case '-h': {
      printHelp();
      return;
    }

    case 'bar': {
      await runTuiBar();
      return;
    }

    case 'widget': {
      if (process.platform !== 'win32') {
        console.log('[안내] 창 도킹 GUI 위젯은 현재 Windows 전용입니다.');
        console.log('  - VS Code · Antigravity IDE · Cursor · Windsurf: IDE 하단 상태바에 네이티브 버튼이 자동 표시됩니다.');
        console.log('  - Herdr · Orca · 터미널: `pii-guard bar` 명령으로 내장 토글 바를 사용하세요.');
        return;
      }
      const res = launchWidget();
      console.log(`[위젯 실행] 창 하단 밀착 상태바 위젯을 띄웠습니다 (${res.script}).`);
      return;
    }

    case 'on': {
      setEnabled(true);
      const st = await startDaemon();
      console.log(`[보호 켜짐] 개인정보 필터가 활성화되었습니다 (${st.proxyUrl}, PID ${st.pid}).`);
      return;
    }

    case 'off': {
      setEnabled(false);
      console.log('[보호 꺼짐] 개인정보 필터를 일시 중지했습니다. (에이전트 재시작 없이 즉시 통과)');
      console.log('다시 켜려면: pii-guard on');
      return;
    }

    case 'start': {
      const port = flagValue('--port') ? Number(flagValue('--port')) : undefined;
      if (hasFlag('--foreground')) {
        await runProxyForeground({ port, quiet: hasFlag('--quiet') });
        return;
      }
      const st = await startDaemon({ port });
      if (st.alreadyRunning) {
        console.log(`[실행 중] 로컬 DLP 프록시가 이미 동작 중입니다: ${st.proxyUrl} (PID ${st.pid})`);
      } else {
        console.log(`[시작 완료] 로컬 DLP 프록시: ${st.proxyUrl} (PID ${st.pid})`);
      }
      return;
    }

    case 'stop': {
      const res = await stopDaemon();
      console.log(res.stopped ? `[중지 완료] 프록시(PID ${res.pid})를 종료했습니다.` : res.reason);
      return;
    }

    case 'status': {
      const st = await getDaemonStatus();
      const policy = loadPolicy();
      const stats = readStats();
      const todayStat = stats.days?.[todayKey()];
      const enabled = policy.prefs.enabled !== false;
      const actionLabel = (policy.prefs.action || 'mask') === 'mask' ? '가림전송 (mask)' : '전송차단 (block)';
      console.log(`보호 상태: ${enabled ? '켜짐 (활성화)' : '꺼짐 (일시 중지 — 검사 안 함)'}`);
      console.log(`처리 방식: ${actionLabel}`);
      console.log(`프록시 상태: ${st.running ? `실행 중 (${st.proxyUrl}, PID ${st.pid})` : '중지됨'}`);
      console.log(`보호 모드: ${policy.prefs.mode} | 이미지 차단: ${policy.prefs.blockImages ? '켜짐' : '꺼짐'}`);
      console.log(`꼭 막을 말: ${policy.alwaysBlock.length}개 | 예외 지문: ${policy.exceptions.length}개`);
      console.log(`오늘 차단 건수: ${todayStat ? todayStat.blocked : 0}회`);
      return;
    }

    case 'recent': {
      const items = await fetchRecentBlocked();
      if (!items.length) {
        console.log('최근 5분간 프록시에서 차단된 항목이 없습니다.');
        return;
      }
      items.forEach((item, i) => {
        const tag = item.outcome === 'masked' ? '가림전송' : '전송차단';
        console.log(`\n[${i + 1}] [${tag}] ${item.ts} | ${item.transport} | ${item.host}`);
        console.log(`    사유: ${item.summary}`);
        if (item.masked) {
          console.log('    가린 문장 (복사해 사용 가능):');
          console.log('    ' + item.masked.replace(/\n/g, '\n    '));
        }
      });
      return;
    }

    case 'scan': {
      const target = args[1];
      if (!target || !fs.existsSync(target)) {
        console.error('검사할 파일 경로를 입력하세요: pii-guard scan <파일경로>');
        process.exit(1);
      }
      const policy = loadPolicy();
      const res = await scanFile(path.resolve(target), policy);
      if (!res.blocked) {
        console.log(`[통과] 개인정보가 검출되지 않았습니다: ${target}`);
        if (res.uncertain) console.log(`  참고(미판독 사유): ${res.notes.join(', ')}`);
        return;
      }
      console.log(`[검출] ${target} — ${res.summary}`);
      if (res.masked) {
        console.log('\n--- 가린 문장 미리보기 (앞 1000자) ---');
        console.log(res.masked.slice(0, 1000));
      }
      process.exitCode = 2;
      return;
    }

    case 'policy': {
      const sub = args[1] || 'show';
      if (sub === 'show') {
        const p = loadPolicy();
        console.log(JSON.stringify({
          version: APP_VERSION,
          enabled: p.prefs.enabled !== false,
          action: p.prefs.action || 'mask',
          mode: p.prefs.mode,
          blockImages: p.prefs.blockImages,
          blockUnreadableFiles: p.prefs.blockUnreadableFiles,
          autoCheckUpdate: p.prefs.autoCheckUpdate !== false,
          updateRepo: p.prefs.updateRepo,
          proxyPort: p.prefs.proxyPort,
          inspectHosts: p.prefs.inspectHosts,
          installProfile: p.prefs.installProfile,
          alwaysBlockCount: p.alwaysBlock.length,
          exceptionsCount: p.exceptions.length,
        }, null, 2));
        return;
      }
      if (sub === 'blocks') {
        const p = loadPolicy();
        console.log(JSON.stringify({ items: p.alwaysBlock }));
        return;
      }
      if (sub === 'action') {
        const p = setAction(args[2]);
        console.log(`[변경 완료] 처리 방식: ${p.prefs.action === 'mask' ? '가림전송 (mask)' : '전송차단 (block)'}`);
        return;
      }
      if (sub === 'mode') {
        const p = setMode(args[2]);
        console.log(`[변경 완료] 보호 모드: ${p.prefs.mode}`);
        return;
      }
      if (sub === 'images') {
        const on = args[2] === 'on';
        const p = loadPolicy();
        p.prefs.blockImages = on;
        savePolicy(p);
        console.log(`[변경 완료] 이미지 첨부 차단: ${on ? '켜짐' : '꺼짐'}`);
        return;
      }
      if (sub === 'block-add') {
        const p = addAlwaysBlock(args[2]);
        console.log(`[추가 완료] 꼭 막을 말 총 ${p.alwaysBlock.length}개`);
        return;
      }
      if (sub === 'block-remove') {
        const p = removeAlwaysBlock(args[2]);
        console.log(`[제거 완료] 꼭 막을 말 총 ${p.alwaysBlock.length}개`);
        return;
      }
      if (sub === 'allow-add') {
        const p = await addException(args[2]);
        console.log(`[추가 완료] 예외 지문 총 ${p.exceptions.length}개 (원문 미저장)`);
        return;
      }
      if (sub === 'allow-remove') {
        const p = await removeException(args[2]);
        console.log(`[제거 완료] 예외 지문 총 ${p.exceptions.length}개`);
        return;
      }
      printHelp();
      return;
    }

    case 'doctor': {
      const st = await getDaemonStatus();
      const report = await runDoctor(st);
      console.log(`=== PII Agent Guard 진단 (보호 모드: ${report.mode}) ===`);
      for (const c of report.checks) {
        console.log(`${c.ok ? '[OK]  ' : '[WARN]'} ${c.name} — ${c.detail}`);
      }
      if (report.runningOrchestrators.length) {
        console.log(`\n실행 중인 오케스트레이터: ${report.runningOrchestrators.join(', ')}`);
      }
      return;
    }

    case 'uninstall': {
      const stopRes = await stopDaemon();
      const removeUserEnv = hasFlag('--keep-user-env') ? false : true;
      const res = uninstallAll({
        keepPolicy: hasFlag('--keep-policy'),
        removeUserEnv,
      });
      console.log('[제거 완료] PII Agent Guard 설정과 로컬 인증서를 복원·정리했습니다.');
      if (!stopRes.stopped && stopRes.pid) {
        console.warn(`[경고] ${stopRes.reason}`);
      }
      if (!removeUserEnv) {
        console.log('[안내] --keep-user-env 옵션으로 Windows 사용자 환경변수(PATH·HTTPS_PROXY 등)와 로그인 자동 실행은 남겨 두었습니다.');
      } else if (res.userEnv?.skipped?.length) {
        console.log(`[안내] 사용자가 변경했거나 다른 프로그램의 환경변수는 보존했습니다: ${res.userEnv.skipped.join(', ')}`);
      }
      if (process.platform !== 'win32' && isStandaloneExe()) {
        console.log(`[안내] 실행 파일은 남아 있습니다. 필요 없으면 지워 주세요: rm "${process.execPath}"`);
      }
      if (res.runningApps?.length) {
        console.log('\n[중요 — 실행 중인 앱 재시작 안내]');
        console.log('PII Agent Guard 설정을 복원했습니다. 이미 실행 중인 앱은 이전 프록시 주소를 기억하고 있어 연결이 실패할 수 있습니다.');
        console.log('작업을 저장한 뒤 아래 앱과 백그라운드 프로세스를 완전히 종료하고 다시 열어 주세요. 새 탭만 열면 이전 설정이 남을 수 있습니다:');
        for (const appName of res.runningApps) {
          console.log(`  - ${appName}`);
        }
      }
      return;
    }

    default:
      printHelp();
  }
}

main().catch((err) => {
  console.error(`[오류] ${err.message}`);
  process.exit(1);
});
