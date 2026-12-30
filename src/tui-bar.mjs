// Herdr · Orca · Paseo · 터미널 내부 패널에 고정해 쓰는 실시간 TUI 토글 바 (`pii-guard bar`)
// 바탕화면 플로팅 창 없이 앱 레이아웃 내부 패널 1칸에 두고 [Space] 한 키로 ON/OFF 제어 가능.
import { loadPolicy, setAction, setEnabled, setMode } from './policy.mjs';
import { fetchRecentBlocked, getDaemonStatus, startDaemon } from './daemon.mjs';

const MODE_ORDER = ['welfare', 'strict', 'normal'];
const MODE_LABEL = { welfare: '사회복지', strict: '엄격', normal: '일반' };

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  green: '\x1b[32m',
  bgGreen: '\x1b[42m\x1b[30m',
  bgGray: '\x1b[100m\x1b[97m',
  bgBlue: '\x1b[44m\x1b[97m',
  bgRed: '\x1b[41m\x1b[97m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
};

export async function runTuiBar() {
  let message = '';
  let showHelp = false;
  let showRecent = false;
  let recentCache = [];

  async function render() {
    const policy = loadPolicy();
    const st = await getDaemonStatus();
    if (st.running) {
      try { recentCache = await fetchRecentBlocked(); } catch { recentCache = []; }
    } else {
      recentCache = [];
    }

    const enabled = policy.prefs.enabled !== false;
    const action = policy.prefs.action || 'mask';
    const mode = MODE_LABEL[policy.prefs.mode] || policy.prefs.mode;

    const toggleBadge = enabled && st.running
      ? `${C.bgGreen}${C.bold}  ON ● ${C.reset}`
      : enabled
        ? `${C.bgRed}${C.bold} 잠금 ! ${C.reset}`
        : `${C.bgGray}${C.bold} ● OFF ${C.reset}`;
    const actionBadge = action === 'mask'
      ? `${C.bgBlue} 가림전송 ${C.reset}`
      : `${C.bgRed} 전송차단 ${C.reset}`;

    process.stdout.write('\x1b[2J\x1b[H');
    console.log(`${C.bold}PII Agent Guard${C.reset}  ${toggleBadge}  ${actionBadge}  모드:${C.cyan}${mode}${C.reset}  기록:${C.yellow}${recentCache.length}건${C.reset}`);
    console.log(`${C.dim}[Space] ON/OFF 토글 | [A] 가림전송/차단 | [M] 모드 | [R] 기록 | [H] 도움말 | [Q] 종료${C.reset}`);
    if (message) console.log(`${C.green}> ${message}${C.reset}`);

    if (showHelp) {
      console.log('\n[사용방법]');
      console.log(' - Herdr / Orca에서 이 패널을 화면 옆이나 아래에 작게 고정해 두고 쓰세요.');
      console.log(' - Space: 보호 ON/OFF 즉시 전환 (에이전트 재시작 불필요)');
      console.log(' - A: 가림전송([이름1] 치환) ↔ 전송차단(0바이트 차단)');
      console.log(' - M: 사회복지 ↔ 엄격 ↔ 일반 순환 전환');
    } else if (showRecent) {
      console.log(`\n[최근 5분 처리 내역 (${recentCache.length}건)]`);
      if (!recentCache.length) {
        console.log('  내역 없음');
      } else {
        for (const it of recentCache.slice(-5).reverse()) {
          const tag = it.outcome === 'masked' ? '가림전송' : '전송차단';
          console.log(`  [${tag}] ${it.host} — ${it.summary}`);
          if (it.masked) console.log(`    ${C.dim}${it.masked.replace(/\n/g, ' ').slice(0, 90)}${C.reset}`);
        }
      }
    }
  }

  await render();
  const timer = setInterval(render, 2000);

  if (!process.stdin.isTTY) {
    clearInterval(timer);
    return;
  }

  process.stdin.setRawMode(true);
  process.stdin.resume();
  process.stdin.setEncoding('utf8');

  await new Promise((resolve) => {
    process.stdin.on('data', async (key) => {
      if (key === '\u0003' || key === 'q' || key === 'Q') {
        clearInterval(timer);
        process.stdin.setRawMode(false);
        process.stdin.pause();
        resolve();
        return;
      }
      if (key === ' ') {
        const p = loadPolicy();
        const st = await getDaemonStatus();
        if (p.prefs.enabled !== false && st.running) {
          setEnabled(false);
          message = '보호를 잠시 껐습니다 (OFF)';
        } else {
          setEnabled(true);
          await startDaemon();
          message = '보호를 켰습니다 (ON)';
        }
      } else if (key === 'a' || key === 'A') {
        const p = loadPolicy();
        const next = (p.prefs.action || 'mask') === 'mask' ? 'block' : 'mask';
        setAction(next);
        message = next === 'mask' ? '가림전송 모드로 전환했습니다' : '전송차단 모드로 전환했습니다';
      } else if (key === 'm' || key === 'M') {
        const p = loadPolicy();
        const next = MODE_ORDER[(MODE_ORDER.indexOf(p.prefs.mode) + 1) % MODE_ORDER.length];
        setMode(next);
        message = `보호 모드를 ${MODE_LABEL[next]}(으)로 변경했습니다`;
      } else if (key === 'r' || key === 'R') {
        showRecent = !showRecent;
        showHelp = false;
      } else if (key === 'h' || key === 'H' || key === '?') {
        showHelp = !showHelp;
        showRecent = false;
      }
      await render();
    });
  });
}
