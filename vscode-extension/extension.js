// VS Code 네이티브 하단 상태 표시줄(Status Bar) 확장 (외부 의존성 0개)
// VS Code 창 내부에 고정되어 ON/OFF, 가림전송/전송차단, 보호 모드, 최근 기록을 바로 제어한다.
const vscode = require('vscode');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

function getDataDir() {
  if (process.platform === 'win32') {
    const local = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(local, 'pii-agent-guard');
  }
  const xdg = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(xdg, 'pii-agent-guard');
}

function getCliCommand() {
  const dataDir = getDataDir();
  if (process.platform === 'win32') {
    const localApp = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    const standalone = path.join(localApp, 'Programs', 'PII Agent Guard', 'pii-guard.exe');
    if (fs.existsSync(standalone)) {
      return { bin: standalone, prefixArgs: [], dataDir };
    }
  } else {
    const unixCandidates = [
      path.join(os.homedir(), '.local', 'bin', 'pii-guard'),
      '/usr/local/bin/pii-guard',
    ];
    for (const c of unixCandidates) {
      if (fs.existsSync(c)) {
        return { bin: c, prefixArgs: [], dataDir };
      }
    }
  }
  const entry = path.join(dataDir, 'shims', 'pii-guard-entry.mjs');
  return { bin: 'node', prefixArgs: [entry], dataDir };
}

function runGuardCli(args) {
  const { bin, prefixArgs } = getCliCommand();
  return new Promise((resolve, reject) => {
    if (prefixArgs.length && !fs.existsSync(prefixArgs[0])) {
      return reject(new Error('pii-guard 초기 설정(init)이 필요합니다.'));
    }
    execFile(bin, [...prefixArgs, ...args], { windowsHide: true, timeout: 15000 }, (err, stdout, stderr) => {
      if (err) return reject(new Error((stderr || err.message || '').trim()));
      resolve((stdout || '').trim());
    });
  });
}

function httpGetJson(port, urlPath, token = '') {
  return new Promise((resolve) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: urlPath,
      headers: token ? { 'x-pii-guard-token': token } : {},
      timeout: 1200,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { resolve(null); }
      });
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => { req.destroy(); resolve(null); });
    req.end();
  });
}

async function readState() {
  const dataDir = getDataDir();
  const policyFile = path.join(dataDir, 'policy.json');
  const runtimeFile = path.join(dataDir, 'runtime.json');
  const state = { enabled: true, action: 'mask', mode: 'welfare', running: false, port: 18765, token: '', recent: [] };

  try {
    if (fs.existsSync(policyFile)) {
      const p = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
      if (typeof p.prefs?.enabled === 'boolean') state.enabled = p.prefs.enabled;
      if (p.prefs?.action) state.action = p.prefs.action;
      if (p.prefs?.mode) state.mode = p.prefs.mode;
      if (p.prefs?.proxyPort) state.port = p.prefs.proxyPort;
    }
  } catch {}

  try {
    if (fs.existsSync(runtimeFile)) {
      const r = JSON.parse(fs.readFileSync(runtimeFile, 'utf8'));
      if (r.port) state.port = r.port;
      if (r.controlToken) state.token = r.controlToken;
      const health = await httpGetJson(state.port, '/__health');
      state.running = Boolean(health?.ok);
      if (state.running && state.token) {
        const rec = await httpGetJson(state.port, '/__recent', state.token);
        if (Array.isArray(rec?.items)) state.recent = rec.items;
      }
    }
  } catch {}

  return state;
}

function activate(context) {
  const bar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 1000);
  bar.command = 'piiAgentGuard.menu';
  bar.show();

  const modeLabel = { welfare: '사회복지', strict: '엄격', normal: '일반' };

  async function refresh() {
    const st = await readState();
    const act = st.action === 'mask' ? '가림전송' : '전송차단';
    const mode = modeLabel[st.mode] || st.mode;

    if (st.enabled && st.running) {
      bar.text = `$(shield) PII ON · ${act} · ${mode}`;
      bar.backgroundColor = undefined;
      bar.color = '#34D399';
      bar.tooltip = `PII Agent Guard 켜짐 (${act} / ${mode}) — 클릭해서 끄기·전환·기록 확인`;
    } else if (st.enabled && !st.running) {
      bar.text = `$(warning) PII 잠금 (프록시 중지)`;
      bar.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
      bar.color = undefined;
      bar.tooltip = '프록시가 중지되어 Fail-Closed 상태입니다. 클릭해서 시작하세요.';
    } else {
      bar.text = `$(circle-slash) PII OFF (일시중지)`;
      bar.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
      bar.color = undefined;
      bar.tooltip = '개인정보 필터가 일시 중지되었습니다. 클릭해서 다시 켜세요.';
    }
    return st;
  }

  const toggleCmd = vscode.commands.registerCommand('piiAgentGuard.toggle', async () => {
    try {
      const st = await readState();
      await runGuardCli([st.enabled && st.running ? 'off' : 'on']);
      await refresh();
    } catch (e) {
      vscode.window.showErrorMessage(`PII Agent Guard 오류: ${e.message}`);
    }
  });

  const menuCmd = vscode.commands.registerCommand('piiAgentGuard.menu', async () => {
    const st = await readState();
    const actNext = st.action === 'mask' ? 'block' : 'mask';
    const picks = [
      {
        label: st.enabled && st.running ? '$(circle-slash) 보호 끄기 (OFF — 재시작 없이 일시 중지)' : '$(shield) 보호 켜기 (ON — 프록시 자동 시작)',
        id: 'toggle',
      },
      {
        label: `$(arrow-swap) 처리 방식 전환 → ${actNext === 'mask' ? '가림전송 ([이름1] 자동 치환)' : '전송차단 (0바이트 차단)'}`,
        id: 'action',
      },
      {
        label: '$(settings-gear) 보호 모드: 사회복지 (사례·요양번호·민감정보 포함)',
        id: 'mode:welfare',
      },
      {
        label: '$(lock) 보호 모드: 엄격 (예외 무시·이미지/미판독 차단)',
        id: 'mode:strict',
      },
      {
        label: '$(pass) 보호 모드: 일반',
        id: 'mode:normal',
      },
      {
        label: `$(history) 최근 5분 가림·차단 내역 보기 (${st.recent.length}건)`,
        id: 'recent',
      },
      {
        label: '$(sliders) 사용 환경 · 환경변수 · 하단 바 설정 열기',
        id: 'setup',
      },
      {
        label: process.platform === 'win32' ? '$(window) 하단 도킹 위젯 다시 열기' : '$(terminal) 터미널 토글 바 열기 (pii-guard bar)',
        id: 'widget',
      },
      {
        label: '$(cloud-download) 최신 버전 확인 및 실시간 업데이트',
        id: 'update',
      },
      {
        label: '$(question) 사용방법 도움말 보기',
        id: 'help',
      },
    ];

    const chosen = await vscode.window.showQuickPick(picks, {
      placeHolder: `PII Agent Guard (현재: ${st.enabled ? 'ON' : 'OFF'} · ${st.action === 'mask' ? '가림전송' : '전송차단'} · ${modeLabel[st.mode] || st.mode})`,
    });
    if (!chosen) return;

    try {
      if (chosen.id === 'toggle') {
        await runGuardCli([st.enabled && st.running ? 'off' : 'on']);
      } else if (chosen.id === 'action') {
        await runGuardCli(['policy', 'action', actNext]);
      } else if (chosen.id.startsWith('mode:')) {
        await runGuardCli(['policy', 'mode', chosen.id.slice(5)]);
      } else if (chosen.id === 'setup') {
        if (process.platform === 'win32') {
          await runGuardCli(['setup']);
        } else {
          const term = vscode.window.createTerminal('PII Agent Guard 설정');
          term.show();
          const { bin, prefixArgs } = getCliCommand();
          const cmd = prefixArgs.length ? `"${bin}" "${prefixArgs[0]}" setup` : `"${bin}" setup`;
          term.sendText(cmd);
        }
      } else if (chosen.id === 'widget') {
        if (process.platform === 'win32') {
          await runGuardCli(['widget']);
        } else {
          const term = vscode.window.createTerminal('PII Agent Guard 바');
          term.show();
          const { bin, prefixArgs } = getCliCommand();
          const cmd = prefixArgs.length ? `"${bin}" "${prefixArgs[0]}" bar` : `"${bin}" bar`;
          term.sendText(cmd);
        }
      } else if (chosen.id === 'recent') {
        if (!st.recent.length) {
          vscode.window.showInformationMessage('최근 5분간 가림·차단된 내역이 없습니다.');
        } else {
          const itemPick = await vscode.window.showQuickPick(
            st.recent.slice().reverse().map((it) => ({
              label: `${it.outcome === 'masked' ? '[가림전송]' : '[전송차단]'} ${it.host} — ${it.summary}`,
              description: (it.masked || '').slice(0, 80),
              masked: it.masked || '',
            })),
            { placeHolder: '항목을 선택하면 가린 문장이 클립보드에 복사됩니다' },
          );
          if (itemPick?.masked) {
            await vscode.env.clipboard.writeText(itemPick.masked);
            vscode.window.showInformationMessage('가린 문장을 클립보드에 복사했습니다.');
          }
        }
      } else if (chosen.id === 'update') {
        const out = await runGuardCli(['update', '--check']);
        vscode.window.showInformationMessage(out);
      } else if (chosen.id === 'help') {
        const out = await runGuardCli(['help']);
        const doc = await vscode.workspace.openTextDocument({ content: out, language: 'plaintext' });
        await vscode.window.showTextDocument(doc, { preview: true });
      }
      await refresh();
    } catch (e) {
      vscode.window.showErrorMessage(`PII Agent Guard 오류: ${e.message}`);
    }
  });

  const timer = setInterval(refresh, 2500);
  refresh();

  context.subscriptions.push(bar, toggleCmd, menuCmd, { dispose: () => clearInterval(timer) });
}

function deactivate() {}

module.exports = { activate, deactivate };
