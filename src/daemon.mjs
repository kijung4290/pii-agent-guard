// 로컬 DLP 프록시 백그라운드 데몬 제어(start / stop / status / recent).
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { PACKAGE_ROOT, getPaths } from './paths.mjs';
import { getSelfInvoke } from './runtime.mjs';
import { startProxyServer } from './proxy.mjs';

function readRuntime() {
  const { runtimeFile } = getPaths();
  if (!fs.existsSync(runtimeFile)) return null;
  try {
    return JSON.parse(fs.readFileSync(runtimeFile, 'utf8'));
  } catch {
    return null;
  }
}

function writeRuntime(info) {
  const { runtimeFile } = getPaths();
  fs.mkdirSync(path.dirname(runtimeFile), { recursive: true });
  fs.writeFileSync(runtimeFile, JSON.stringify(info, null, 2), { encoding: 'utf8', mode: 0o600 });
}

function clearRuntime() {
  const { runtimeFile } = getPaths();
  if (fs.existsSync(runtimeFile)) {
    try { fs.unlinkSync(runtimeFile); } catch {}
  }
}

function localRequest(port, method, urlPath, token = '') {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: urlPath,
      headers: token ? { 'x-pii-guard-token': token } : {},
      timeout: 2000,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        try {
          resolve({ status: res.statusCode, data: JSON.parse(text) });
        } catch {
          resolve({ status: res.statusCode, data: text });
        }
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.end();
  });
}

export async function getDaemonStatus() {
  const info = readRuntime();
  if (!info || !info.port) return { running: false };
  try {
    const res = await localRequest(info.port, 'GET', '/__health');
    if (res.status === 200 && res.data?.ok) {
      return { running: true, ...info, health: res.data };
    }
  } catch {
    // 프로세스가 죽어 있음
  }
  return { running: false, stale: info };
}

export async function runProxyForeground({ port, quiet = false } = {}) {
  const proxy = await startProxyServer({
    port,
    onEvent: (ev) => {
      if (quiet) return;
      if (ev.event === 'HTTP_BLOCKED' || ev.event === 'WS_BLOCKED') {
        console.log(`[차단] ${ev.host}${ev.path || ''} (${JSON.stringify(ev.findings)}) — AI 서버 전송 0바이트`);
      }
    },
  });

  writeRuntime({
    pid: process.pid,
    port: proxy.port,
    proxyUrl: proxy.proxyUrl,
    controlToken: proxy.controlToken,
    startedAt: new Date().toISOString(),
  });

  const cleanup = async () => {
    clearRuntime();
    await proxy.close();
    process.exit(0);
  };
  process.on('SIGINT', cleanup);
  process.on('SIGTERM', cleanup);

  if (!quiet) {
    console.log(`[PII Agent Guard] 로컬 DLP 프록시 시작됨: ${proxy.proxyUrl} (PID ${process.pid})`);
    console.log('종료하려면 Ctrl+C 를 누르세요. (종료 시 Fail-Closed로 프록시 연결이 막힙니다)');
  }
  return proxy;
}

export async function startDaemon({ port } = {}) {
  const current = await getDaemonStatus();
  if (current.running) {
    return { alreadyRunning: true, ...current };
  }
  clearRuntime();

  const paths = getPaths();
  const invoke = getSelfInvoke(paths, PACKAGE_ROOT);
  const args = [...invoke.prefixArgs, 'start', '--foreground', '--quiet'];
  if (port) args.push('--port', String(port));

  // WMI로 띄운 프로세스는 이 프로세스의 환경변수를 물려받지 않으므로, 폴더를 따로 지정한 실행에서는 직접 띄운다.
  if (process.platform === 'win32' && !process.env.PII_GUARD_HOME) {
    const cmdLine = `"${invoke.bin}" ${args.map((a) => `"${a}"`).join(' ')}`;
    try {
      const psCmd = `$si = New-CimInstance -ClassName Win32_ProcessStartup -Property @{ ShowWindow = [uint16]0 } -ClientOnly; Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = '${cmdLine.replace(/'/g, "''")}'; ProcessStartupInformation = $si } | Out-Null`;
      execFileSync('powershell', ['-NoProfile', '-Command', psCmd], { stdio: 'ignore', timeout: 8000 });
    } catch {
      const child = spawn(invoke.bin, args, { detached: true, stdio: 'ignore', windowsHide: true, env: process.env });
      child.unref();
    }
  } else {
    const child = spawn(invoke.bin, args, {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
      env: process.env,
    });
    child.unref();
  }

  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 150));
    const st = await getDaemonStatus();
    if (st.running) return { alreadyRunning: false, ...st };
  }
  throw new Error('로컬 DLP 프록시 데몬 시작 시간 초과');
}

function isPidAlive(pid) {
  if (!pid || Number(pid) <= 0) return false;
  try {
    process.kill(Number(pid), 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

/**
 * 그 PID가 정말 이 제품의 프록시인지 명령줄로 확인한다.
 * 재부팅 뒤에는 runtime.json에 남은 PID를 다른 프로그램이 쓰고 있을 수 있어, 확인 없이 종료하면 안 된다.
 */
export function isGuardDaemonProcess(pid) {
  const id = Number(pid);
  if (!Number.isInteger(id) || id <= 0) return false;
  const res = process.platform === 'win32'
    ? spawnSync('powershell', ['-NoProfile', '-Command', `(Get-CimInstance Win32_Process -Filter 'ProcessId=${id}').CommandLine`], { encoding: 'utf8', timeout: 8000, windowsHide: true })
    : spawnSync('ps', ['-p', String(id), '-o', 'command='], { encoding: 'utf8', timeout: 5000 });
  const line = String(res.stdout || '');
  return /pii-guard/i.test(line) && line.includes('--foreground');
}

async function waitForDaemonExit(pid, port, timeoutMs = 2500) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const pidAlive = isPidAlive(pid);
    let portAlive = false;
    if (port) {
      try {
        const res = await localRequest(port, 'GET', '/__health');
        portAlive = res.status === 200 && Boolean(res.data?.ok);
      } catch {
        portAlive = false;
      }
    }
    if (!pidAlive && !portAlive) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return !isPidAlive(pid);
}

export async function stopDaemon() {
  const current = await getDaemonStatus();
  if (!current.running) {
    // 런타임 파일에 남은 stale PID가 여전히 소켓을 쥐고 있을 수 있으므로 확인 후 정리
    const stalePid = current.stale?.pid;
    if (stalePid && isPidAlive(stalePid) && isGuardDaemonProcess(stalePid)) {
      try { process.kill(stalePid); } catch {}
      const exited = await waitForDaemonExit(stalePid, current.stale?.port, 1500);
      if (!exited) {
        return { stopped: false, pid: stalePid, reason: `잔여 프록시 프로세스(PID ${stalePid}) 종료에 실패했습니다.` };
      }
    }
    clearRuntime();
    return { stopped: false, reason: '이미 중지되어 있습니다.' };
  }

  try {
    await localRequest(current.port, 'POST', '/__shutdown', current.controlToken);
  } catch {
    // HTTP 종료 요청 실패 시 아래 PID 종료 경로로 폴백
  }

  let exited = await waitForDaemonExit(current.pid, current.port, 2000);
  if (!exited && isPidAlive(current.pid) && (current.health?.pid === current.pid || isGuardDaemonProcess(current.pid))) {
    try { process.kill(current.pid); } catch {}
    exited = await waitForDaemonExit(current.pid, current.port, 1500);
  }

  if (!exited) {
    return {
      stopped: false,
      pid: current.pid,
      reason: `프록시 데몬(PID ${current.pid})이 유예 시간 내에 종료되지 않았습니다. 작업 관리자에서 pii-guard.exe를 확인해 주세요.`,
    };
  }

  clearRuntime();
  return { stopped: true, pid: current.pid };
}

export async function fetchRecentBlocked() {
  const current = await getDaemonStatus();
  if (!current.running) {
    throw new Error('프록시가 실행 중이 아닙니다. 먼저 `pii-guard start`를 실행하세요.');
  }
  const res = await localRequest(current.port, 'GET', '/__recent', current.controlToken);
  if (res.status !== 200) throw new Error(`조회 실패 (HTTP ${res.status})`);
  return res.data.items || [];
}
