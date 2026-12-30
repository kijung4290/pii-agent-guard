// 로컬 DLP 프록시 백그라운드 데몬 제어(start / stop / status / recent).
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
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

  if (process.platform === 'win32') {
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

export async function stopDaemon() {
  const current = await getDaemonStatus();
  if (!current.running) {
    clearRuntime();
    return { stopped: false, reason: '이미 중지되어 있습니다.' };
  }
  try {
    await localRequest(current.port, 'POST', '/__shutdown', current.controlToken);
  } catch {
    try { process.kill(current.pid); } catch {}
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
