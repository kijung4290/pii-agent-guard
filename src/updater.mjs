// GitHub Releases 기반 실시간 자동 업데이트 확인 및 무중단(원자적 교체) 업데이트 엔진.
// - 사용자 개인정보나 PC 정보는 일절 보내지 않고 공개 릴리스 메타데이터만 GET 조회한다.
// - SHA-256 체크섬(SHA256SUMS.txt) 검증 통과 시에만 실행 파일을 교체한다.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { APP_VERSION, DEFAULT_GITHUB_REPO, isStandaloneExe } from './runtime.mjs';
import { loadPolicy } from './policy.mjs';
import { stopDaemon } from './daemon.mjs';

export function normalizeVersion(v = '') {
  return String(v).trim().replace(/^v/i, '').split('-')[0];
}

export function compareVersions(a, b) {
  const pa = normalizeVersion(a).split('.').map((n) => Number(n) || 0);
  const pb = normalizeVersion(b).split('.').map((n) => Number(n) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length, 3); i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x > y) return 1;
    if (x < y) return -1;
  }
  return 0;
}

function fetchUrl(urlStr, { maxRedirects = 5, timeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'https:' && parsed.hostname !== '127.0.0.1') {
      reject(new Error('업데이트는 HTTPS 주소에서만 받을 수 있습니다.'));
      return;
    }
    const mod = parsed.protocol === 'http:' ? http : https;
    const req = mod.request(parsed, {
      method: 'GET',
      headers: {
        'user-agent': `pii-agent-guard/${APP_VERSION}`,
        accept: 'application/vnd.github+json',
      },
      timeout: timeoutMs,
    }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && maxRedirects > 0) {
        res.resume();
        const next = new URL(res.headers.location, parsed).href;
        fetchUrl(next, { maxRedirects: maxRedirects - 1, timeoutMs }).then(resolve, reject);
        return;
      }
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('업데이트 서버 응답 시간 초과')));
    req.end();
  });
}

export function parseSha256Sums(text) {
  const map = new Map();
  for (const line of String(text || '').split(/\r?\n/)) {
    const m = line.trim().match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (m) map.set(path.basename(m[2].trim()), m[1].toLowerCase());
  }
  return map;
}

export function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex').toLowerCase();
}

export function cleanupOldBinary() {
  if (!isStandaloneExe()) return;
  const oldPath = `${process.execPath}.old`;
  if (fs.existsSync(oldPath)) {
    try { fs.unlinkSync(oldPath); } catch {}
  }
}

export function getPlatformAssetName(platform = process.platform, arch = process.arch) {
  if (platform === 'win32') return 'pii-guard.exe';
  if (platform === 'darwin') return arch === 'arm64' ? 'pii-guard-darwin-arm64' : 'pii-guard-darwin-x64';
  if (platform === 'linux') return arch === 'arm64' ? 'pii-guard-linux-arm64' : 'pii-guard-linux-x64';
  return `pii-guard-${platform}-${arch}`;
}

export async function checkForUpdate(options = {}) {
  const policy = loadPolicy();
  const repo = options.repo || policy.prefs.updateRepo || DEFAULT_GITHUB_REPO;
  const apiUrl = options.apiUrl || `https://api.github.com/repos/${repo}/releases/latest`;

  const res = await fetchUrl(apiUrl, { timeoutMs: options.timeoutMs || 8000 });
  if (res.status === 404) {
    return {
      ok: true,
      hasUpdate: false,
      repo,
      currentVersion: APP_VERSION,
      latestVersion: APP_VERSION,
      reason: '아직 게시된 GitHub 릴리스가 없습니다.',
    };
  }
  if (res.status !== 200) {
    throw new Error(`릴리스 조회 실패 (HTTP ${res.status})`);
  }

  const release = JSON.parse(res.body.toString('utf8'));
  const latestVersion = normalizeVersion(release.tag_name || release.name || APP_VERSION);
  const assets = Array.isArray(release.assets) ? release.assets : [];
  const wantAsset = options.assetName || getPlatformAssetName();
  const exeAsset = assets.find((a) => a.name.toLowerCase() === wantAsset.toLowerCase())
    || (process.platform === 'win32' ? assets.find((a) => /^pii-guard\.exe$/i.test(a.name)) : null);
  const checksumAsset = assets.find((a) => /^SHA256SUMS\.txt$/i.test(a.name));
  const setupAsset = assets.find((a) => /PII-Agent-Guard-Setup.*\.exe$/i.test(a.name));

  return {
    ok: true,
    repo,
    currentVersion: APP_VERSION,
    latestVersion,
    hasUpdate: compareVersions(latestVersion, APP_VERSION) > 0,
    releaseUrl: release.html_url || `https://github.com/${repo}/releases`,
    notes: String(release.body || '').slice(0, 600),
    exeAsset: exeAsset ? { name: exeAsset.name, url: exeAsset.browser_download_url, size: exeAsset.size } : null,
    checksumAsset: checksumAsset ? { name: checksumAsset.name, url: checksumAsset.browser_download_url } : null,
    setupAsset: setupAsset ? { name: setupAsset.name, url: setupAsset.browser_download_url, size: setupAsset.size } : null,
  };
}

function stopRunningWidget() {
  if (process.platform !== 'win32') return;
  try {
    spawnSync('powershell', [
      '-NoProfile',
      '-Command',
      "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.CommandLine -like '*pii-guard-widget.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }",
    ], { stdio: 'ignore', timeout: 5000 });
  } catch {}
}

/**
 * 최신 릴리스의 pii-guard.exe를 다운로드·SHA-256 검증 후 현재 실행 파일과 안전하게 교체하고 재기동한다.
 */
export async function applyUpdate(options = {}) {
  const info = await checkForUpdate(options);
  if (!info.hasUpdate && !options.force) {
    return { updated: false, alreadyLatest: true, ...info };
  }

  const targetExe = options.targetExe || (isStandaloneExe() ? process.execPath : null);
  if (!targetExe) {
    return {
      updated: false,
      needsManual: true,
      ...info,
      message: '현재 개발 스크립트 모드로 실행 중입니다. 저장소에서 최신 코드를 받거나 GitHub Releases의 설치 파일을 실행하세요.',
    };
  }
  if (!info.exeAsset) {
    const want = options.assetName || getPlatformAssetName();
    throw new Error(`최신 릴리스에 현재 OS용 바이너리(${want})가 없습니다.`);
  }

  // 1) 바이너리 다운로드
  const exeRes = await fetchUrl(info.exeAsset.url, { timeoutMs: 60000 });
  if (exeRes.status !== 200 || !exeRes.body.length) {
    throw new Error(`실행 파일 다운로드 실패 (HTTP ${exeRes.status})`);
  }

  // 2) SHA-256 검증 (체크섬 파일이 없거나 값이 다르면 교체하지 않음)
  if (!info.checksumAsset) {
    throw new Error('릴리스에 SHA256SUMS.txt가 없어 파일을 검증할 수 없습니다. 업데이트를 중단했습니다.');
  }
  const sumRes = await fetchUrl(info.checksumAsset.url, { timeoutMs: 15000 });
  if (sumRes.status !== 200) throw new Error(`체크섬 파일 다운로드 실패 (HTTP ${sumRes.status})`);
  const expected = parseSha256Sums(sumRes.body.toString('utf8')).get(info.exeAsset.name);
  if (!expected) throw new Error(`SHA256SUMS.txt에 ${info.exeAsset.name} 항목이 없습니다.`);
  const actual = sha256Buffer(exeRes.body);
  if (actual !== expected) {
    throw new Error(`SHA-256 무결성 검증 실패 (기대: ${expected.slice(0, 12)}..., 실제: ${actual.slice(0, 12)}...)`);
  }

  if (options.dryRun) {
    return { updated: true, dryRun: true, ...info };
  }

  // 같은 폴더에 받아 두고 이름만 바꿔, 교체 도중에 끊겨도 반쯤 쓰인 실행 파일이 남지 않게 한다.
  const newFile = `${targetExe}.new`;
  fs.writeFileSync(newFile, exeRes.body);
  if (process.platform !== 'win32') fs.chmodSync(newFile, 0o755);

  // 3) 실행 중인 프록시·위젯 중지 후 원자적 교체 (Windows는 실행 중 exe rename 허용)
  if (!options.skipRestart) {
    await stopDaemon();
    stopRunningWidget();
  }

  const oldPath = `${targetExe}.old`;
  if (fs.existsSync(oldPath)) {
    try { fs.unlinkSync(oldPath); } catch {}
  }
  if (fs.existsSync(targetExe)) {
    fs.renameSync(targetExe, oldPath);
  }
  try {
    fs.renameSync(newFile, targetExe);
  } catch (err) {
    // 교체 실패 시 원본 즉시 롤백
    if (fs.existsSync(oldPath) && !fs.existsSync(targetExe)) {
      fs.renameSync(oldPath, targetExe);
    }
    throw err;
  }

  // 4) 새 버전 바이너리로 기존 맞춤 프로필을 보존하며 설정(훅·위젯·IDE 확장) 최신화 및 프록시·위젯 재시작
  if (!options.skipRestart) {
    spawnSync(targetExe, ['init', '--preserve-profile'], { stdio: 'ignore', windowsHide: true, timeout: 60000 });
    const relaunch = spawn(targetExe, ['ensure', '--quiet'], {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
    });
    relaunch.unref();
  }

  return { updated: true, ...info, targetExe };
}
