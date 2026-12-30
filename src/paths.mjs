// 플랫폼별 안전 경로 계산.
// Windows OpenSSL(NODE_EXTRA_CA_CERTS / SSL_CERT_FILE)은 한글 경로를 열지 못하므로
// 인증서 경로는 반드시 ASCII 전용 경로를 보장한다.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { isStandaloneExe } from './runtime.mjs';

const __dirname = isStandaloneExe()
  ? path.dirname(process.execPath)
  : (typeof import.meta?.url === 'string' ? path.dirname(fileURLToPath(import.meta.url)) : path.dirname(process.execPath));
export const PACKAGE_ROOT = isStandaloneExe() ? path.dirname(process.execPath) : path.resolve(__dirname, '..');
export const VENDOR_EXT_DIR = path.join(PACKAGE_ROOT, 'vendor', 'detector');
export const WORKSPACE_EXT_DIR = path.resolve(PACKAGE_ROOT, '../personal-information-filter-in-ai/extension');

const IS_ASCII = /^[\x20-\x7E]+$/;

function canWriteDir(dir) {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const probe = path.join(dir, `.probe-${process.pid}`);
    fs.writeFileSync(probe, 'ok');
    fs.unlinkSync(probe);
    return true;
  } catch {
    return false;
  }
}

/**
 * 데이터 홈 디렉터리 반환.
 * 테스트/격리 실행 시 PII_GUARD_HOME 환경변수로 재지정할 수 있다.
 */
export function getDataDir() {
  if (process.env.PII_GUARD_HOME) {
    return path.resolve(process.env.PII_GUARD_HOME);
  }
  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(localAppData, 'pii-agent-guard');
  }
  const xdg = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(xdg, 'pii-agent-guard');
}

/**
 * OpenSSL/Node 호환을 위해 반드시 ASCII만 포함하는 인증서 디렉터리 반환.
 */
export function getCertDir() {
  if (process.env.PII_GUARD_CERT_DIR) {
    return path.resolve(process.env.PII_GUARD_CERT_DIR);
  }
  const dataCert = path.join(getDataDir(), 'certs');
  if (IS_ASCII.test(dataCert)) return dataCert;

  if (process.platform === 'win32') {
    const candidates = [
      path.join(process.env.ProgramData || 'C:\\ProgramData', 'pii-agent-guard', 'certs'),
      path.join('C:\\Users\\Public', 'pii-agent-guard', 'certs'),
      path.join(os.tmpdir(), 'pii-agent-guard-certs'),
    ];
    for (const c of candidates) {
      if (IS_ASCII.test(c) && canWriteDir(c)) return c;
    }
  }
  return path.join(os.tmpdir(), 'pii-agent-guard-certs');
}

export function getPaths() {
  const dataDir = getDataDir();
  const certDir = getCertDir();
  const home = process.env.PII_GUARD_USER_HOME ? path.resolve(process.env.PII_GUARD_USER_HOME) : os.homedir();
  return {
    dataDir,
    certDir,
    shimsDir: path.join(dataDir, 'shims'),
    backupDir: path.join(dataDir, 'backups'),
    policyFile: path.join(dataDir, 'policy.json'),
    vaultKeyFile: path.join(dataDir, 'vault.key'),
    statsFile: path.join(dataDir, 'stats.json'),
    runtimeFile: path.join(dataDir, 'runtime.json'),
    caCertFile: path.join(certDir, 'ca.pem'),
    caKeyFile: path.join(certDir, 'ca-key.pem'),
    caBundleFile: path.join(certDir, 'ca-bundle.pem'),
    userHome: home,
    claudeSettings: path.join(home, '.claude', 'settings.json'),
    codexHooks: path.join(home, '.codex', 'hooks.json'),
    antigravityHooks: path.join(home, '.gemini', 'config', 'hooks.json'),
  };
}

export function isAsciiPath(p) {
  return IS_ASCII.test(p);
}
