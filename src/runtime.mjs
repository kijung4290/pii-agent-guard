// 개발(Node 스크립트) 모드와 단일 실행파일(Node SEA .exe) 모드를 투명하게 통합하는 런타임 헬퍼.
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

export const APP_VERSION = '0.2.7';
export const DEFAULT_GITHUB_REPO = process.env.PII_GUARD_REPO || 'kijung4290/pii-agent-guard';

let seaMod = null;
try {
  // CJS 번들(Node SEA)에서는 전역 require를 직접 사용하고, ESM 개발 모드에서는 createRequire 사용
  // eslint-disable-next-line no-undef
  const req = typeof require === 'function' ? require : createRequire(import.meta.url);
  seaMod = req('node:sea');
} catch {
  seaMod = null;
}

export function isStandaloneExe() {
  try {
    return Boolean(seaMod && typeof seaMod.isSea === 'function' && seaMod.isSea());
  } catch {
    return false;
  }
}

/**
 * SEA 내장 애셋 또는 로컬 파일을 UTF-8 문자열로 읽는다.
 */
export function readAssetText(assetKey, localFallbackPath) {
  if (isStandaloneExe()) {
    try {
      return seaMod.getAsset(assetKey, 'utf8');
    } catch {
      // fallback
    }
  }
  return fs.readFileSync(localFallbackPath, 'utf8');
}

/**
 * 현재 프로세스 자기 자신을 재실행할 커맨드(bin + prefixArgs)를 반환한다.
 * - 단일 exe(SEA): { bin: "C:\\...\\pii-guard.exe", prefixArgs: [] }
 * - 개발 스크립트: { bin: "C:\\...\\node.exe", prefixArgs: ["C:\\...\\pii-guard-entry.mjs"] }
 */
export function getSelfInvoke(paths, packageRoot) {
  if (isStandaloneExe()) {
    return { bin: process.execPath, prefixArgs: [] };
  }
  const entryPath = path.join(paths.shimsDir, 'pii-guard-entry.mjs');
  const script = fs.existsSync(entryPath) ? entryPath : path.join(packageRoot, 'bin', 'pii-guard.mjs');
  return { bin: process.execPath, prefixArgs: [script] };
}
