// 멀티 OS 단일 독립 실행파일 빌더 — Node.js 공식 SEA(Single Executable Application) 사용.
// 결과물은 Node.js·OpenSSL·Git이 전혀 없는 Windows / macOS(arm64·x64) / Linux(x64·arm64)에서 단독 실행된다.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const distDir = path.join(pkgRoot, 'dist');
fs.mkdirSync(distDir, { recursive: true });

const args = process.argv.slice(2);
function flagVal(name) {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : '';
}

const targetArch = flagVal('--target-arch') || process.arch;
const customNodeBin = flagVal('--node-binary') || '';
const isCrossArch = targetArch !== process.arch;

function getOutputBinaryName() {
  if (process.platform === 'win32') return 'pii-guard.exe';
  if (process.platform === 'darwin') return targetArch === 'arm64' ? 'pii-guard-darwin-arm64' : 'pii-guard-darwin-x64';
  if (process.platform === 'linux') return targetArch === 'arm64' ? 'pii-guard-linux-arm64' : 'pii-guard-linux-x64';
  return `pii-guard-${process.platform}-${targetArch}`;
}

// 1) vendor/detector 확인 (없으면 상위 워크스페이스에서 자동 동기화 시도)
const vendorDir = path.join(pkgRoot, 'vendor', 'detector');
if (!fs.existsSync(path.join(vendorDir, 'detector.js'))) {
  execFileSync(process.execPath, [path.join(__dirname, 'sync-engine.mjs')], { stdio: 'inherit' });
}

// 2) esbuild 경로 탐색 (패키지 로컬 -> 상위 워크스페이스 -> npx)
function findEsbuild() {
  const ext = process.platform === 'win32' ? '.cmd' : '';
  const candidates = [
    path.join(pkgRoot, 'node_modules', '.bin', `esbuild${ext}`),
    path.resolve(pkgRoot, '../node_modules/.bin', `esbuild${ext}`),
    path.resolve(pkgRoot, '../personal-information-filter-in-ai/tests/node_modules/.bin', `esbuild${ext}`),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

const bundleFile = path.join(distDir, 'pii-guard.cjs');
const esbuildBin = findEsbuild();
const esbuildArgs = [
  path.join(pkgRoot, 'bin', 'pii-guard.mjs'),
  '--bundle',
  '--platform=node',
  '--target=node22',
  '--format=cjs',
  `--outfile=${bundleFile}`,
];

console.log(`[1/4] esbuild 번들링 중 (${process.platform}/${process.arch})...`);
if (esbuildBin) {
  const r = spawnSync(esbuildBin, esbuildArgs, { stdio: 'inherit', shell: process.platform === 'win32' });
  if (r.status !== 0) throw new Error('esbuild 번들링 실패');
} else {
  const r = spawnSync('npx', ['--yes', 'esbuild', ...esbuildArgs], { stdio: 'inherit', shell: process.platform === 'win32' });
  if (r.status !== 0) throw new Error('npx esbuild 번들링 실패');
}

// 3) Node SEA 설정 및 블롭 생성 (검출 엔진 5종 + 위젯 + IDE 상태바 확장 내장)
console.log('[2/4] Node SEA 블롭 생성 중...');
const seaBlob = path.join(distDir, 'sea-prep.blob');
const seaConfig = {
  main: bundleFile,
  output: seaBlob,
  disableExperimentalSEAWarning: true,
  useSnapshot: false,
  useCodeCache: false,
  assets: {
    'detector/locale.js': path.join(vendorDir, 'locale.js'),
    'detector/detector.js': path.join(vendorDir, 'detector.js'),
    'detector/review.js': path.join(vendorDir, 'review.js'),
    'detector/hash.js': path.join(vendorDir, 'hash.js'),
    'detector/files.js': path.join(vendorDir, 'files.js'),
    'widget.ps1': path.join(pkgRoot, 'src', 'widget.ps1'),
    'vscode/package.json': path.join(pkgRoot, 'vscode-extension', 'package.json'),
    'vscode/extension.js': path.join(pkgRoot, 'vscode-extension', 'extension.js'),
  },
};
const seaConfigFile = path.join(distDir, 'sea-config.json');
fs.writeFileSync(seaConfigFile, JSON.stringify(seaConfig, null, 2), 'utf8');

execFileSync(process.execPath, ['--experimental-sea-config', seaConfigFile], { stdio: 'inherit' });

// 4) Node 바이너리 복사, (macOS 서명 제거), postject 블롭 주입, (macOS ad-hoc 재서명)
const exeName = getOutputBinaryName();
const baseNodeBin = customNodeBin ? path.resolve(customNodeBin) : process.execPath;
if (!fs.existsSync(baseNodeBin)) {
  throw new Error(`Node 바이너리를 찾을 수 없습니다: ${baseNodeBin}`);
}
console.log(`[3/4] 단일 실행파일(${exeName}) 생성 및 블롭 주입 중 (target=${process.platform}/${targetArch})...`);
const outExe = path.join(distDir, exeName);
fs.copyFileSync(baseNodeBin, outExe);

if (process.platform === 'darwin') {
  execFileSync('codesign', ['--remove-signature', outExe], { stdio: 'inherit' });
}

const postjectArgs = [
  '--yes',
  'postject',
  outExe,
  'NODE_SEA_BLOB',
  seaBlob,
  '--sentinel-fuse',
  'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2',
  ...(process.platform === 'darwin' ? ['--macho-segment-name', 'NODE_SEA'] : []),
];
const pj = spawnSync('npx', postjectArgs, { stdio: 'inherit', shell: process.platform === 'win32' });
if (pj.status !== 0) throw new Error('postject 블롭 주입 실패');

if (process.platform === 'darwin') {
  execFileSync('codesign', ['--sign', '-', outExe], { stdio: 'inherit' });
  execFileSync('codesign', ['--verify', '--strict', outExe], { stdio: 'inherit' });
}
if (process.platform !== 'win32') {
  fs.chmodSync(outExe, 0o755);
}

// 5) 체크섬 생성 및 스모크 테스트
console.log('[4/4] SHA-256 체크섬 생성 및 검증 중...');
const exeBuf = fs.readFileSync(outExe);
const sha = crypto.createHash('sha256').update(exeBuf).digest('hex');
fs.writeFileSync(path.join(distDir, `SHA256SUMS-${exeName}.txt`), `${sha}  ${exeName}\n`, 'utf8');
if (process.platform === 'win32') {
  fs.writeFileSync(path.join(distDir, 'SHA256SUMS.txt'), `${sha}  ${exeName}\n`, 'utf8');
}

if (!isCrossArch) {
  const smoke = spawnSync(outExe, ['--version'], { encoding: 'utf8' });
  if (smoke.status !== 0) {
    throw new Error(`단일 실행파일 검증 실패: ${smoke.stderr || smoke.stdout}`);
  }
  const detectSmoke = spawnSync(outExe, ['detect', '--json'], { encoding: 'utf8' });
  if (detectSmoke.status !== 0) {
    throw new Error(`단일 실행파일 detect 검증 실패: ${detectSmoke.stderr || detectSmoke.stdout}`);
  }
  console.log(`[완료] ${outExe} (v${smoke.stdout.trim()}, ${(exeBuf.length / 1024 / 1024).toFixed(1)} MB)`);
} else {
  if (process.platform === 'darwin') {
    const fileOut = execFileSync('file', [outExe], { encoding: 'utf8' }).trim();
    console.log(`[크로스 빌드 검증] ${fileOut}`);
    if (!fileOut.includes(targetArch)) {
      throw new Error(`타깃 아키텍처(${targetArch}) 불일치: ${fileOut}`);
    }
  }
  console.log(`[완료] ${outExe} (cross ${process.platform}/${targetArch}, ${(exeBuf.length / 1024 / 1024).toFixed(1)} MB)`);
}
console.log(`       SHA-256: ${sha}`);
