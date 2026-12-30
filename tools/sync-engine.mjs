// personal-information-filter-in-ai의 검출 엔진 5종을 vendor/detector/로 동기화한다.
// 독립 GitHub 저장소 빌드 및 단일 실행파일(pii-guard.exe) 패키징의 단일 원본 유지용.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(__dirname, '..');
const srcDir = process.env.PII_SOURCE_EXT_DIR || path.resolve(pkgRoot, '../personal-information-filter-in-ai/extension');
const destDir = path.join(pkgRoot, 'vendor', 'detector');

const FILES = ['locale.js', 'detector.js', 'review.js', 'hash.js', 'files.js'];

if (!fs.existsSync(srcDir)) {
  console.error(`[오류] 원본 확장 폴더를 찾을 수 없습니다: ${srcDir}`);
  process.exit(1);
}

fs.mkdirSync(destDir, { recursive: true });
for (const name of FILES) {
  const from = path.join(srcDir, name);
  const to = path.join(destDir, name);
  fs.copyFileSync(from, to);
  console.log(`동기화: ${name}`);
}
console.log(`[완료] ${destDir}`);
