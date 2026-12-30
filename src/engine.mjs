// 기존 크롬 확장(personal-information-filter-in-ai)의 순수 JS 검출 엔진을 그대로 로드하는 어댑터.
// 규칙을 중복 작성하지 않아 크롬 확장과 100% 동일한 검출 기준을 유지한다.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { VENDOR_EXT_DIR, WORKSPACE_EXT_DIR } from './paths.mjs';
import { isStandaloneExe, readAssetText } from './runtime.mjs';

let loaded = false;

export async function loadEngine(extDir) {
  if (loaded && globalThis.PromptShieldDetector) {
    return {
      detector: globalThis.PromptShieldDetector,
      review: globalThis.PromptShieldReview,
      hash: globalThis.PromptShieldHash,
      files: globalThis.PromptShieldFiles,
      locale: globalThis.PromptShieldLocale,
    };
  }
  const modules = ['locale.js', 'detector.js', 'review.js', 'hash.js', 'files.js'];
  const baseDir = extDir
    || process.env.PII_GUARD_EXT_DIR
    || (fs.existsSync(VENDOR_EXT_DIR) ? VENDOR_EXT_DIR : WORKSPACE_EXT_DIR);

  for (const file of modules) {
    let code;
    if (isStandaloneExe()) {
      code = readAssetText(`detector/${file}`, path.join(baseDir, file));
    } else {
      const full = path.join(baseDir, file);
      if (!fs.existsSync(full)) {
        throw new Error(`검출 엔진 모듈을 찾을 수 없습니다: ${full}`);
      }
      code = fs.readFileSync(full, 'utf8');
    }
    vm.runInThisContext(code, { filename: `pii-detector/${file}` });
  }
  loaded = true;
  return {
    detector: globalThis.PromptShieldDetector,
    review: globalThis.PromptShieldReview,
    hash: globalThis.PromptShieldHash,
    files: globalThis.PromptShieldFiles,
    locale: globalThis.PromptShieldLocale,
  };
}

/**
 * 검출 항목을 종류별 건수 객체와 한국어 요약 문구로 정리한다. (원문 미포함)
 */
export function summarizeFindings(found, TYPES) {
  const counts = {};
  for (const f of found) {
    const label = TYPES[f.type]?.label || f.type;
    counts[label] = (counts[label] || 0) + 1;
  }
  const summary = Object.entries(counts)
    .map(([label, n]) => `${label} ${n}건`)
    .join(', ');
  return { counts, summary };
}

/**
 * 텍스트 검사 + 정책 적용 + 가린 문장 생성.
 * @param {Map<string, string>} [sharedBook] 한 요청/대화 안에서 같은 이름·번호에 같은 태그([이름1])를 유지하기 위한 번호표
 */
export async function scanText(text, policyState, sharedBook = new Map()) {
  const { detector, review, hash } = await loadEngine();
  const { TYPES, detect } = detector;
  const { policy, plan, replace, mayPass } = review;

  const source = String(text || '');
  if (!source.trim()) {
    return { blocked: false, found: [], counts: {}, summary: '', masked: source, book: sharedBook, uncertain: false };
  }

  const effective = policy(policyState.prefs);
  const hashFn = policyState.exceptionSecret ? hash.hasher(policyState.exceptionSecret) : null;
  const exceptSet = effective.strict ? new Set() : new Set(policyState.exceptions || []);

  const options = {
    off: effective.off,
    welfare: effective.welfare,
    sensitiveAlone: effective.sensitiveAlone,
    custom: policyState.alwaysBlock || [],
    allowed: exceptSet.size && hashFn
      ? (value) => exceptSet.has(hashFn(detector.clean(value)))
      : () => false,
  };

  const found = detect(source, options);
  if (!found.length) {
    return { blocked: false, found: [], counts: {}, summary: '', masked: source, book: sharedBook, uncertain: false };
  }

  const { counts, summary } = summarizeFindings(found, TYPES);
  const { changes, book } = plan(found, sharedBook);
  const masked = replace(source, changes);

  const canOverride = mayPass(policyState.prefs, found, false);
  return {
    blocked: true,
    found,
    counts,
    summary,
    masked,
    book,
    canOverride,
    uncertain: false,
  };
}

/**
 * 로컬 파일을 읽어 텍스트를 추출하고 개인정보를 검사한다.
 * TXT/CSV/MD/DOCX/XLSX/PPTX/HWPX/HWP를 지원하며, 읽지 못한 파일(PDF/이미지/암호화 등)은 uncertain=true로 반환한다.
 */
export async function scanFile(filePath, policyState) {
  const { files, review } = await loadEngine();
  const stat = fs.statSync(filePath);
  const rawBuf = fs.readFileSync(filePath);
  const name = path.basename(filePath);

  const fileLike = {
    name,
    size: stat.size,
    type: '',
    async arrayBuffer() {
      return rawBuf.buffer.slice(rawBuf.byteOffset, rawBuf.byteOffset + rawBuf.byteLength);
    },
  };

  const extracted = await files.readFile(fileLike);
  const uncertain = Array.isArray(extracted.notes) && extracted.notes.length > 0;
  const textResult = await scanText(extracted.text || '', policyState);

  const { strict } = review.policy(policyState.prefs);
  const blockedByUncertain = !textResult.blocked && uncertain && (strict || policyState.prefs.blockUnreadableFiles);

  if (blockedByUncertain) {
    return {
      ...textResult,
      blocked: true,
      uncertain: true,
      notes: extracted.notes,
      summary: `미판독 파일(${extracted.notes.join(', ')})`,
    };
  }

  return {
    ...textResult,
    uncertain,
    notes: extracted.notes || [],
  };
}
