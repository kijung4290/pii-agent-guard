// AI 추론 요청 본문 압축 해제 및 구조화 텍스트·이미지 추출기.
// 에이전트 자동 메타(<system-reminder>, developer/system role, ID 필드) 오탐을 줄이면서
// 사용자 입력·파일 읽기 결과(tool_result / function_call_output)는 빠짐없이 검사한다.
import zlib from 'node:zlib';

export const INFERENCE_PATH_RE = /^\/v1\/messages\b|^\/v1\/responses\b|^\/v1\/chat\/completions\b|^\/backend-api\/codex\/responses\b|^\/backend-api\/(?:f\/)?conversation\b/;

const META_PREFIXES = [
  '<system-reminder>',
  '<environment_context>',
  '<permissions ',
  '<collaboration_mode>',
  '# AGENTS.md',
];

const SKIP_KEYS = new Set([
  'id',
  'call_id',
  'tool_use_id',
  'cache_control',
  'model',
  'previous_response_id',
  'response_id',
  'encrypted_content',
]);

export function isInferencePath(urlPath = '') {
  return INFERENCE_PATH_RE.test(String(urlPath));
}

export function decompressBody(buf, encoding = '') {
  if (!buf || !buf.length) return { text: '', unread: false };
  const enc = String(encoding || '').toLowerCase().trim();
  try {
    let raw = buf;
    if (enc === 'gzip' || enc === 'x-gzip') raw = zlib.gunzipSync(buf);
    else if (enc === 'deflate') raw = zlib.inflateSync(buf);
    else if (enc === 'br') raw = zlib.brotliDecompressSync(buf);
    else if (enc === 'zstd' && typeof zlib.zstdDecompressSync === 'function') raw = zlib.zstdDecompressSync(buf);
    else if (enc && enc !== 'identity') return { text: '', unread: true };
    const text = raw.toString('utf8');
    return { text, unread: text.includes('\uFFFD') };
  } catch {
    return { text: '', unread: true };
  }
}

function walkValue(value, out, stats, keyName = '') {
  if (value == null) return;
  if (typeof value === 'string') {
    if (keyName === 'data' && value.length > 200 && /^[A-Za-z0-9+/=\s]+$/.test(value.slice(0, 128))) {
      stats.images += 1;
      return;
    }
    if (value.startsWith('data:image/')) {
      stats.images += 1;
      return;
    }
    const trimmed = value.trimStart();
    for (const prefix of META_PREFIXES) {
      if (trimmed.startsWith(prefix)) return;
    }
    if (value.length >= 2) out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) walkValue(item, out, stats, keyName);
    return;
  }
  if (typeof value === 'object') {
    if (value.type === 'image' || value.type === 'image_url' || value.type === 'input_image') {
      stats.images += 1;
    }
    if (value.role === 'developer' || value.role === 'system') return;
    for (const [k, v] of Object.entries(value)) {
      if (SKIP_KEYS.has(k)) continue;
      walkValue(v, out, stats, k);
    }
  }
}

/**
 * JSON 또는 일반 텍스트 요청 본문에서 검사 대상 문자열 목록과 이미지 개수를 추출한다.
 */
export function extractInspectableContent(text) {
  const source = String(text || '');
  if (!source.trim()) return { texts: [], images: 0, parseError: false };

  const stats = { images: 0 };
  const texts = [];

  if (source.trimStart().startsWith('{')) {
    try {
      const parsed = JSON.parse(source);
      // Claude Messages / OpenAI Chat Completions
      if (Array.isArray(parsed.messages)) {
        for (const msg of parsed.messages) walkValue(msg, texts, stats);
      }
      // Codex / OpenAI Responses (HTTP 및 WebSocket response.create)
      if (Array.isArray(parsed.input)) {
        for (const item of parsed.input) walkValue(item, texts, stats);
      } else if (typeof parsed.input === 'string') {
        walkValue(parsed.input, texts, stats);
      }
      if (!parsed.messages && !parsed.input) {
        walkValue(parsed, texts, stats);
      }
      return { texts, images: stats.images, parseError: false };
    } catch {
      return { texts: [source], images: 0, parseError: true };
    }
  }

  return { texts: [source], images: 0, parseError: false };
}

/**
 * JSON 또는 일반 텍스트 요청 본문에서 검사 대상 문자열을 비동기 치환기(transformText)로
 * 직접 가림 처리한 새 본문 문자열을 만든다.
 * @param {string} text
 * @param {(str: string) => Promise<{ changed: boolean, masked: string }>} transformText
 */
export async function maskInspectableContent(text, transformText) {
  const source = String(text || '');
  if (!source.trim()) return { changed: false, output: source, images: 0 };

  const stats = { images: 0, changed: false };

  async function walkReplace(value, keyName = '') {
    if (value == null) return value;
    if (typeof value === 'string') {
      if (keyName === 'data' && value.length > 200 && /^[A-Za-z0-9+/=\s]+$/.test(value.slice(0, 128))) {
        stats.images += 1;
        return value;
      }
      if (value.startsWith('data:image/')) {
        stats.images += 1;
        return value;
      }
      const trimmed = value.trimStart();
      for (const prefix of META_PREFIXES) {
        if (trimmed.startsWith(prefix)) return value;
      }
      if (value.length < 2) return value;
      const res = await transformText(value);
      if (res.changed) {
        stats.changed = true;
        return res.masked;
      }
      return value;
    }
    if (Array.isArray(value)) {
      const next = new Array(value.length);
      for (let i = 0; i < value.length; i++) {
        next[i] = await walkReplace(value[i], keyName);
      }
      return next;
    }
    if (typeof value === 'object') {
      if (value.type === 'image' || value.type === 'image_url' || value.type === 'input_image') {
        stats.images += 1;
      }
      if (value.role === 'developer' || value.role === 'system') return value;
      const next = { ...value };
      for (const [k, v] of Object.entries(value)) {
        if (SKIP_KEYS.has(k)) continue;
        next[k] = await walkReplace(v, k);
      }
      return next;
    }
    return value;
  }

  if (source.trimStart().startsWith('{')) {
    try {
      const parsed = JSON.parse(source);
      const out = { ...parsed };
      let targeted = false;
      if (Array.isArray(parsed.messages)) {
        targeted = true;
        out.messages = await walkReplace(parsed.messages, 'messages');
      }
      if (Array.isArray(parsed.input) || typeof parsed.input === 'string') {
        targeted = true;
        out.input = await walkReplace(parsed.input, 'input');
      }
      const finalObj = targeted ? out : await walkReplace(parsed);
      return {
        changed: stats.changed,
        output: stats.changed ? JSON.stringify(finalObj) : source,
        images: stats.images,
      };
    } catch {
      const res = await transformText(source);
      return { changed: res.changed, output: res.changed ? res.masked : source, images: 0 };
    }
  }

  const res = await transformText(source);
  return { changed: res.changed, output: res.changed ? res.masked : source, images: 0 };
}

export function compressBody(text, encoding = '') {
  const buf = Buffer.from(String(text || ''), 'utf8');
  const enc = String(encoding || '').toLowerCase().trim();
  if (!enc || enc === 'identity') return { buf, encoding: '' };
  if (enc === 'gzip' || enc === 'x-gzip') return { buf: zlib.gzipSync(buf), encoding: enc };
  if (enc === 'deflate') return { buf: zlib.deflateSync(buf), encoding: enc };
  if (enc === 'br') return { buf: zlib.brotliCompressSync(buf), encoding: enc };
  if (enc === 'zstd' && typeof zlib.zstdCompressSync === 'function') return { buf: zlib.zstdCompressSync(buf), encoding: enc };
  // 지원하지 않는 재압축 포맷이면 평문 UTF-8로 보냄(Content-Encoding 제거)
  return { buf, encoding: '' };
}
