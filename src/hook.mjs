// Layer 1: Claude Code · Codex · Antigravity 3종 공용 Lifecycle Hook 어댑터.
// - action='mask'일 때:
//   * Claude Code / Codex: Layer 2 로컬 DLP 프록시가 최종 출구에서 자동 가림 전송하므로 훅은 통과
//     (프록시가 꺼지면 연결이 거절되고, 프록시를 쓰지 않는 앱에서는 훅이 직접 차단)
//   * Antigravity: read_file 호출 시 가린 임시 사본을 만들고 overwrite.Path로 자동 치환, 프롬프트는 차단 + 가린 문장 클립보드 복사
// - action='block'일 때: 3종 모두 1차 사전 차단 수행
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { scanFile, scanText } from './engine.mjs';
import { loadPolicy, recordStat } from './policy.mjs';

const FILE_PATH_KEYS = ['Path', 'path', 'file_path', 'filePath', 'target_file', 'TargetFile'];

// 한국어 조사 및 문장 끝 구두점 제거 후보 (예: @명단.csv를, @메모.txt에서, @a.csv,)
const KO_SUFFIX_RE = /(?:으로부터|로부터|에서는|에서의|으로서|로서|으로|에서|에게|한테|부터|까지|처럼|보다|라고|하고|이랑|랑|을|를|은|는|이|가|에|의|로|도|와|과|만)$/;
const TRAILING_PUNCT_RE = /[.,;:!?)\]}>'"]+$/;

function resolveExistingFile(rawToken, cwd) {
  const candidates = [];
  const base = String(rawToken || '').trim();
  if (!base) return null;
  candidates.push(base);

  const noPunct = base.replace(TRAILING_PUNCT_RE, '');
  if (noPunct && noPunct !== base) candidates.push(noPunct);

  const noKo = noPunct.replace(KO_SUFFIX_RE, '');
  if (noKo && noKo !== noPunct) candidates.push(noKo);

  const noKoPunct = noKo.replace(TRAILING_PUNCT_RE, '');
  if (noKoPunct && noKoPunct !== noKo) candidates.push(noKoPunct);

  for (const cand of candidates) {
    if (!cand || cand.startsWith('http://') || cand.startsWith('https://')) continue;
    const abs = path.isAbsolute(cand) ? cand : path.resolve(cwd, cand);
    try {
      if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
        return { matchedToken: cand, absPath: abs };
      }
    } catch {}
  }
  return null;
}

/**
 * 프롬프트 문장 안의 @파일 멘션(@파일명, @"공백 경로.csv", @명단.csv를 등)을 찾아
 * 실제로 디스크에 존재하는 파일 목록을 반환한다. (이메일 user@domain.com은 제외)
 */
export function extractAtMentionedFiles(text, cwd = process.cwd()) {
  const src = String(text || '');
  if (!src.includes('@')) return [];

  const found = [];
  const seen = new Set();
  // @ 바로 앞이 문자열 시작이거나 공백/괄호/따옴표/구두점일 때만 멘션으로 인식 (이메일 오탐 방지)
  const re = /(^|[\s([{"'`,;:])@(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"'`<>|]+))/g;
  let m;
  while ((m = re.exec(src)) !== null) {
    const quoted = m[2] || m[3];
    const bare = m[4];
    const raw = quoted || bare || '';
    const resolved = resolveExistingFile(raw, cwd);
    if (!resolved) continue;
    const key = resolved.absPath.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);

    const mentionStart = m.index + m[1].length;
    const rawSpan = quoted
      ? `@${src[mentionStart + 1]}${quoted}${src[mentionStart + 1]}`
      : `@${resolved.matchedToken}`;
    found.push({
      mention: rawSpan,
      rawToken: resolved.matchedToken,
      absPath: resolved.absPath,
    });
  }
  return found;
}

function formatAtMentionPath(filePath) {
  return /\s/.test(filePath) ? `@"${filePath}"` : `@${filePath}`;
}

function mergeCounts(target, extra = {}) {
  for (const [k, v] of Object.entries(extra || {})) {
    target[k] = (target[k] || 0) + v;
  }
  return target;
}

async function scanAtMentionedFiles(text, cwd, policyState, { createMaskedCopies = false } = {}) {
  const mentions = extractAtMentionedFiles(text, cwd);
  if (!mentions.length) {
    return { blocked: false, files: [], counts: {}, rewrittenPrompt: text };
  }

  const hits = [];
  const totalCounts = {};
  let rewritten = text;

  for (const item of mentions) {
    const fRes = await scanFile(item.absPath, policyState);
    if (!fRes.blocked) continue;
    mergeCounts(totalCounts, fRes.counts);

    let maskedPath = '';
    if (createMaskedCopies && fRes.masked && !fRes.uncertain) {
      maskedPath = writeMaskedTempCopy(item.absPath, fRes.masked);
      rewritten = rewritten.replaceAll(item.mention, formatAtMentionPath(maskedPath));
    }
    hits.push({
      name: path.basename(item.absPath),
      absPath: item.absPath,
      mention: item.mention,
      summary: fRes.summary,
      uncertain: Boolean(fRes.uncertain),
      maskedPath,
    });
  }

  return {
    blocked: hits.length > 0,
    files: hits,
    counts: totalCounts,
    rewrittenPrompt: rewritten,
  };
}

function extractCandidateFilePath(args = {}, cwd = process.cwd()) {
  if (!args || typeof args !== 'object') return '';
  for (const k of FILE_PATH_KEYS) {
    if (typeof args[k] === 'string' && args[k].trim()) {
      const p = args[k].trim();
      return path.isAbsolute(p) ? p : path.resolve(cwd, p);
    }
  }
  return '';
}

function extractCommandText(args = {}) {
  if (!args || typeof args !== 'object') return '';
  return String(args.CommandLine || args.command || args.cmd || '');
}

/**
 * 이 앱의 통신이 로컬 프록시를 지나는지 환경변수로 확인한다.
 * 전역 프록시 환경변수를 끄고 데스크톱 앱을 쓰는 경우처럼 프록시를 거치지 않으면 가림 치환이 일어나지 않는다.
 */
export function usesGuardProxy(policyState, env = process.env) {
  const port = Number(policyState?.prefs?.proxyPort) || 18765;
  return [env.HTTPS_PROXY, env.https_proxy].some((value) => {
    try {
      const url = new URL(value);
      return ['127.0.0.1', 'localhost'].includes(url.hostname) && Number(url.port) === port;
    } catch {
      return false;
    }
  });
}

function tryCopyToClipboard(text) {
  if (!text || process.env.PII_GUARD_NO_CLIPBOARD === '1') return false;
  try {
    if (process.platform === 'win32') {
      const res = spawnSync('powershell', ['-NoProfile', '-Command', '[Console]::InputEncoding=[Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())'], {
        input: text,
        encoding: 'utf8',
        timeout: 2000,
      });
      return res.status === 0;
    }
    if (process.platform === 'darwin') {
      const res = spawnSync('pbcopy', [], { input: text, encoding: 'utf8', timeout: 2000 });
      return res.status === 0;
    }
    // Linux (Wayland wl-copy -> X11 xclip -> xsel 순 시도)
    for (const [cmd, args] of [['wl-copy', []], ['xclip', ['-selection', 'clipboard']], ['xsel', ['--clipboard', '--input']]]) {
      const res = spawnSync(cmd, args, { input: text, encoding: 'utf8', timeout: 2000 });
      if (res.status === 0) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function writeMaskedTempCopy(originalPath, maskedText) {
  const dir = path.join(os.tmpdir(), 'pii-guard-masked');
  fs.mkdirSync(dir, { recursive: true });
  const hash = crypto.createHash('sha1').update(`${originalPath}:${Date.now()}`).digest('hex').slice(0, 8);
  const base = path.basename(originalPath, path.extname(originalPath));
  const ext = path.extname(originalPath);
  const safeExt = /\.(?:txt|csv|tsv|md|json|jsonl|xml|html?|ya?ml|log|sql|py|js|mjs|ts|tsx|jsx|css)$/i.test(ext) ? ext : '.txt';
  const outPath = path.join(dir, `${base}.masked.${hash}${safeExt}`);
  fs.writeFileSync(outPath, maskedText, 'utf8');
  return outPath;
}

/**
 * 훅 입력 JSON을 평가하고, 에이전트별 표준 출력과 종료 코드를 반환한다.
 * @returns {Promise<{ exitCode: number, stdout: string, stderr: string, blocked: boolean, maskedPath?: string }>}
 */
export async function evaluateHook(agent, payload = {}, policyState = loadPolicy()) {
  if (policyState?.prefs?.enabled === false) {
    return formatToolAllow(agent);
  }

  const action = policyState?.prefs?.action || 'mask';
  // Claude Code / Codex는 action='mask'일 때 Layer 2 프록시가 최종 출구에서 자동 가림 치환을 담당한다.
  // 프록시를 거치지 않는 앱에서는 원문이 그대로 나가므로 통과시키지 않고 아래에서 직접 검사해 막는다.
  if ((agent === 'claude' || agent === 'codex') && action === 'mask' && usesGuardProxy(policyState)) {
    return formatToolAllow(agent);
  }

  const cwd = payload.cwd || process.cwd();
  const event = payload.hookEventName || payload.hook_event_name || '';

  // 1) 프롬프트 제출 전 검사 (직접 입력 텍스트 + @파일 멘션 사전 검사)
  if (agent === 'claude' && (event === 'UserPromptSubmit' || typeof payload.prompt === 'string')) {
    const promptText = payload.prompt || '';
    const res = await scanText(promptText, policyState);
    const atRes = await scanAtMentionedFiles(promptText, cwd, policyState, { createMaskedCopies: false });
    if (res.blocked || atRes.blocked) {
      const counts = mergeCounts({ ...res.counts }, atRes.counts);
      recordStat('hook-claude-prompt', counts);
      const reasons = [];
      if (res.blocked) reasons.push(`프롬프트 본문(${res.summary})`);
      for (const f of atRes.files) reasons.push(`@파일 ${f.name}(${f.summary})`);
      const extra = res.blocked ? `\n가린 문장 예시:\n${res.masked}` : '';
      const msg = `[PII Agent Guard] 개인정보가 감지되어 프롬프트 전송을 차단했습니다 (${reasons.join(', ')}).${extra}`;
      return { exitCode: 2, stdout: '', stderr: msg, blocked: true };
    }
    return { exitCode: 0, stdout: '', stderr: '', blocked: false };
  }

  if (agent === 'codex' && (event === 'UserPromptSubmit' || typeof payload.prompt === 'string')) {
    const promptText = payload.prompt || '';
    const res = await scanText(promptText, policyState);
    const atRes = await scanAtMentionedFiles(promptText, cwd, policyState, { createMaskedCopies: false });
    if (res.blocked || atRes.blocked) {
      const counts = mergeCounts({ ...res.counts }, atRes.counts);
      recordStat('hook-codex-prompt', counts);
      const reasons = [];
      if (res.blocked) reasons.push(`프롬프트 본문(${res.summary})`);
      for (const f of atRes.files) reasons.push(`@파일 ${f.name}(${f.summary})`);
      const extra = res.blocked ? `\n가린 문장 예시:\n${res.masked}` : '';
      const msg = `[PII Agent Guard] 개인정보가 감지되어 프롬프트 전송을 차단했습니다 (${reasons.join(', ')}).${extra}`;
      return { exitCode: 0, stdout: JSON.stringify({ decision: 'block', reason: msg }), stderr: '', blocked: true };
    }
    return { exitCode: 0, stdout: '{}', stderr: '', blocked: false };
  }

  if (agent === 'antigravity' && event === 'PreInvocation') {
    if ((payload.invocationNum ?? 0) === 0 && payload.lastUserInput) {
      const userInput = payload.lastUserInput;
      const res = await scanText(userInput, policyState);
      const atRes = await scanAtMentionedFiles(userInput, cwd, policyState, {
        createMaskedCopies: action === 'mask',
      });

      if (res.blocked || atRes.blocked) {
        const counts = mergeCounts({ ...res.counts }, atRes.counts);
        recordStat(atRes.blocked ? 'hook-antigravity-atfile' : 'hook-antigravity-prompt', counts);

        // 프롬프트 본문 가림 + @파일 가린 사본 경로 치환 결합
        let safePrompt = res.blocked ? res.masked : userInput;
        if (action === 'mask' && atRes.blocked) {
          for (const f of atRes.files) {
            if (f.maskedPath) {
              safePrompt = safePrompt.replaceAll(f.mention, formatAtMentionPath(f.maskedPath));
            }
          }
        }

        const reasons = [];
        if (res.blocked) reasons.push(`직접 입력(${res.summary})`);
        for (const f of atRes.files) reasons.push(`@파일 ${f.name}(${f.summary})`);

        const allFilesMasked = atRes.files.every((f) => Boolean(f.maskedPath));
        const canCopySafe = action === 'mask' && allFilesMasked;
        const copied = canCopySafe ? tryCopyToClipboard(safePrompt) : false;
        const pasteKey = process.platform === 'darwin' ? 'Cmd+V' : 'Ctrl+V';
        const clipNote = copied ? `\n(안전한 프롬프트를 클립보드에 자동 복사했습니다 — ${pasteKey}로 바로 붙여넣어 전송하세요.)` : '';

        const fileNotes = atRes.files
          .map((f) => (f.maskedPath
            ? `  • ${f.name} → 가린 사본 생성: ${f.maskedPath}`
            : `  • ${f.name} → 원문 차단 (${f.summary})`))
          .join('\n');
        const fileSection = fileNotes ? `\n[@파일 검사 결과]\n${fileNotes}` : '';
        const promptSection = canCopySafe
          ? `\n안전하게 바꾼 입력:\n${safePrompt}`
          : (res.blocked ? `\n가린 문장:\n${res.masked}` : '');

        const msg = `[PII Agent Guard] 개인정보가 감지되어 원문 전송을 멈췄습니다 (${reasons.join(', ')}).${clipNote}${fileSection}${promptSection}`;
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            injectSteps: [{ errorMessage: { userMessage: msg } }],
            terminationBehavior: 'terminate',
          }),
          stderr: '',
          blocked: true,
          maskedFiles: atRes.files.map((f) => f.maskedPath).filter(Boolean),
        };
      }
    }
    return { exitCode: 0, stdout: '{}', stderr: '', blocked: false };
  }

  // 2) 도구 실행 전 검사 (PreToolUse)
  const toolName = payload.toolCall?.name || payload.tool_name || '';
  const toolArgs = payload.toolCall?.args || payload.tool_input || {};

  if (event === 'PreToolUse' || toolName) {
    // 2-A) 파일 경로가 지정된 도구(Read / read_file / view_file / Grep 등)
    const filePath = extractCandidateFilePath(toolArgs, cwd);
    if (filePath && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
      const res = await scanFile(filePath, policyState);
      if (res.blocked) {
        // Antigravity + mask 모드 + 텍스트 추출 성공: 가린 임시 사본을 만들어 Path를 안전하게 리다이렉트
        if (agent === 'antigravity' && action === 'mask' && res.masked && !res.uncertain && toolName === 'read_file') {
          const maskedPath = writeMaskedTempCopy(filePath, res.masked);
          recordStat('hook-antigravity-file-masked', res.counts);
          return {
            exitCode: 0,
            stdout: JSON.stringify({
              decision: 'allow',
              reason: `[PII Agent Guard] 파일(${path.basename(filePath)})의 개인정보(${res.summary})를 가린 사본으로 자동 전환했습니다.`,
              overwrite: { Path: maskedPath },
            }),
            stderr: '',
            blocked: false,
            maskedPath,
          };
        }
        recordStat(`hook-${agent}-file`, res.counts);
        const reason = `[PII Agent Guard] 파일(${path.basename(filePath)})에서 개인정보가 감지되어 읽기를 차단했습니다 (${res.summary}). 가린 사본을 만든 뒤 작업하세요.`;
        return formatToolDeny(agent, reason);
      }
    }

    // 2-B) 셸 명령 도구(Bash / run_command) 자체에 개인정보가 직접 포함된 경우
    const cmdText = extractCommandText(toolArgs);
    if (cmdText) {
      const res = await scanText(cmdText, policyState);
      if (res.blocked) {
        recordStat(`hook-${agent}-cmd`, res.counts);
        const reason = `[PII Agent Guard] 실행 명령에 개인정보가 포함되어 차단했습니다 (${res.summary}).`;
        return formatToolDeny(agent, reason);
      }
    }

    return formatToolAllow(agent);
  }

  return { exitCode: 0, stdout: '{}', stderr: '', blocked: false };
}

function formatToolDeny(agent, reason) {
  if (agent === 'claude') {
    return { exitCode: 2, stdout: '', stderr: reason, blocked: true };
  }
  if (agent === 'codex') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: reason,
        },
      }),
      stderr: '',
      blocked: true,
    };
  }
  return {
    exitCode: 0,
    stdout: JSON.stringify({ decision: 'deny', reason }),
    stderr: '',
    blocked: true,
  };
}

function formatToolAllow(agent) {
  if (agent === 'antigravity') {
    return { exitCode: 0, stdout: JSON.stringify({ decision: 'allow' }), stderr: '', blocked: false };
  }
  if (agent === 'claude') {
    return { exitCode: 0, stdout: '', stderr: '', blocked: false };
  }
  return { exitCode: 0, stdout: '{}', stderr: '', blocked: false };
}

export async function runHookCli(agent) {
  const normalized = String(agent || '').toLowerCase();
  if (!['claude', 'codex', 'antigravity'].includes(normalized)) {
    process.stderr.write(`지원하지 않는 에이전트입니다: ${agent} (claude | codex | antigravity)\n`);
    process.exit(1);
  }
  let raw = '';
  try {
    raw = fs.readFileSync(0, 'utf8');
  } catch {
    raw = '';
  }
  let payload = {};
  if (raw.trim()) {
    try {
      payload = JSON.parse(raw);
    } catch {
      payload = {};
    }
  }
  const result = await evaluateHook(normalized, payload);
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr + '\n');
  process.exit(result.exitCode);
}
