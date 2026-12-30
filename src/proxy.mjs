// Layer 2: 차단 전용(Block-Only) 로컬 DLP 포워드 프록시 (HTTP + WebSocket 지원).
// - 127.0.0.1 루프백 전용 바인딩
// - AI API 도메인만 선별 TLS 검사, 그 외(localhost·Herdr/Orca/Paseo 릴레이·일반 웹)는 무간섭 패스스루
// - 개인정보 발견 시 업스트림으로 단 1바이트도 전송하지 않고 로컬에서 즉시 차단
// - 차단된 가린 문장은 디스크가 아닌 메모리에만 최대 5분 보관 후 자동 삭제
import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { ensureLocalCA, issueLeafCert } from './cert.mjs';
import { scanText } from './engine.mjs';
import { loadPolicy, recordStat } from './policy.mjs';
import { compressBody, decompressBody, extractInspectableContent, isInferencePath, maskInspectableContent } from './parser.mjs';

const RECENT_TTL_MS = 5 * 60 * 1000;
const RECENT_MAX = 20;

// 프록시와 앱 사이에서만 쓰는 헤더라 상대 서버로 넘기지 않는다.
const HOP_HEADERS = ['proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'te', 'trailer'];

function makeWsTextFrame(str) {
  const payload = Buffer.from(str, 'utf8');
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x81, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function makeMaskedClientWsFrame(str) {
  const payload = Buffer.from(str, 'utf8');
  const len = payload.length;
  const mask = crypto.randomBytes(4);
  const masked = Buffer.from(payload);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i & 3];

  let header;
  if (len < 126) {
    header = Buffer.from([0x81, 0x80 | len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, mask, masked]);
}

function makeWsCloseFrame(code, reasonText) {
  const reasonBuf = Buffer.from(String(reasonText || '').slice(0, 90), 'utf8');
  const payload = Buffer.alloc(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  return Buffer.concat([Buffer.from([0x88, payload.length]), payload]);
}

function createWsClientInspector(onInspectText, onFrameAllowed, onFrameBlocked) {
  let buf = Buffer.alloc(0);
  let chunks = [];
  let rawFrames = [];
  let inText = false;
  let chain = Promise.resolve();
  let stopped = false;

  return function push(data) {
    if (stopped) return;
    buf = Buffer.concat([buf, data]);
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (buf.length < 4) return;
        payloadLen = buf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (buf.length < 10) return;
        payloadLen = Number(buf.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      const frameLen = offset + maskLen + payloadLen;
      if (buf.length < frameLen) return;

      const rawFrame = Buffer.from(buf.subarray(0, frameLen));
      const payload = Buffer.from(buf.subarray(offset + maskLen, frameLen));
      if (masked) {
        const mask = buf.subarray(offset, offset + 4);
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      }
      buf = buf.subarray(frameLen);

      // ping / pong / close 제어 프레임은 순서 유지하며 통과
      if (opcode >= 8) {
        chain = chain.then(() => { if (!stopped) onFrameAllowed(rawFrame); });
        continue;
      }

      if (opcode === 1) {
        inText = true;
        chunks = [payload];
        rawFrames = [rawFrame];
      } else if (opcode === 0 && inText) {
        chunks.push(payload);
        rawFrames.push(rawFrame);
      } else {
        // 바이너리 프레임: strict/해석불가 검사 전달
        const capturedRaw = rawFrame;
        chain = chain.then(async () => {
          if (stopped) return;
          const verdict = await onInspectText(null, true);
          if (verdict.blocked) {
            stopped = true;
            onFrameBlocked(verdict);
          } else {
            onFrameAllowed(capturedRaw);
          }
        });
        continue;
      }

      if (fin && inText) {
        const fullText = Buffer.concat(chunks).toString('utf8');
        const framesToSend = rawFrames;
        chunks = [];
        rawFrames = [];
        inText = false;

        chain = chain.then(async () => {
          if (stopped) return;
          const verdict = await onInspectText(fullText, false);
          if (verdict.decision === 'block' || verdict.blocked) {
            stopped = true;
            onFrameBlocked(verdict);
            return;
          }
          if (verdict.decision === 'mask' && typeof verdict.rewrittenText === 'string') {
            onFrameAllowed(makeMaskedClientWsFrame(verdict.rewrittenText), verdict);
            return;
          }
          for (const f of framesToSend) onFrameAllowed(f, null);
        });
      }
    }
  };
}

export async function inspectTextPayload(text, policyState, { unread = false } = {}) {
  const strict = policyState.prefs.mode === 'strict';
  const wantMask = (policyState.prefs.action || 'mask') === 'mask';

  if (unread) {
    return {
      decision: 'block',
      blocked: true,
      counts: { '해석불가': 1 },
      summary: '압축·바이너리 본문을 해석할 수 없음',
      masked: '',
      rewrittenText: null,
      images: 0,
    };
  }

  const combinedCounts = {};
  const maskedSnippets = [];
  let sharedBook = new Map();

  if (wantMask) {
    const transformed = await maskInspectableContent(text, async (chunk) => {
      const res = await scanText(chunk, policyState, sharedBook);
      if (res.book) sharedBook = res.book;
      if (res.blocked) {
        for (const [k, v] of Object.entries(res.counts)) {
          combinedCounts[k] = (combinedCounts[k] || 0) + v;
        }
        if (maskedSnippets.length < 3) {
          maskedSnippets.push(res.masked.slice(0, 400));
        }
        return { changed: true, masked: res.masked };
      }
      return { changed: false, masked: chunk };
    });

    // 이미지는 글자 치환이 불가하므로 blockImages/strict 설정에 따라 안전 차단
    if (transformed.images > 0 && (strict || policyState.prefs.blockImages)) {
      return {
        decision: 'block',
        blocked: true,
        counts: { '이미지첨부': transformed.images },
        summary: `이미지 첨부 ${transformed.images}건 (텍스트 검사 불가로 차단)`,
        masked: '',
        rewrittenText: null,
        images: transformed.images,
      };
    }

    if (transformed.changed) {
      const summary = Object.entries(combinedCounts).map(([k, v]) => `${k} ${v}건`).join(', ');
      return {
        decision: 'mask',
        blocked: false,
        counts: combinedCounts,
        summary,
        masked: maskedSnippets.join('\n---\n'),
        rewrittenText: transformed.output,
        images: transformed.images,
      };
    }

    return { decision: 'allow', blocked: false, counts: {}, summary: '', masked: '', rewrittenText: null, images: transformed.images };
  }

  const { texts, images } = extractInspectableContent(text);
  for (const chunk of texts) {
    const res = await scanText(chunk, policyState, sharedBook);
    if (res.book) sharedBook = res.book;
    if (res.blocked) {
      for (const [k, v] of Object.entries(res.counts)) {
        combinedCounts[k] = (combinedCounts[k] || 0) + v;
      }
      if (maskedSnippets.length < 3) {
        maskedSnippets.push(res.masked.slice(0, 400));
      }
    }
  }

  const hasPii = Object.keys(combinedCounts).length > 0;
  if (hasPii) {
    const summary = Object.entries(combinedCounts).map(([k, v]) => `${k} ${v}건`).join(', ');
    return {
      decision: 'block',
      blocked: true,
      counts: combinedCounts,
      summary,
      masked: maskedSnippets.join('\n---\n'),
      rewrittenText: null,
      images,
    };
  }

  if (images > 0 && (strict || policyState.prefs.blockImages)) {
    return {
      decision: 'block',
      blocked: true,
      counts: { '이미지첨부': images },
      summary: `이미지 첨부 ${images}건 (텍스트 검사 불가로 차단)`,
      masked: '',
      rewrittenText: null,
      images,
    };
  }

  return { decision: 'allow', blocked: false, counts: {}, summary: '', masked: '', rewrittenText: null, images };
}

/**
 * 차단 전용 로컬 DLP 프록시 서버 생성 및 시작.
 */
export async function startProxyServer(options = {}) {
  const policyGetter = options.getPolicy || (() => loadPolicy());
  const ca = options.ca || ensureLocalCA();
  const certCache = new Map();
  const getCert = (host) => {
    if (!certCache.has(host)) certCache.set(host, issueLeafCert(ca, host));
    return certCache.get(host);
  };

  const controlToken = options.controlToken || crypto.randomBytes(16).toString('hex');
  const recentBlocked = []; // 메모리 전용 (디스크 저장 없음, 5분 후 자동 만료)
  const onEvent = options.onEvent || (() => {});
  const activeSockets = new Set();
  const innerServers = new Set();

  function trackSocket(sock) {
    if (!sock) return sock;
    activeSockets.add(sock);
    const untrack = () => activeSockets.delete(sock);
    sock.once('close', untrack);
    sock.once('error', untrack);
    return sock;
  }

  function pruneRecent() {
    const cutoff = Date.now() - RECENT_TTL_MS;
    while (recentBlocked.length && recentBlocked[0].tsMs < cutoff) recentBlocked.shift();
  }

  function rememberBlocked(entry) {
    pruneRecent();
    recentBlocked.push({ ...entry, tsMs: Date.now() });
    if (recentBlocked.length > RECENT_MAX) recentBlocked.shift();
    recordStat(entry.transport, entry.counts);
  }

  function shouldInspectHost(host) {
    const policyState = policyGetter();
    if (policyState?.prefs?.enabled === false) return false;
    const list = options.inspectHosts || policyState.prefs.inspectHosts || [];
    return list.includes(host);
  }

  function handleUpgrade(host, port, req, clientSocket, head) {
    const upHeaders = { ...req.headers };
    // 압축된 WebSocket 확장(permessage-deflate)을 제외해 프레임 평문 검사를 보장한다.
    delete upHeaders['sec-websocket-extensions'];

    const isIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
    const upReq = https.request({
      host,
      port: Number(port) || 443,
      method: req.method,
      path: req.url,
      headers: upHeaders,
      ...(isIp ? {} : { servername: host }),
      ca: options.upstreamCa,
    });

    upReq.on('upgrade', (upRes, upSocket, upHead) => {
      trackSocket(upSocket);
      trackSocket(clientSocket);
      onEvent({ event: 'WS_UPGRADE_OK', host, path: req.url });
      let respHead = `HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage || 'Switching Protocols'}\r\n`;
      for (let i = 0; i < upRes.rawHeaders.length; i += 2) {
        respHead += `${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}\r\n`;
      }
      respHead += '\r\n';
      clientSocket.write(respHead);
      if (upHead?.length) clientSocket.write(upHead);

      upSocket.pipe(clientSocket);

      const inspectWs = createWsClientInspector(
        async (fullText, isBinary) => {
          const policyState = policyGetter();
          if (policyState?.prefs?.enabled === false) {
            return { blocked: false, counts: {}, summary: '', masked: '', images: 0 };
          }
          if (isBinary) {
            const strict = policyState.prefs.mode === 'strict';
            if (strict) return inspectTextPayload('', policyState, { unread: true });
            return { blocked: false, counts: {}, summary: '', masked: '', images: 0 };
          }
          return inspectTextPayload(fullText, policyState);
        },
        (rawFrame, maskVerdict) => {
          if (!upSocket.destroyed) {
            if (maskVerdict && maskVerdict.decision === 'mask') {
              onEvent({ event: 'WS_MASKED', host, path: req.url, upstreamBytesSent: rawFrame.length, findings: maskVerdict.counts });
              rememberBlocked({
                ts: new Date().toISOString(),
                outcome: 'masked',
                transport: 'proxy-ws',
                host,
                summary: maskVerdict.summary,
                counts: maskVerdict.counts,
                masked: maskVerdict.masked,
              });
            } else {
              onEvent({ event: 'WS_ALLOWED', host, path: req.url, upstreamBytesSent: rawFrame.length });
            }
            upSocket.write(rawFrame);
          }
        },
        (verdict) => {
          onEvent({ event: 'WS_BLOCKED', host, path: req.url, upstreamBytesSent: 0, findings: verdict.counts });
          rememberBlocked({
            ts: new Date().toISOString(),
            outcome: 'blocked',
            transport: 'proxy-ws',
            host,
            summary: verdict.summary,
            counts: verdict.counts,
            masked: verdict.masked,
          });
          // OpenAI Responses WebSocket 에러 이벤트 전달 후 1008 Policy Violation 종료 (업스트림 0바이트)
          const errPayload = JSON.stringify({
            type: 'error',
            error: {
              type: 'invalid_request_error',
              code: 'pii_blocked',
              message: `[PII Agent Guard] 개인정보가 검출되어 AI 서버 전송을 차단했습니다 (${verdict.summary}). 'pii-guard recent'로 가린 문장을 확인하세요.`,
            },
          });
          try {
            clientSocket.write(makeWsTextFrame(errPayload));
            clientSocket.write(makeWsCloseFrame(1008, `PII blocked: ${verdict.summary}`));
          } catch {}
          clientSocket.end();
          upSocket.destroy();
        },
      );

      if (head?.length) inspectWs(head);
      clientSocket.on('data', (chunk) => inspectWs(chunk));
      clientSocket.on('close', () => upSocket.destroy());
      upSocket.on('close', () => clientSocket.destroy());
      clientSocket.on('error', () => upSocket.destroy());
      upSocket.on('error', () => clientSocket.destroy());
    });

    upReq.on('response', (upRes) => {
      // 업그레이드 거절(401·426 등) 응답. 본문은 청크가 풀린 채로 오므로 전송 방식 헤더를 빼고 연결 종료로 끝을 알린다.
      let respHead = `HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage || ''}\r\n`;
      for (let i = 0; i < upRes.rawHeaders.length; i += 2) {
        if (/^(?:transfer-encoding|connection|keep-alive)$/i.test(upRes.rawHeaders[i])) continue;
        respHead += `${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}\r\n`;
      }
      respHead += 'Connection: close\r\n\r\n';
      clientSocket.write(respHead);
      upRes.pipe(clientSocket);
    });

    upReq.on('error', (err) => {
      onEvent({ event: 'WS_UPGRADE_ERROR', host, path: req.url, message: err.message });
      clientSocket.destroy();
    });
    upReq.end();
  }

  function handleDecryptedRequest(host, port, req, res, { secure = true, requestPath = req.url || '/' } = {}) {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(chunks);
      const method = req.method || 'GET';
      const urlPath = requestPath;
      const inspectable = (method === 'POST' || method === 'PUT' || method === 'PATCH')
        && body.length > 0
        && (options.inspectAllPaths || isInferencePath(urlPath));

      let outBody = body;
      const outHeaders = { ...req.headers };

      if (inspectable) {
        try {
          const policyState = policyGetter();
          if (policyState?.prefs?.enabled !== false) {
            const { text, unread } = decompressBody(body, req.headers['content-encoding']);
            const verdict = await inspectTextPayload(text, policyState, { unread });

            if (verdict.decision === 'block' || verdict.blocked) {
              onEvent({
                event: 'HTTP_BLOCKED',
                host,
                method,
                path: urlPath,
                bodyBytes: body.length,
                upstreamBytesSent: 0,
                findings: verdict.counts,
              });
              rememberBlocked({
                ts: new Date().toISOString(),
                outcome: 'blocked',
                transport: 'proxy-http',
                host,
                summary: verdict.summary,
                counts: verdict.counts,
                masked: verdict.masked,
              });

              const isAnthropic = host.includes('anthropic');
              const status = isAnthropic ? 403 : 400;
              const message = `[PII Agent Guard] 개인정보가 검출되어 AI 서버 전송을 차단했습니다 (${verdict.summary}). 'pii-guard recent'로 가린 문장을 확인하세요.`;
              const errBody = isAnthropic
                ? JSON.stringify({ type: 'error', error: { type: 'permission_error', message } })
                : JSON.stringify({ error: { message, type: 'invalid_request_error', code: 'pii_blocked' } });

              res.writeHead(status, {
                'content-type': 'application/json; charset=utf-8',
                'content-length': Buffer.byteLength(errBody),
              });
              res.end(errBody);
              return;
            }

            if (verdict.decision === 'mask' && typeof verdict.rewrittenText === 'string') {
              const packed = compressBody(verdict.rewrittenText, req.headers['content-encoding']);
              outBody = packed.buf;
              if (packed.encoding) outHeaders['content-encoding'] = packed.encoding;
              else delete outHeaders['content-encoding'];
              outHeaders['content-length'] = String(outBody.length);
              delete outHeaders['transfer-encoding'];

              onEvent({
                event: 'HTTP_MASKED',
                host,
                method,
                path: urlPath,
                bodyBytes: outBody.length,
                upstreamBytesSent: outBody.length,
                findings: verdict.counts,
              });
              rememberBlocked({
                ts: new Date().toISOString(),
                outcome: 'masked',
                transport: 'proxy-http',
                host,
                summary: verdict.summary,
                counts: verdict.counts,
                masked: verdict.masked,
              });
            } else {
              onEvent({
                event: 'HTTP_ALLOWED',
                host,
                method,
                path: urlPath,
                bodyBytes: body.length,
                upstreamBytesSent: body.length,
              });
            }
          }
        } catch (err) {
          // Fail-Closed: 내부 검사 오류가 발생하면 절대 업스트림으로 넘기지 않는다.
          onEvent({ event: 'INSPECT_ERROR_FAIL_CLOSED', host, path: urlPath, message: err.message });
          const errBody = JSON.stringify({ error: { message: '[PII Agent Guard] 검사 오류로 안전을 위해 전송을 차단했습니다 (Fail-Closed).' } });
          res.writeHead(403, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(errBody) });
          res.end(errBody);
          return;
        }
      }

      // 원본 또는 가림 처리된 본문 전달
      const isIp = net.isIP(host) !== 0;
      for (const name of HOP_HEADERS) delete outHeaders[name];
      const upReq = (secure ? https : http).request({
        host,
        port: Number(port) || (secure ? 443 : 80),
        method,
        path: urlPath,
        headers: outHeaders,
        ...(!secure || isIp ? {} : { servername: host }),
        ...(secure ? { ca: options.upstreamCa } : {}),
      }, (upRes) => {
        res.writeHead(upRes.statusCode || 502, upRes.headers);
        upRes.pipe(res);
      });
      upReq.on('error', (err) => {
        onEvent({ event: 'UPSTREAM_ERROR', host, path: urlPath, message: err.message });
        if (!res.headersSent) {
          res.writeHead(502, { 'content-type': 'text/plain' });
          res.end('Upstream connection failed');
        }
      });
      if (outBody.length) upReq.write(outBody);
      upReq.end();
    });
  }

  /**
   * HTTP_PROXY를 쓰는 프로그램(curl·npm·pip 등)의 평문 http:// 요청 전달.
   * 검사 대상 호스트는 HTTPS와 같은 검사를 거치고, 나머지는 본문을 모으지 않고 바로 흘려보낸다.
   */
  function handlePlainRequest(req, res) {
    let target;
    try {
      target = new URL(req.url);
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain' });
      res.end('Bad request URL');
      return;
    }
    const host = target.hostname.replace(/^\[|\]$/g, '');
    const requestPath = `${target.pathname}${target.search}`;
    if (shouldInspectHost(host)) {
      handleDecryptedRequest(host, target.port, req, res, { secure: false, requestPath });
      return;
    }
    onEvent({ event: 'PASSTHROUGH', host, port: Number(target.port) || 80 });
    const headers = { ...req.headers };
    for (const name of HOP_HEADERS) delete headers[name];
    const upReq = http.request({ host, port: Number(target.port) || 80, method: req.method, path: requestPath, headers }, (upRes) => {
      res.writeHead(upRes.statusCode || 502, upRes.headers);
      upRes.pipe(res);
      upRes.on('error', () => res.destroy());
    });
    upReq.on('error', () => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      res.writeHead(502, { 'content-type': 'text/plain' });
      res.end('Upstream connection failed');
    });
    res.on('close', () => { if (!res.writableFinished) upReq.destroy(); });
    req.pipe(upReq);
  }

  const server = http.createServer((req, res) => {
    if (/^http:\/\//i.test(req.url || '')) {
      handlePlainRequest(req, res);
      return;
    }
    const authOk = req.headers['x-pii-guard-token'] === controlToken;
    if (req.url === '/__health') {
      const policyState = policyGetter();
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        ok: true,
        enabled: policyState.prefs.enabled !== false,
        action: policyState.prefs.action || 'mask',
        pid: process.pid,
        mode: policyState.prefs.mode,
        blockImages: policyState.prefs.blockImages,
        caCertFile: ca.caCertFile,
        caBundleFile: ca.caBundleFile,
      }));
      return;
    }
    if (req.url === '/__recent') {
      if (!authOk) { res.writeHead(403); res.end('Forbidden'); return; }
      pruneRecent();
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ items: recentBlocked.map(({ tsMs, ...rest }) => rest) }));
      return;
    }
    if (req.url === '/__shutdown' && req.method === 'POST') {
      if (!authOk) { res.writeHead(403); res.end('Forbidden'); return; }
      res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ ok: true }));
      setTimeout(() => {
        shutdownServer(500).finally(() => process.exit(0));
      }, 30);
      return;
    }
    res.writeHead(400, { 'content-type': 'text/plain' });
    res.end('PII Agent Guard forward proxy');
  });

  server.on('connection', (sock) => trackSocket(sock));

  let shuttingDownPromise = null;
  function shutdownServer(graceMs = 600) {
    if (shuttingDownPromise) return shuttingDownPromise;
    shuttingDownPromise = new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(forceTimer);
        resolve();
      };
      const destroyAll = () => {
        for (const isrv of innerServers) {
          try { isrv.closeAllConnections?.(); isrv.close(); } catch {}
        }
        innerServers.clear();
        for (const sock of [...activeSockets]) {
          try { sock.destroy(); } catch {}
        }
        activeSockets.clear();
        try { server.closeAllConnections?.(); } catch {}
      };
      // 유예 시간 내 기존 CONNECT/WebSocket/Keep-Alive 소켓이 닫히지 않으면 제품 소켓을 강제 정리해 포트·프로세스 잔류를 막는다.
      const forceTimer = setTimeout(() => {
        destroyAll();
        finish();
      }, graceMs);
      forceTimer.unref?.();

      try {
        server.close(() => finish());
        server.closeIdleConnections?.();
      } catch {
        destroyAll();
        finish();
      }
    });
    return shuttingDownPromise;
  }

  server.on('connect', (req, clientSocket, head) => {
    trackSocket(clientSocket);
    const raw = req.url || '';
    const lastColon = raw.lastIndexOf(':');
    const host = (lastColon > 0 ? raw.slice(0, lastColon) : raw).replace(/^\[|\]$/g, '');
    const port = lastColon > 0 ? Number(raw.slice(lastColon + 1)) || 443 : 443;

    if (!shouldInspectHost(host)) {
      onEvent({ event: 'PASSTHROUGH', host, port });
      const upstream = trackSocket(net.connect(port, host, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head?.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      }));
      upstream.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => upstream.destroy());
      return;
    }

    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    const { certPem, keyPem } = getCert(host);
    const tlsSocket = trackSocket(new tls.TLSSocket(clientSocket, {
      isServer: true,
      cert: certPem,
      key: keyPem,
      ALPNProtocols: ['http/1.1'],
    }));
    tlsSocket.on('error', (err) => onEvent({ event: 'TLS_ERROR', host, message: err.message }));
    if (head?.length) tlsSocket.unshift(head);

    const innerServer = http.createServer((innerReq, innerRes) => {
      handleDecryptedRequest(host, port, innerReq, innerRes);
    });
    innerServers.add(innerServer);
    tlsSocket.once('close', () => {
      innerServers.delete(innerServer);
      try { innerServer.close(); } catch {}
    });
    innerServer.on('upgrade', (innerReq, innerSock, innerHead) => {
      handleUpgrade(host, port, innerReq, innerSock, innerHead);
    });
    innerServer.emit('connection', tlsSocket);
  });

  const listenPort = options.port !== undefined ? options.port : (policyGetter().prefs.proxyPort || 18765);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(listenPort, '127.0.0.1', () => resolve());
  });

  const { port } = server.address();
  return {
    server,
    port,
    proxyUrl: `http://127.0.0.1:${port}`,
    controlToken,
    ca,
    activeSockets,
    close: (graceMs = 600) => shutdownServer(graceMs),
  };
}
