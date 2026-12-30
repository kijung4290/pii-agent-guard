// 로컬 모의 HTTPS + WebSocket AI 서버 대상 종단간(E2E) 프록시 테스트.
// 외부 인터넷으로 아무것도 보내지 않고, 전송 0바이트 차단·압축·이미지·WebSocket·패스스루를 검증한다.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import zlib from 'node:zlib';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pii-guard-e2e-'));
process.env.PII_GUARD_HOME = path.join(tmpRoot, 'data');
process.env.PII_GUARD_CERT_DIR = path.join(tmpRoot, 'certs');
process.env.PII_GUARD_USER_HOME = path.join(tmpRoot, 'userhome');

const { ensureLocalCA, issueLeafCert } = await import('../src/cert.mjs');
const { startProxyServer } = await import('../src/proxy.mjs');
const { loadPolicy, setAction } = await import('../src/policy.mjs');

// 1) 로컬 모의 AI 서버 (HTTPS + WebSocket) 구성
const upstreamCa = ensureLocalCA();
const upstreamLeaf = issueLeafCert(upstreamCa, 'localhost');
let upstreamHttpHits = 0;
let upstreamHttpBodies = [];
let upstreamWsMessages = [];

const mockUpstream = https.createServer({ cert: upstreamLeaf.certPem, key: upstreamLeaf.keyPem }, (req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    upstreamHttpHits += 1;
    const raw = Buffer.concat(chunks);
    const enc = (req.headers['content-encoding'] || '').toLowerCase();
    const decoded = enc === 'gzip' ? zlib.gunzipSync(raw).toString('utf8') : raw.toString('utf8');
    upstreamHttpBodies.push(decoded);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, receivedBytes: raw.length }));
  });
});

// 최소 RFC 6455 서버 핸드셰이크 및 수신 프레임 기록
let rejectUpgrade = false;
mockUpstream.on('upgrade', (req, socket) => {
  if (rejectUpgrade) {
    socket.end('HTTP/1.1 426 Upgrade Required\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{"error":\r\n8\r\n"no ws"}\r\n0\r\n\r\n');
    return;
  }
  const key = req.headers['sec-websocket-key'];
  const accept = crypto.createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n'
    + 'Upgrade: websocket\r\n'
    + 'Connection: Upgrade\r\n'
    + `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  let buf = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      const total = off + (masked ? 4 : 0) + len;
      if (buf.length < total) return;
      const payload = Buffer.from(buf.subarray(off + (masked ? 4 : 0), total));
      if (masked) {
        const m = buf.subarray(off, off + 4);
        for (let i = 0; i < payload.length; i++) payload[i] ^= m[i & 3];
      }
      buf = buf.subarray(total);
      if (opcode === 1) {
        const text = payload.toString('utf8');
        upstreamWsMessages.push(text);
        const reply = Buffer.from(JSON.stringify({ type: 'ok', echo: 'received' }), 'utf8');
        socket.write(Buffer.concat([Buffer.from([0x81, reply.length]), reply]));
      }
    }
  });
});

await new Promise((r) => mockUpstream.listen(0, '127.0.0.1', r));
const upstreamPort = mockUpstream.address().port;

// 2) 로컬 DLP 프록시 시작 (127.0.0.1을 검사 대상 호스트로 등록해 E2E 검증)
const events = [];
const proxy = await startProxyServer({
  port: 0,
  inspectHosts: ['localhost'],
  upstreamCa: upstreamCa.certPem,
  onEvent: (ev) => events.push(ev),
});

function connectViaProxy(targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: proxy.port,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`,
    });
    req.on('connect', (res, socket) => {
      if (res.statusCode !== 200) return reject(new Error(`CONNECT ${res.statusCode}`));
      const isIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(targetHost);
      const tlsSock = tls.connect({
        socket,
        ...(isIp ? {} : { servername: targetHost }),
        ca: proxy.ca.certPem,
      }, () => resolve(tlsSock));
      tlsSock.on('error', reject);
    });
    req.on('error', reject);
    req.end();
  });
}

async function sendHttpsPost(urlPath, bodyBuf, headers = {}) {
  const sock = await connectViaProxy('localhost', upstreamPort);
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: 'localhost',
      port: upstreamPort,
      method: 'POST',
      path: urlPath,
      headers: {
        'content-type': 'application/json',
        'content-length': bodyBuf.length,
        ...headers,
      },
      createConnection: () => sock,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.write(bodyBuf);
    req.end();
  });
}

function makeMaskedClientWsFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  const mask = crypto.randomBytes(4);
  const masked = Buffer.from(payload);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i & 3];
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, 0x80 | payload.length]), mask, masked]);
  }
  const hdr = Buffer.alloc(4);
  hdr[0] = 0x81;
  hdr[1] = 0x80 | 126;
  hdr.writeUInt16BE(payload.length, 2);
  return Buffer.concat([hdr, mask, masked]);
}

let failed = 0;
async function test(name, fn) {
  try {
    await fn();
    console.log('통과', name);
  } catch (err) {
    failed += 1;
    console.error('실패', name, '\n   ', err.stack || err.message);
  }
}

try {
  await test('HTTP 정상 요청은 모의 AI 서버로 정상 전달됨', async () => {
    setAction('mask');
    upstreamHttpHits = 0;
    upstreamHttpBodies = [];
    const payload = Buffer.from(JSON.stringify({ messages: [{ role: 'user', content: '1+1은 무엇인가요?' }] }));
    const res = await sendHttpsPost('/v1/messages', payload);
    assert.equal(res.status, 200);
    assert.equal(upstreamHttpHits, 1);
  });

  await test('mask 모드 HTTP/gzip: 원문 0바이트, [이름1]/[전화번호1]/[주민번호1]로 가려져 전송됨', async () => {
    setAction('mask');
    upstreamHttpHits = 0;
    upstreamHttpBodies = [];
    const p1 = Buffer.from(JSON.stringify({ messages: [{ role: 'user', content: '김민수 씨 010-2345-6789 정리해줘. 김민수 씨는 어제 방문.' }] }));
    const r1 = await sendHttpsPost('/v1/messages', p1);
    assert.equal(r1.status, 200);
    assert.equal(upstreamHttpHits, 1);
    assert.ok(!upstreamHttpBodies[0].includes('김민수') && !upstreamHttpBodies[0].includes('010-2345-6789'), '원문이 전송되면 안 됨');
    assert.ok(upstreamHttpBodies[0].includes('[이름1]') && upstreamHttpBodies[0].includes('[전화번호1]'));

    // gzip 압축 요청도 가림 후 재압축 전송
    const rawGz = JSON.stringify({ messages: [{ role: 'user', content: '주민번호 520418-1234567 확인' }] });
    const r2 = await sendHttpsPost('/v1/messages', zlib.gzipSync(Buffer.from(rawGz, 'utf8')), { 'content-encoding': 'gzip' });
    assert.equal(r2.status, 200);
    assert.equal(upstreamHttpHits, 2);
    assert.ok(!upstreamHttpBodies[1].includes('520418-1234567'), '압축 본문 원문이 전송되면 안 됨');
    assert.ok(upstreamHttpBodies[1].includes('[주민번호1]'));
  });

  await test('mask 모드 WebSocket: 원문 0바이트, 가린 프레임만 업스트림에 도착함', async () => {
    setAction('mask');
    upstreamWsMessages = [];
    const sock = await connectViaProxy('localhost', upstreamPort);
    const wsKey = crypto.randomBytes(16).toString('base64');

    const gotReply = new Promise((resolve) => {
      let upgraded = false;
      sock.on('data', (chunk) => {
        if (!upgraded && chunk.toString('utf8').includes('101 Switching Protocols')) {
          upgraded = true;
          sock.write(makeMaskedClientWsFrame(JSON.stringify({ type: 'response.create', input: [{ role: 'user', content: '김민수 010-2345-6789 상담' }] })));
          return;
        }
        if (chunk.toString('utf8').includes('received')) {
          sock.end();
          resolve();
        }
      });
    });

    sock.write(
      'GET /backend-api/codex/responses HTTP/1.1\r\n'
      + `Host: localhost:${upstreamPort}\r\n`
      + 'Upgrade: websocket\r\n'
      + 'Connection: Upgrade\r\n'
      + `Sec-WebSocket-Key: ${wsKey}\r\n`
      + 'Sec-WebSocket-Version: 13\r\n\r\n',
    );
    await gotReply;

    assert.equal(upstreamWsMessages.length, 1);
    assert.ok(!upstreamWsMessages[0].includes('김민수') && !upstreamWsMessages[0].includes('010-2345-6789'));
    assert.ok(upstreamWsMessages[0].includes('[이름1]') && upstreamWsMessages[0].includes('[전화번호1]'));
  });

  await test('block 모드 HTTP 가상 개인정보 요청은 차단되고 모의 AI 서버 도착 건수는 0건', async () => {
    setAction('block');
    upstreamHttpHits = 0;
    const payload = Buffer.from(JSON.stringify({ messages: [{ role: 'user', content: '김민수 씨 010-2345-6789 정리' }] }));
    const res = await sendHttpsPost('/v1/messages', payload);
    assert.equal(res.status, 400);
    assert.equal(upstreamHttpHits, 0, 'AI 서버로 단 1건도 도착하면 안 됨');
    assert.ok(res.body.includes('개인정보가 검출되어'));
  });

  await test('block 모드 gzip 압축된 개인정보 요청도 해제 후 0바이트 차단', async () => {
    setAction('block');
    upstreamHttpHits = 0;
    const raw = JSON.stringify({ messages: [{ role: 'user', content: '주민번호 520418-1234567 확인' }] });
    const gz = zlib.gzipSync(Buffer.from(raw, 'utf8'));
    const res = await sendHttpsPost('/v1/messages', gz, { 'content-encoding': 'gzip' });
    assert.equal(res.status, 400);
    assert.equal(upstreamHttpHits, 0);
  });

  await test('base64 이미지 첨부 요청은 mask 모드에서도 blockImages=true이면 0바이트 차단', async () => {
    setAction('mask');
    upstreamHttpHits = 0;
    assert.equal(loadPolicy().prefs.blockImages, true);
    const raw = Buffer.from(JSON.stringify({
      messages: [{ role: 'user', content: [{ type: 'image', source: { type: 'base64', data: 'A'.repeat(260) } }] }],
    }));
    const res = await sendHttpsPost('/v1/messages', raw);
    assert.equal(res.status, 400);
    assert.equal(upstreamHttpHits, 0);
    assert.ok(res.body.includes('이미지'));
  });

  await test('block 모드 WebSocket 정상 메시지는 통과하고 가상 개인정보 프레임은 0바이트 차단', async () => {
    setAction('block');
    upstreamWsMessages = [];
    const sock = await connectViaProxy('localhost', upstreamPort);
    const wsKey = crypto.randomBytes(16).toString('base64');

    const receivedFromProxy = [];
    let upgraded = false;
    const done = new Promise((resolve) => {
      sock.on('data', (chunk) => {
        if (!upgraded && chunk.toString('utf8').includes('101 Switching Protocols')) {
          upgraded = true;
          // 1) 정상 메시지 전송
          sock.write(makeMaskedClientWsFrame(JSON.stringify({ type: 'response.create', input: [{ role: 'user', content: '안녕하세요' }] })));
          // 2) 잠시 후 가상 개인정보 메시지 전송
          setTimeout(() => {
            sock.write(makeMaskedClientWsFrame(JSON.stringify({ type: 'response.create', input: [{ role: 'user', content: '김민수 010-2345-6789' }] })));
          }, 120);
          return;
        }
        receivedFromProxy.push(chunk);
      });
      sock.on('end', resolve);
      sock.on('close', resolve);
    });

    sock.write(
      'GET /backend-api/codex/responses HTTP/1.1\r\n'
      + `Host: localhost:${upstreamPort}\r\n`
      + 'Upgrade: websocket\r\n'
      + 'Connection: Upgrade\r\n'
      + `Sec-WebSocket-Key: ${wsKey}\r\n`
      + 'Sec-WebSocket-Version: 13\r\n\r\n',
    );
    await done;

    assert.equal(upstreamWsMessages.length, 1, '정상 메시지 1건만 업스트림에 도달해야 함');
    assert.ok(upstreamWsMessages[0].includes('안녕하세요'));
    assert.ok(!upstreamWsMessages.some((m) => m.includes('김민수')), '개인정보 프레임은 업스트림에 0바이트');
    const joined = Buffer.concat(receivedFromProxy).toString('utf8');
    assert.ok(joined.includes('pii_blocked'), '클라이언트에 에러 이벤트 전달');
  });

  await test('mask 모드: @파일로 첨부한 내용(<system-reminder> 안)도 가려져 전송됨', async () => {
    setAction('mask');
    upstreamHttpBodies = [];
    const text = '<system-reminder>\nResult of calling the Read tool:\n1\t김민수,010-2345-6789\n</system-reminder>\n박영희 씨 010-9876-5432도 정리해줘';
    const res = await sendHttpsPost('/v1/messages', Buffer.from(JSON.stringify({ messages: [{ role: 'user', content: [{ type: 'text', text }] }] })));
    assert.equal(res.status, 200);
    assert.ok(!/김민수|박영희|2345-6789|9876-5432/.test(upstreamHttpBodies[0]), upstreamHttpBodies[0]);
    assert.ok(upstreamHttpBodies[0].includes('Result of calling the Read tool'), '메타 문구는 그대로');
  });

  await test('HTTP_PROXY를 쓰는 프로그램의 평문 http:// 요청도 그대로 전달하고, 검사 대상 호스트면 가림', async () => {
    const seen = [];
    const plain = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        seen.push({ url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(201, { 'x-from': 'plain' });
        res.end('PLAIN-OK');
      });
    });
    await new Promise((r) => plain.listen(0, r));
    const ask = (host, urlPath, body = '') => new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1',
        port: proxy.port,
        method: body ? 'POST' : 'GET',
        path: `http://${host}:${plain.address().port}${urlPath}`,
        headers: { 'proxy-connection': 'keep-alive', ...(body ? { 'content-length': Buffer.byteLength(body) } : {}) },
      }, (res) => {
        let text = '';
        res.on('data', (c) => { text += c; });
        res.on('end', () => resolve({ status: res.statusCode, from: res.headers['x-from'], text }));
      });
      req.on('error', reject);
      req.end(body);
    });
    try {
      assert.deepEqual(await ask('127.0.0.1', '/pkg?a=1'), { status: 201, from: 'plain', text: 'PLAIN-OK' });
      assert.equal(seen[0].url, '/pkg?a=1');
      assert.equal(seen[0].headers['proxy-connection'], undefined);
      setAction('mask');
      await ask('localhost', '/v1/messages', JSON.stringify({ messages: [{ role: 'user', content: '김민수 씨 010-2345-6789' }] }));
      assert.ok(seen[1].body.includes('[이름1]') && !seen[1].body.includes('김민수'), seen[1].body);
      const refused = await new Promise((resolve) => {
        http.get({ host: '127.0.0.1', port: proxy.port, path: 'http://127.0.0.1:1/' }, (res) => { res.resume(); resolve(res.statusCode); });
      });
      assert.equal(refused, 502);
    } finally {
      plain.closeAllConnections();
      plain.close();
    }
  });

  await test('WebSocket 업그레이드 거절 응답은 올바른 HTTP 응답으로 전달됨(HTTP 폴백 가능)', async () => {
    rejectUpgrade = true;
    try {
      const sock = await connectViaProxy('localhost', upstreamPort);
      const { status, body } = await new Promise((resolve, reject) => {
        const req = https.request({
          host: 'localhost',
          path: '/v1/responses',
          headers: { Upgrade: 'websocket', Connection: 'Upgrade', 'Sec-WebSocket-Key': 'YWFhYWFhYWFhYWFhYWFhYQ==', 'Sec-WebSocket-Version': '13' },
          createConnection: () => sock,
        }, (res) => {
          let text = '';
          res.on('data', (c) => { text += c; });
          res.on('end', () => resolve({ status: res.statusCode, body: text }));
          res.on('error', reject);
        });
        req.on('error', reject);
        req.end();
      });
      assert.equal(status, 426);
      assert.equal(body, '{"error":"no ws"}');
    } finally {
      rejectUpgrade = false;
    }
  });

  await test('/__recent API는 토큰 인증 후 메모리 차단 목록(가린 문장)을 반환함', async () => {
    const noAuth = await new Promise((resolve) => {
      http.get({ host: '127.0.0.1', port: proxy.port, path: '/__recent' }, (res) => resolve(res.statusCode));
    });
    assert.equal(noAuth, 403);

    const authed = await new Promise((resolve, reject) => {
      http.get({
        host: '127.0.0.1',
        port: proxy.port,
        path: '/__recent',
        headers: { 'x-pii-guard-token': proxy.controlToken },
      }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
      }).on('error', reject);
    });
    assert.ok(authed.items.length >= 3);
    assert.ok(authed.items.some((i) => i.masked && i.masked.includes('[이름1]')));
  });

  await test('활성 CONNECT/WebSocket 소켓이 열려 있어도 close() 유예 후 소켓을 강제 정리하며 즉시 종료됨', async () => {
    const danglingSock = await connectViaProxy('localhost', upstreamPort);
    const closedPromise = new Promise((resolve) => danglingSock.once('close', resolve));
    const started = Date.now();
    await proxy.close(200);
    await Promise.race([closedPromise, new Promise((_, rej) => setTimeout(() => rej(new Error('잔여 소켓 미종료')), 1500))]);
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 1500, `종료 지연 발생: ${elapsed}ms`);
    assert.equal(proxy.activeSockets.size, 0, '활성 소켓 추적이 모두 비워져야 함');
  });
} finally {
  proxy.server.closeAllConnections?.();
  proxy.close().catch(() => {});
  mockUpstream.closeAllConnections?.();
  mockUpstream.close();
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}

if (failed) {
  console.error(`\n실패 ${failed}건`);
  process.exit(1);
}
console.log('\n프록시 E2E 통합 테스트 모두 통과');
process.exit(0);
