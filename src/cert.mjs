// 순수 Node.js X.509 v3 로컬 CA 및 동적 도메인 리프 인증서 생성기.
// 외부 패키지나 OpenSSL 설치가 전혀 필요 없으며, 로컬 전용 CA 키는 사용자 계정 외 접근을 제한한다.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { getPaths } from './paths.mjs';

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tag = (t, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([t]), derLen(body.length), body]);
};
const seq = (...p) => tag(0x30, ...p);
const set = (...p) => tag(0x31, ...p);
const intBuf = (buf) => {
  let b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  while (b.length > 1 && b[0] === 0 && (b[1] & 0x80) === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tag(0x02, b);
};
const intNum = (n) => {
  if (n === 0) return tag(0x02, Buffer.from([0]));
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v >>= 8; }
  return intBuf(Buffer.from(bytes));
};
const bitString = (buf) => tag(0x03, Buffer.concat([Buffer.from([0]), buf]));
const octString = (buf) => tag(0x04, buf);
const nullTag = () => Buffer.from([0x05, 0x00]);
const oid = (str) => {
  const nums = str.split('.').map(Number);
  const out = [nums[0] * 40 + nums[1]];
  for (let i = 2; i < nums.length; i++) {
    let v = nums[i];
    const tmp = [v & 0x7f];
    while ((v >>= 7) > 0) tmp.unshift((v & 0x7f) | 0x80);
    out.push(...tmp);
  }
  return tag(0x06, Buffer.from(out));
};
const utf8 = (s) => tag(0x0c, Buffer.from(s, 'utf8'));
const utcTime = (d) => {
  const p = (n) => String(n).padStart(2, '0');
  const s = `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return tag(0x17, Buffer.from(s, 'ascii'));
};
const ctx = (n, ...p) => tag(0xa0 | n, ...p);
const rdn = (oidStr, value) => set(seq(oid(oidStr), utf8(value)));
const dn = (cn) => seq(rdn('2.5.4.3', cn), rdn('2.5.4.10', 'PII Agent Guard Local'));
const sha256WithRSA = () => seq(oid('1.2.840.113549.1.1.11'), nullTag());

function toPem(label, der) {
  const b64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

function buildCert({ subjectCN, issuerCN, publicKeyDer, signingKeyPem, isCA, dnsNames = [], ipAddresses = [], days = 365 }) {
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  serial[0] |= 0x01;
  const now = new Date(Date.now() - 60_000);
  const exp = new Date(Date.now() + days * 86_400_000);

  const exts = [];
  exts.push(seq(
    oid('2.5.29.19'),
    Buffer.from([0x01, 0x01, 0xff]),
    octString(isCA ? seq(Buffer.from([0x01, 0x01, 0xff])) : seq()),
  ));
  const kuBits = isCA ? Buffer.from([0x01, 0x06]) : Buffer.from([0x05, 0xa0]);
  exts.push(seq(oid('2.5.29.15'), Buffer.from([0x01, 0x01, 0xff]), octString(tag(0x03, kuBits))));

  if (!isCA) {
    exts.push(seq(oid('2.5.29.37'), octString(seq(oid('1.3.6.1.5.5.7.3.1')))));
    const sanItems = [
      ...dnsNames.map((name) => tag(0x82, Buffer.from(name, 'ascii'))),
      ...ipAddresses.map((ip) => tag(0x87, Buffer.from(ip.split('.').map(Number)))),
    ];
    if (sanItems.length) {
      exts.push(seq(oid('2.5.29.17'), octString(seq(...sanItems))));
    }
  }

  const tbs = seq(
    ctx(0, intNum(2)),
    intBuf(serial),
    sha256WithRSA(),
    dn(issuerCN),
    seq(utcTime(now), utcTime(exp)),
    dn(subjectCN),
    publicKeyDer,
    ctx(3, seq(...exts)),
  );

  const sig = crypto.sign('sha256', tbs, signingKeyPem);
  return toPem('CERTIFICATE', seq(tbs, sha256WithRSA(), bitString(sig)));
}

function lockPrivateKeyPermission(keyFile) {
  if (process.platform === 'win32') {
    try {
      const user = process.env.USERNAME;
      if (user) {
        execFileSync('icacls', [keyFile, '/inheritance:r', '/grant:r', `${user}:(R,W)`], { stdio: 'ignore' });
      }
    } catch {
      // 권한 제한 실패 시에도 로컬 생성은 유지
    }
  } else {
    try { fs.chmodSync(keyFile, 0o600); } catch {}
  }
}

export const CA_COMMON_NAME = 'PII Agent Guard Local Root CA';

export function ensureLocalCA() {
  const { certDir, caCertFile, caKeyFile, caBundleFile } = getPaths();
  fs.mkdirSync(certDir, { recursive: true });

  let certPem;
  let keyPem;
  if (fs.existsSync(caCertFile) && fs.existsSync(caKeyFile)) {
    certPem = fs.readFileSync(caCertFile, 'utf8');
    keyPem = fs.readFileSync(caKeyFile, 'utf8');
  } else {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    certPem = buildCert({
      subjectCN: CA_COMMON_NAME,
      issuerCN: CA_COMMON_NAME,
      publicKeyDer: publicKey,
      signingKeyPem: privateKey,
      isCA: true,
      days: 825,
    });
    keyPem = privateKey;
    fs.writeFileSync(caCertFile, certPem, 'utf8');
    fs.writeFileSync(caKeyFile, keyPem, { encoding: 'utf8', mode: 0o600 });
    lockPrivateKeyPermission(caKeyFile);
  }

  // Rust/OpenSSL 기반 CLI(Codex 등)를 위해 시스템 루트 CA + 로컬 CA 결합 번들 생성
  fs.writeFileSync(caBundleFile, `${tls.rootCertificates.join('\n')}\n${certPem}`, 'utf8');
  return { caCN: CA_COMMON_NAME, certPem, keyPem, caCertFile, caKeyFile, caBundleFile };
}

export function issueLeafCert(ca, hostname) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const isIpv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname);
  const certPem = buildCert({
    subjectCN: hostname,
    issuerCN: ca.caCN,
    publicKeyDer: publicKey,
    signingKeyPem: ca.keyPem,
    isCA: false,
    dnsNames: isIpv4 ? [] : [hostname],
    ipAddresses: isIpv4 ? [hostname] : [],
    days: 30,
  });
  return { certPem, keyPem: privateKey };
}
