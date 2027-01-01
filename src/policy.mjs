// 로컬 정책, 암호화 민감어 금고(AES-256-GCM), 예외 지문(HMAC-SHA-256), 보호 통계(건수만).
// 원문 개인정보는 디스크에 저장하지 않는다.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getPaths } from './paths.mjs';
import { toggleCodexHooks } from './hook-config.mjs';
import { loadEngine } from './engine.mjs';

export const VALID_AGENTS = ['claude', 'codex', 'antigravity'];
export const VALID_IDES = ['vscode', 'antigravity', 'cursor', 'windsurf'];
export const VALID_DOCK_APPS = ['herdr', 'orca', 'paseo', 'claude', 'codex', 'terminal'];
export const VALID_WIDGET_STYLES = ['statusbar', 'card', 'tray'];
export const VALID_DOCK_CORNERS = ['BottomRight', 'BottomLeft', 'TopRight'];

export const DEFAULT_INSTALL_PROFILE = {
  agents: [...VALID_AGENTS],
  ides: [...VALID_IDES],
  dockApps: [...VALID_DOCK_APPS],
  addPath: true,
  setProxyEnv: true,
  shellProfile: true,
  autostart: false,
  widgetStyle: 'statusbar', // 'statusbar'(창 하단 밀착 VS Code 스타일) | 'card'(둥근 카드) | 'tray'(트레이 전용)
  dockCorner: 'BottomRight', // 'BottomRight' | 'BottomLeft' | 'TopRight'
  hideOnNativeIde: true,
  installedNativeIdes: [],
};

export function normalizeInstallProfile(input = {}, fallback = DEFAULT_INSTALL_PROFILE) {
  const base = { ...DEFAULT_INSTALL_PROFILE, ...(fallback || {}) };
  const raw = input && typeof input === 'object' ? input : {};
  const filterList = (val, valid, def) => {
    if (!Array.isArray(val)) return [...def];
    return [...new Set(val.map((x) => String(x || '').trim().toLowerCase()).filter((x) => valid.includes(x)))];
  };
  return {
    agents: filterList(raw.agents, VALID_AGENTS, base.agents),
    ides: filterList(raw.ides, VALID_IDES, base.ides),
    dockApps: filterList(raw.dockApps, VALID_DOCK_APPS, base.dockApps),
    addPath: typeof raw.addPath === 'boolean' ? raw.addPath : Boolean(base.addPath),
    setProxyEnv: typeof raw.setProxyEnv === 'boolean' ? raw.setProxyEnv : Boolean(base.setProxyEnv),
    shellProfile: typeof raw.shellProfile === 'boolean' ? raw.shellProfile : Boolean(base.shellProfile),
    autostart: typeof raw.autostart === 'boolean' ? raw.autostart : Boolean(base.autostart),
    widgetStyle: VALID_WIDGET_STYLES.includes(raw.widgetStyle) ? raw.widgetStyle : base.widgetStyle,
    dockCorner: VALID_DOCK_CORNERS.includes(raw.dockCorner) ? raw.dockCorner : base.dockCorner,
    hideOnNativeIde: typeof raw.hideOnNativeIde === 'boolean' ? raw.hideOnNativeIde : Boolean(base.hideOnNativeIde),
    installedNativeIdes: filterList(raw.installedNativeIdes, VALID_IDES, base.installedNativeIdes || []),
  };
}

export const DEFAULT_PREFS = {
  enabled: true, // pii-guard on / off 토글 (false면 에이전트 재시작 없이 즉시 일시 중지)
  action: 'mask', // 'mask'(개인정보 가림 후 전송) | 'block'(전송 차단)
  language: 'ko',
  mode: 'welfare', // 기본값: 사회복지 모드 (사례·요양번호 및 민감정보 포함)
  off: [],
  allowSend: false,
  sensitiveAlone: true,
  blockImages: true,
  blockUnreadableFiles: false,
  autoCheckUpdate: true,
  updateRepo: 'kijung4290/pii-agent-guard',
  proxyPort: 18765,
  inspectHosts: ['api.anthropic.com', 'api.openai.com', 'chatgpt.com'],
  installProfile: { ...DEFAULT_INSTALL_PROFILE },
};

function ensureDir(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
}

function getOrCreateVaultKey(vaultKeyFile) {
  ensureDir(vaultKeyFile);
  if (fs.existsSync(vaultKeyFile)) {
    return Buffer.from(fs.readFileSync(vaultKeyFile, 'utf8').trim(), 'base64');
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(vaultKeyFile, key.toString('base64'), { encoding: 'utf8', mode: 0o600 });
  return key;
}

function encryptList(items, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(JSON.stringify(items), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: enc.toString('base64'),
  };
}

function decryptList(box, key) {
  if (!box || !box.data) return [];
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(box.tag, 'base64'));
  const plain = Buffer.concat([decipher.update(Buffer.from(box.data, 'base64')), decipher.final()]).toString('utf8');
  const parsed = JSON.parse(plain);
  return Array.isArray(parsed) ? parsed : [];
}

export function loadPolicy() {
  const { policyFile, vaultKeyFile } = getPaths();
  const key = getOrCreateVaultKey(vaultKeyFile);

  if (!fs.existsSync(policyFile)) {
    const initial = {
      version: 1,
      prefs: { ...DEFAULT_PREFS },
      exceptionSecret: crypto.randomBytes(32).toString('base64'),
      exceptions: [],
      alwaysBlockBox: encryptList([], key),
    };
    saveRawPolicy(policyFile, initial);
    return {
      prefs: { ...initial.prefs },
      exceptionSecret: initial.exceptionSecret,
      exceptions: [],
      alwaysBlock: [],
    };
  }

  const raw = JSON.parse(fs.readFileSync(policyFile, 'utf8'));
  const prefs = {
    ...DEFAULT_PREFS,
    ...(raw.prefs || {}),
    installProfile: normalizeInstallProfile(raw.prefs?.installProfile, DEFAULT_INSTALL_PROFILE),
  };
  let alwaysBlock = [];
  if (raw.alwaysBlockBox) {
    alwaysBlock = decryptList(raw.alwaysBlockBox, key);
  }
  return {
    prefs,
    exceptionSecret: raw.exceptionSecret || crypto.randomBytes(32).toString('base64'),
    exceptions: Array.isArray(raw.exceptions) ? raw.exceptions : [],
    alwaysBlock,
  };
}

function saveRawPolicy(policyFile, raw) {
  ensureDir(policyFile);
  fs.writeFileSync(policyFile, JSON.stringify(raw, null, 2), { encoding: 'utf8', mode: 0o600 });
}

export function savePolicy(state) {
  const { policyFile, vaultKeyFile } = getPaths();
  const key = getOrCreateVaultKey(vaultKeyFile);
  const raw = {
    version: 1,
    prefs: {
      ...DEFAULT_PREFS,
      ...(state.prefs || {}),
      installProfile: normalizeInstallProfile(state.prefs?.installProfile, DEFAULT_INSTALL_PROFILE),
    },
    exceptionSecret: state.exceptionSecret || crypto.randomBytes(32).toString('base64'),
    exceptions: [...new Set(state.exceptions || [])],
    alwaysBlockBox: encryptList([...new Set((state.alwaysBlock || []).filter((w) => w && w.trim().length >= 2))], key),
  };
  saveRawPolicy(policyFile, raw);
  return loadPolicy();
}

export function setEnabled(enabled) {
  const state = loadPolicy();
  state.prefs.enabled = Boolean(enabled);
  const saved = savePolicy(state);
  if (saved.prefs.installProfile.agents.includes('codex')) {
    try {
      toggleCodexHooks(getPaths(), saved.prefs.enabled);
    } catch (err) {
      // Codex 설정에 문제가 있어도 프록시와 다른 에이전트의 보호 전환은 계속한다.
      console.error(`[경고] Codex 훅 설정을 변경하지 못했습니다. hooks.json을 확인하세요. (${err.code || err.name})`);
    }
  }
  return saved;
}

export function setAction(action) {
  if (!['mask', 'block'].includes(action)) {
    throw new Error(`지원하지 않는 처리 방식입니다: ${action} (mask | block)`);
  }
  const state = loadPolicy();
  state.prefs.action = action;
  return savePolicy(state);
}

export function setMode(mode) {
  if (!['normal', 'welfare', 'strict'].includes(mode)) {
    throw new Error(`지원하지 않는 보호 모드입니다: ${mode} (normal | welfare | strict)`);
  }
  const state = loadPolicy();
  state.prefs.mode = mode;
  state.prefs.sensitiveAlone = mode !== 'normal';
  state.prefs.blockUnreadableFiles = mode === 'strict';
  return savePolicy(state);
}

export function updateInstallProfile(partial) {
  const state = loadPolicy();
  state.prefs.installProfile = normalizeInstallProfile(partial, state.prefs.installProfile);
  return savePolicy(state);
}

export function addAlwaysBlock(term) {
  const cleanTerm = String(term || '').trim();
  if (cleanTerm.length < 2) throw new Error('꼭 막을 말은 두 글자 이상이어야 합니다.');
  const state = loadPolicy();
  state.alwaysBlock.push(cleanTerm);
  return savePolicy(state);
}

export function removeAlwaysBlock(term) {
  const cleanTerm = String(term || '').trim();
  const state = loadPolicy();
  state.alwaysBlock = state.alwaysBlock.filter((t) => t !== cleanTerm);
  return savePolicy(state);
}

export async function addException(term) {
  const cleanTerm = String(term || '').trim();
  if (!cleanTerm) throw new Error('예외로 등록할 값을 입력하세요.');
  const { detector, hash } = await loadEngine();
  const state = loadPolicy();
  const fp = hash.hasher(state.exceptionSecret)(detector.clean(cleanTerm));
  state.exceptions.push(fp);
  return savePolicy(state);
}

export async function removeException(term) {
  const cleanTerm = String(term || '').trim();
  const { detector, hash } = await loadEngine();
  const state = loadPolicy();
  const fp = hash.hasher(state.exceptionSecret)(detector.clean(cleanTerm));
  state.exceptions = state.exceptions.filter((x) => x !== fp);
  return savePolicy(state);
}

/** 통계에 쓰는 오늘 날짜(PC 시각 기준). UTC로 세면 한국에서는 오전 9시에 날짜가 바뀐다. */
export function todayKey(now = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
}

/**
 * 차단 통계 기록: 원문·도메인·파일명은 저장하지 않고 날짜별·항목별 건수만 누적한다.
 */
export function recordStat(source, counts = {}) {
  try {
    const { statsFile } = getPaths();
    ensureDir(statsFile);
    const day = todayKey();
    const data = fs.existsSync(statsFile) ? JSON.parse(fs.readFileSync(statsFile, 'utf8')) : { days: {} };
    if (!data.days[day]) data.days[day] = { blocked: 0, bySource: {}, byType: {} };
    const slot = data.days[day];
    slot.blocked += 1;
    slot.bySource[source] = (slot.bySource[source] || 0) + 1;
    for (const [k, v] of Object.entries(counts)) {
      slot.byType[k] = (slot.byType[k] || 0) + v;
    }
    fs.writeFileSync(statsFile, JSON.stringify(data, null, 2), 'utf8');
  } catch {
    // 통계 기록 실패가 차단을 방해하지 않도록 무시
  }
}

export function readStats() {
  const { statsFile } = getPaths();
  if (!fs.existsSync(statsFile)) return { days: {} };
  try {
    return JSON.parse(fs.readFileSync(statsFile, 'utf8'));
  } catch {
    return { days: {} };
  }
}
