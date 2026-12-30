#!/usr/bin/env bash
# PII Agent Guard macOS / Linux 원클릭 설치기
# 기본 설치 (현재 PC 환경 자동 감지):
#   curl -fsSL https://raw.githubusercontent.com/kijung4290/pii-agent-guard/main/installer/install.sh | bash
#
# 맞춤 설치 예시 (대화형 설정 또는 옵션 지정):
#   curl -fsSL https://raw.githubusercontent.com/kijung4290/pii-agent-guard/main/installer/install.sh | bash -s -- --custom
#   curl -fsSL https://raw.githubusercontent.com/kijung4290/pii-agent-guard/main/installer/install.sh | bash -s -- --agents claude,antigravity --no-proxy-env

set -euo pipefail

REPO="${PII_GUARD_REPO:-kijung4290/pii-agent-guard}"
MODE="welfare"
AGENTS=""
IDES=""
NO_PATH=0
NO_PROXY_ENV=0
NO_SHELL_PROFILE=0
NO_AUTOSTART=0
CUSTOM=0

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --agents) AGENTS="$2"; shift 2 ;;
    --ides) IDES="$2"; shift 2 ;;
    --no-path) NO_PATH=1; shift ;;
    --no-proxy-env) NO_PROXY_ENV=1; shift ;;
    --no-shell-profile) NO_SHELL_PROFILE=1; shift ;;
    --no-autostart) NO_AUTOSTART=1; shift ;;
    --custom) CUSTOM=1; shift ;;
    *) shift ;;
  esac
done

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Darwin) OS_NAME="darwin" ;;
  Linux)  OS_NAME="linux" ;;
  *)
    echo "[오류] 지원하지 않는 OS입니다: $OS_RAW" >&2
    exit 1
    ;;
esac

case "$ARCH_RAW" in
  arm64|aarch64) ARCH_NAME="arm64" ;;
  x86_64|amd64)  ARCH_NAME="x64" ;;
  *)
    echo "[오류] 지원하지 않는 CPU 아키텍처입니다: $ARCH_RAW" >&2
    exit 1
    ;;
esac

ASSET_NAME="pii-guard-${OS_NAME}-${ARCH_NAME}"

echo "[PII Agent Guard] 최신 GitHub 릴리스를 확인하는 중... (${OS_NAME}/${ARCH_NAME})"
# GitHub API는 같은 인터넷 주소에서 1시간에 60번까지만 조회할 수 있어, 최신 릴리스 페이지의 이동 주소로 버전을 확인한다.
LATEST_URL="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
TAG="${LATEST_URL##*/}"
case "$TAG" in
  v[0-9]*) ;;
  *)
    echo "[오류] 최신 릴리스 버전을 확인하지 못했습니다." >&2
    exit 1
    ;;
esac

BIN_URL="https://github.com/${REPO}/releases/download/${TAG}/${ASSET_NAME}"
SUM_URL="https://github.com/${REPO}/releases/download/${TAG}/SHA256SUMS.txt"

INSTALL_DIR="${HOME}/.local/bin"
mkdir -p "$INSTALL_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

TMP_BIN="${TMP_DIR}/${ASSET_NAME}"
echo "[PII Agent Guard] ${TAG} (${ASSET_NAME}) 다운로드 중..."
curl -fsSL "$BIN_URL" -o "$TMP_BIN"

echo "[PII Agent Guard] SHA-256 무결성 검증 중..."
if ! curl -fsSL "$SUM_URL" -o "${TMP_DIR}/SHA256SUMS.txt"; then
  echo "[오류] 체크섬 파일을 받지 못해 내려받은 파일을 검증할 수 없습니다. 설치를 중단합니다." >&2
  exit 1
fi
EXPECTED="$(grep -E "[[:space:]]\*?${ASSET_NAME}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print tolower($1)}' | head -n1 || true)"
if [ -z "$EXPECTED" ]; then
  echo "[오류] SHA256SUMS.txt에서 ${ASSET_NAME} 체크섬을 찾지 못했습니다." >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMP_BIN" | awk '{print tolower($1)}')"
else
  ACTUAL="$(shasum -a 256 "$TMP_BIN" | awk '{print tolower($1)}')"
fi
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "[오류] SHA-256 무결성 검증 실패 (기대: $EXPECTED, 실제: $ACTUAL)" >&2
  exit 1
fi
echo "[PII Agent Guard] SHA-256 무결성 검증 통과"

TARGET_BIN="${INSTALL_DIR}/pii-guard"
if [ -x "$TARGET_BIN" ]; then
  "$TARGET_BIN" stop >/dev/null 2>&1 || true
fi
mv -f "$TMP_BIN" "$TARGET_BIN"
chmod 755 "$TARGET_BIN"

if [ "$OS_NAME" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$TARGET_BIN" >/dev/null 2>&1 || true
fi

if [ "$CUSTOM" -eq 1 ]; then
  echo "[PII Agent Guard] 환경 맞춤 설정 마법사를 시작합니다..."
  if [ -r /dev/tty ]; then
    "$TARGET_BIN" setup < /dev/tty
  else
    "$TARGET_BIN" setup
  fi
else
  echo "[PII Agent Guard] 현재 PC 환경에 맞춰 초기 설정 적용 중..."
  INIT_ARGS=(init --mode "$MODE" --set-user-env)
  if [ -z "$AGENTS" ] && [ -z "$IDES" ]; then
    INIT_ARGS+=(--auto-detect)
  fi
  [ -n "$AGENTS" ] && INIT_ARGS+=(--agents "$AGENTS")
  [ -n "$IDES" ] && INIT_ARGS+=(--ides "$IDES")
  if [ "$NO_PATH" -eq 1 ]; then INIT_ARGS+=(--no-path); else INIT_ARGS+=(--add-path); fi
  if [ "$NO_PROXY_ENV" -eq 1 ]; then INIT_ARGS+=(--no-proxy-env); else INIT_ARGS+=(--proxy-env); fi
  if [ "$NO_SHELL_PROFILE" -eq 1 ]; then INIT_ARGS+=(--no-shell-profile); else INIT_ARGS+=(--shell-profile); fi
  if [ "$NO_AUTOSTART" -eq 1 ]; then INIT_ARGS+=(--no-autostart); else INIT_ARGS+=(--autostart); fi

  "$TARGET_BIN" "${INIT_ARGS[@]}"
  "$TARGET_BIN" ensure
fi

echo ""
echo "[설치 완료] PII Agent Guard ${TAG} (${OS_NAME}/${ARCH_NAME}) 설치가 완료되었습니다."
echo "  - 새 터미널을 열거나 'source ~/.zshrc' (Linux: 'source ~/.bashrc')를 실행하세요."
echo "  - 환경변수·사용 도구를 직접 조정하려면: pii-guard setup"
echo "  - Herdr·Orca·터미널 내장 토글 바: pii-guard bar"
echo "  - VS Code · Antigravity IDE · Cursor · Windsurf는 1회 새로고침 후 하단 상태바에 표시됩니다."
