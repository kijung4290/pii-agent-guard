# PII Agent Guard (v0.2.0)

**Claude Code · Codex · Antigravity** (그리고 이를 실행하는 **Herdr · Orca · Paseo · VS Code · 터미널**)에서 개인정보가 **AI 회사 서버로 전송되기 전에 내 PC에서 자동으로 가리거나 차단**하는 로컬 개인정보 필터입니다.

기존 크롬 확장 [personal-information-filter-in-ai](https://github.com/kijung4290/personal-information-filter-in-ai)의 한국어 개인정보 검출 엔진을 내장하고 있으며, **배포본(`Setup.exe` / `pii-guard.exe`)은 Node.js · OpenSSL · Git 등 개발환경이 전혀 없는 Windows PC에서도 단독으로 작동**합니다.

---

## 비개발자 빠른 설치 (사전 세팅 없음)

### 방법 1: 설치 마법사 (권장)
1. [GitHub Releases](https://github.com/kijung4290/pii-agent-guard/releases/latest)에서 **`PII-Agent-Guard-Setup-x.y.z.exe`**를 내려받아 실행합니다.
   - *(Windows SmartScreen 파란 경고창이 뜨면 **추가 정보 → 실행**을 누르세요.)*
2. 설치가 끝나면 **Claude Code · Codex · Antigravity · VS Code 하단 상태바 · 화면 옆 슬라이드 토글 위젯**이 자동으로 연결·실행됩니다.
3. 이미 열려 있던 **VS Code · Herdr · Orca · 터미널**은 한 번 닫았다가 다시 열어 주세요.

### 방법 2: PowerShell 1줄 설치
```powershell
irm https://raw.githubusercontent.com/kijung4290/pii-agent-guard/main/installer/install.ps1 | iex
```

---

## 화면 위젯 · 앱 내장 토글 사용법

| 환경 | 사용 방법 |
|---|---|
| **화면 옆 슬라이드 토글 위젯** | `PII 필터` 옆 **[ON ●] / [● OFF]** 스위치로 재시작 없이 즉시 켜기/끄기. `가림전송/전송차단`, `사회복지/엄격/일반`, `기록`, `설정`, `?` 도움말, `◀` 접기(최소화·`Win+D` 방어) 지원. |
| **VS Code (앱 내장)** | 하단 상태 표시줄 오른쪽 **`🛡️ PII ON · 가림전송 · 사회복지`** 클릭 → ON/OFF·모드·기록·업데이트 제어. |
| **Herdr · Orca (앱 내장)** | 앱 안의 작은 터미널 패널에서 **`pii-guard bar`** 실행 → `Space`(ON/OFF), `A`(가림전송/차단), `M`(모드), `R`(기록), `H`(도움말). |
| **터미널 자동 실행** | PowerShell을 열 때마다 프록시·위젯이 자동 기동되고 현재 상태와 단축 명령어가 표시됩니다. |

---

## 실시간 자동 업데이트

- 위젯이 GitHub Releases의 최신 버전을 주기적으로 확인하며, 새 버전이 올라오면 **`vX.Y.Z ↑`** 버튼이 자동으로 표시됩니다.
- 버튼 클릭 또는 터미널 **`pii-guard update`** 실행 시:
  1. GitHub 최신 `pii-guard.exe`와 `SHA256SUMS.txt` 다운로드
  2. **SHA-256 무결성 검증** 통과 시에만 기존 실행 파일 원자적 교체
  3. 훅 · 위젯 · VS Code 확장 · 프록시 자동 재기동까지 한 번에 실시간 반영

---

## 핵심 보안 원칙

1. **원문 전송 0%**: `가림전송` 모드에서는 `[이름1]`, `[전화번호1]`로 치환된 텍스트만 AI 서버로 나가고, `전송차단` 모드에서는 0바이트 차단합니다. 이미지는 텍스트 치환이 불가해 기본 차단됩니다.
2. **완전 로컬 · 원문 미저장**: 프록시는 내 PC(`127.0.0.1:18765`) 메모리에서만 돌며, 원문 개인정보는 디스크에 저장하지 않습니다. 최근 5분 기록은 가린 문장만 RAM 메모리에 보관 후 자동 폐기됩니다.
3. **최소 권한 로컬 CA**: 로컬 CA는 OS 전역 인증서 저장소에 설치하지 않고, AI 에이전트 전용 환경변수(`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`)에만 적용합니다.
4. **구독 로그인 호환**: 공식 비변조 클라이언트를 본인 구독 로그인 그대로 사용하며 OAuth 토큰을 저장·재사용하지 않습니다.
5. **완전 제거**: Windows `설정 → 앱 및 기능`에서 제거하거나 `pii-guard uninstall --remove-user-env` 실행 시 기존 훅(Herdr 등)과 프로파일을 보존하며 깔끔하게 원복합니다.

---

## 개발 · 빌드 · GitHub 릴리스 방법

```powershell
# 1. 크롬 확장(personal-information-filter-in-ai)에서 최신 검출 엔진 동기화
npm run sync:engine

# 2. 단위 + 로컬 모의 HTTPS/WebSocket E2E 테스트
npm test

# 3. 단일 독립 실행파일(dist/pii-guard.exe) 및 SHA256SUMS.txt 빌드
npm run build:exe

# 4. GitHub 태그 푸시 -> GitHub Actions(.github/workflows/release.yml)가
#    자동으로 테스트 + pii-guard.exe + Inno Setup 설치파일(Setup.exe) + SHA256SUMS.txt를 릴리스 게시
git tag v0.2.0
git push origin v0.2.0
```
