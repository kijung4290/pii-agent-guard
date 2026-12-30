# PII Agent Guard (v0.2.1)

**Claude Code · Codex · Antigravity** (그리고 이를 감싸 실행하는 **Herdr · Orca · Paseo · VS Code · 터미널 · 데스크톱 앱**)에서 개인정보가 **AI 회사 서버로 전송되기 전에 내 PC에서 자동으로 가리거나 차단**하는 로컬 개인정보 필터입니다.

기존 크롬 확장 [personal-information-filter-in-ai](https://github.com/kijung4290/personal-information-filter-in-ai)의 한국어 개인정보 검출 엔진을 내장하고 있으며, **배포본(`Setup.exe` / `pii-guard.exe`)은 Node.js · OpenSSL · Git 등 개발환경이 전혀 없는 Windows PC에서도 단독으로 작동**합니다.

---

## 비개발자 빠른 설치 (사전 세팅 없음)

### 방법 1: 설치 마법사 (권장)
1. [GitHub Releases](https://github.com/kijung4290/pii-agent-guard/releases/latest)에서 **`PII-Agent-Guard-Setup-x.y.z.exe`**를 내려받아 실행합니다.
   - *(Windows SmartScreen 파란 경고창이 뜨면 **추가 정보 → 실행**을 누르세요.)*
2. 설치가 끝나면 **Claude Code · Codex · Antigravity · VS Code 하단 상태바 · 앱 창 자동 도킹 위젯**이 자동으로 연결·실행됩니다.
3. 이미 열려 있던 **VS Code · Herdr · Orca · 데스크톱 앱 · 터미널**은 한 번 닫았다가 다시 열어 주세요.

### 방법 2: PowerShell 1줄 설치
```powershell
irm https://raw.githubusercontent.com/kijung4290/pii-agent-guard/main/installer/install.ps1 | iex
```

---

## 지원 환경 한눈에 보기 (CLI · 오케스트레이터 · 데스크톱 앱)

| 사용 환경 | 작동 여부 | 보호 방식 | 참고 및 주의사항 |
|---|---|---|---|
| **Claude Code CLI** (구독 로그인 / API 키) | ✅ 완전 지원 | 로컬 DLP 프록시(HTTP) + Hook | 프롬프트·파일 읽기·명령 출력 모두 자동 가림전송 / 차단 |
| **Codex CLI** (구독 로그인 / API 키) | ✅ 완전 지원 | 로컬 DLP 프록시(WebSocket + HTTP) + Hook | WebSocket 및 HTTP 폴백 모두 자동 가림전송 / 차단 |
| **Antigravity CLI / Antigravity IDE** | ✅ 지원 (Hook) | 공식 `hooks.json` (`PreInvocation` + `PreToolUse`) | `read_file`은 가린 사본 자동 전환, 프롬프트는 차단 + 가린 문장 클립보드 복사 *(아래 한계 참고)* |
| **VS Code** (Claude Code / Codex 확장 · 통합 터미널) | ✅ 완전 지원 | 네이티브 하단 상태바 확장 + 앱 창 도킹 위젯 + 프록시/Hook | 설치 후 VS Code 1회 새로고침 필요 |
| **Herdr** (`herdr-app` / `herdr-core`) | ✅ 완전 지원 | 기존 Herdr 상태 훅 보존 + 앱 창 도킹 위젯 + `pii-guard bar` | 설치 후 실행 중인 Herdr 1회 재시작 필요 |
| **Orca** (Git Worktree 병렬 환경) | ✅ 완전 지원 | 전역 훅 + PATH Shim + 앱 창 도킹 위젯 + `pii-guard bar` | 새 워크트리가 생겨도 전역 설정으로 동일 적용 |
| **Paseo** (로컬 데몬 · 모바일 원격 제어) | ✅ 완전 지원 | 전역 훅 + PATH Shim + 모바일 텍스트 차단 안내 | 원격 SSH/VPS 서버에서 실행 시 해당 서버에도 설치 필요 |
| **Claude Desktop 앱 — 「Code」 탭 (로컬 세션)** | ✅ 지원 | `~/.claude/settings.json` 공유 (프록시 + Hook) | 앱 1회 완전 재시작 후 적용 |
| **Claude Desktop 앱 — 일반 「Chat」 탭** | ❌ 미지원 | - | Electron 웹 채팅은 `settings.json`을 읽지 않음 → 웹 크롬 확장([personal-information-filter-in-ai](https://github.com/kijung4290/personal-information-filter-in-ai)) 사용 권장 |
| **Codex 데스크톱 앱 (Windows)** | ✅ 지원 | 사용자 환경변수(`HTTPS_PROXY`, `CODEX_CA_CERTIFICATE`, `SSL_CERT_FILE`) + `~/.codex/hooks.json` | 앱 1회 재시작 필요. `hooks.json`은 앱 내 훅 승인(Trust)이 필요할 수 있음. WSL2 내부 실행 시 WSL 셸 별도 설정 필요 |

> **Antigravity CLI / IDE의 한계 안내**
> Google 약관의 비공개 프로토콜 역공학 금지 조항을 준수하기 위해 Antigravity 트래픽은 프록시 복호화를 하지 않고 공식 `hooks.json`만 사용합니다. 따라서 `read_file` 파일 읽기와 직접 입력 프롬프트는 보호되지만, `run_command` 명령 실행 결과(stdout)에 우연히 출력되는 개인정보까지는 막지 못합니다.

---

## 환경별 사용 방법

### 1. VS Code에서 사용하기
1. 설치 후 VS Code를 한 번 새로고침합니다(`Ctrl+Shift+P` → `Developer: Reload Window` 또는 재시작).
2. **VS Code 창 오른쪽 아래 상태 표시줄**에 **`🛡️ PII ON · 가림전송 · 사회복지`** 버튼이 나타납니다.
3. 상태바 버튼을 클릭하면 VS Code 상단에 제어 메뉴가 열립니다:
   - **보호 켜기 / 끄기 (ON/OFF)** — VS Code나 에이전트를 재시작하지 않고 즉시 전환
   - **가림전송 ↔ 전송차단 전환**
   - **보호 모드 전환** (`사회복지` / `엄격` / `일반`)
   - **최근 5분 가림·차단 내역 보기 & 가린 문장 클립보드 복사**
   - **업데이트 확인 / 도움말 보기**
4. VS Code 통합 터미널을 열면 자동으로 프록시 상태와 단축 명령어 안내 배너가 표시됩니다.

### 2. Herdr에서 사용하기
1. 설치 후 이미 실행 중이던 **Herdr 앱(`herdr-app`)과 `herdr-core` 데몬을 한 번 재시작**합니다.
   - 기존 Herdr의 상태 감지(Working / Blocked / Done) 훅은 자동으로 보존됩니다.
2. **방법 A — 앱 창 자동 도킹 위젯 (기본)**: Herdr 창을 클릭해 활성화하면 **Herdr 창 안쪽 오른쪽 아래 모서리**에 슬라이드 토글 위젯이 자동으로 붙고, 바탕화면이나 브라우저로 전환하면 자동으로 숨겨집니다.
   - 위치가 방해되면 작업표시줄 오른쪽 아래 방패 아이콘 우클릭 → **`도킹 위치 전환: 앱 오른쪽 아래 ↔ 앱 오른쪽 위`** 로 옮길 수 있습니다.
3. **방법 B — Herdr 레이아웃 내부 고정 패널**: Herdr 화면에서 얇은 터미널 패널 1칸을 만들어 아래 명령을 실행하면 앱 레이아웃 안에 고정된 토글 바로 쓸 수 있습니다.
   ```powershell
   pii-guard bar
   ```
   - `Space`: ON/OFF 토글 · `A`: 가림전송/전송차단 · `M`: 모드 전환 · `R`: 최근 기록 · `H`: 도움말 · `Q`: 종료

### 3. Orca · Paseo에서 사용하기
- **Orca**: 작업마다 임시 Git Worktree를 만들어 실행하지만, 모든 훅과 프록시가 사용자 전역 경로 + `PATH` Shim으로 걸려 있어 새 워크트리에서도 자동 적용됩니다. Orca 창 활성화 시 도킹 위젯이 자동으로 따라붙으며, 내부 패널에서 `pii-guard bar`도 사용할 수 있습니다.
- **Paseo**: 로컬 데몬이 실행하는 Claude Code / Codex에 자동 적용됩니다. 스마트폰 앱에서 작업할 때도 차단 사유와 가린 문장이 에이전트 응답 텍스트로 바로 표시됩니다. *(단, 개인 VPS/원격 SSH 서버에서 에이전트가 직접 돌아가는 경우 해당 원격 서버에도 설치해야 합니다.)*

### 4. 데스크톱 앱에서 사용하기 (Claude Desktop · Antigravity IDE · Codex Desktop)
- **Claude Desktop (Code 탭)**: 앱을 완전히 종료(트레이 포함)한 뒤 다시 실행하면 `~/.claude/settings.json`이 적용됩니다. *(일반 Chat 탭은 적용되지 않으므로 웹 브라우저 + 크롬 확장을 사용하세요.)*
- **Antigravity IDE**: 별도 설정 없이 `~/.gemini/config/hooks.json`이 자동 적용됩니다.
  - 파일을 읽을 때(`read_file`)는 개인정보를 `[이름1]`, `[전화번호1]`로 가린 임시 사본을 자동으로 대신 읽습니다.
  - 채팅창에 개인정보를 직접 입력하면 원문 전송을 멈추고 **가린 문장을 클립보드에 자동 복사**합니다(`Ctrl+V`로 바로 붙여넣어 전송).
- **Codex 데스크톱 앱**: 설치 후 앱을 완전히 종료했다가 다시 실행하면 사용자 환경변수(`HTTPS_PROXY`, `CODEX_CA_CERTIFICATE`, `SSL_CERT_FILE`)와 `~/.codex/hooks.json`이 적용됩니다.

---

## 슬라이드 토글 위젯 · 터미널 명령어

### 위젯 버튼 안내
- **`[ ON  ● ]` / `[ ● OFF ]` 스위치**: 클릭해서 즉시 보호 켜기 / 끄기 (에이전트 재시작 불필요)
- **`가림전송` / `전송차단`**: `[이름1]`로 자동 치환해 보낼지, 아예 0바이트 차단할지 전환
- **`사회복지` / `엄격` / `일반`**: 보호 강도 순환 전환
- **`기록 N`**: 최근 5분간 가림·차단된 항목 확인 및 가린 문장 복사 (RAM 메모리 전용, 디스크 미저장)
- **`설정`**: 꼭 막을 말 추가/삭제, 예외 단어 추가/삭제, 이미지 차단, 업데이트 확인
- **`?`**: 사용방법 도움말 창 열기
- **`◀` / `▶`**: 작게 접기 / 펼치기 (`Win+D`·최소화 방어)
- **트레이 방패 아이콘(우클릭)**: `앱 창 안 도킹 ↔ 항상 화면 고정`, `앱 오른쪽 아래 ↔ 오른쪽 위` 전환

### 주요 터미널 명령어
```powershell
pii-guard on                         # 보호 켜기 (프록시 자동 시작)
pii-guard off                        # 보호 잠시 끄기 (재시작 없이 즉시 통과)
pii-guard bar                        # Herdr·Orca·터미널 내장형 토글 바
pii-guard widget                     # 플로팅 슬라이드 토글 위젯 열기
pii-guard status                     # 현재 상태·방식·모드·오늘 처리 건수
pii-guard recent                     # 최근 5분 가림·차단 문장 확인
pii-guard policy action mask|block   # 가림전송 / 전송차단 전환
pii-guard policy mode welfare|strict|normal  # 보호 모드 변경
pii-guard scan <파일경로>            # 로컬 파일(HWP·DOCX·XLSX·CSV 등) 사전 검사
pii-guard update [--check]           # GitHub 최신 버전 확인 및 실시간 자동 업데이트
pii-guard doctor                     # 프록시·인증서·훅·오케스트레이터 진단
pii-guard help                       # 전체 도움말 보기
pii-guard uninstall --remove-user-env  # 기존 훅을 보존하며 완전 제거
```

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
3. **최소 권한 로컬 CA**: 로컬 CA는 OS 전역 인증서 저장소에 설치하지 않고, AI 에이전트 전용 환경변수(`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `CODEX_CA_CERTIFICATE`)에만 적용합니다.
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

# 4. 태그 푸시 -> GitHub Actions(.github/workflows/release.yml)가
#    자동으로 테스트 + pii-guard.exe + Inno Setup 설치파일(Setup.exe) + SHA256SUMS.txt를 릴리스 게시
git tag v0.2.2
git push origin v0.2.2
```
