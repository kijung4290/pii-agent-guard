# PII Agent Guard v0.2.8

보호를 끄면 Codex에서 PII Agent Guard 훅을 실행하지 않습니다. Windows에서 `Hook failed`가 반복되던 문제도 고쳤습니다.

## 달라진 점

- 위젯, IDE 상태바, 터미널에서 보호를 끄면 PII Agent Guard의 Codex 훅 두 개를 해제합니다. 다른 도구의 훅은 유지합니다.
- 보호를 꺼 둔 채 업데이트해도 훅이 다시 등록되지 않습니다. 보호를 켜면 두 훅을 복원하고 진행 문구로 ‘개인정보 검사’를 사용합니다.
- Windows PowerShell에서 공백이 있는 설치 경로를 올바르게 실행합니다. `pii-guard doctor`는 보호를 꺼서 훅을 해제한 상태를 정상으로 표시합니다.

열려 있던 대화에 이전 훅 표시가 남으면 Codex를 다시 시작하세요. 보호를 켠 뒤 훅 검토 요청이 나오면 앱의 훅 설정이나 CLI의 `/hooks`에서 변경된 두 명령을 확인하고 승인하세요.

## 업데이트 방법

기존 사용자는 터미널에서 `pii-guard update`를 실행하거나 위젯의 업데이트 버튼을 누르세요. 새로 설치할 때는 아래 파일을 사용하세요.

| 운영체제 | 설치 방법 |
| --- | --- |
| Windows | `PII-Agent-Guard-Setup-0.2.8.exe` |
| macOS · Linux | README의 한 줄 설치 명령 |

Windows 설치 파일에는 코드 서명이 없어 SmartScreen 경고가 나타날 수 있습니다. macOS 실행본은 Apple 공증을 받지 않았습니다.
