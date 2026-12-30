; PII Agent Guard Windows 설치 마법사 (Inno Setup 6)
; 관리자 권한 없이 사용자 폴더({localappdata}\Programs\PII Agent Guard)에 설치되며
; Node.js, OpenSSL, Git 등 개발환경이 전혀 없는 PC에서도 단독 실행된다.

#ifndef AppVersion
  #define AppVersion "0.2.2"
#endif

[Setup]
AppId={{8D6E1F4C-9A2B-4F3A-B10E-5C3A8F9E2101}
AppName=PII Agent Guard
AppVersion={#AppVersion}
AppPublisher=ParkJuim / PII Agent Guard
AppPublisherURL=https://github.com/kijung4290/pii-agent-guard
AppSupportURL=https://github.com/kijung4290/pii-agent-guard/issues
AppUpdatesURL=https://github.com/kijung4290/pii-agent-guard/releases
DefaultDirName={localappdata}\Programs\PII Agent Guard
DefaultGroupName=PII Agent Guard
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=PII-Agent-Guard-Setup-{#AppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes

[Languages]
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "바탕화면에 'PII 필터 위젯' 바로가기 만들기"; GroupDescription: "추가 옵션:"
Name: "autostart"; Description: "Windows 로그인 시 자동으로 개인정보 필터 시작 (권장)"; GroupDescription: "추가 옵션:"

[Files]
Source: "..\dist\pii-guard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\PII 필터 위젯 열기"; Filename: "{app}\pii-guard.exe"; Parameters: "widget"
Name: "{group}\PII Agent Guard 제거"; Filename: "{uninstallexe}"
Name: "{userdesktop}\PII 필터 위젯"; Filename: "{app}\pii-guard.exe"; Parameters: "widget"; Tasks: desktopicon

[Run]
Filename: "{app}\pii-guard.exe"; Parameters: "init --mode welfare --set-user-env --autostart"; Flags: runhidden waituntilterminated; Tasks: autostart
Filename: "{app}\pii-guard.exe"; Parameters: "init --mode welfare --set-user-env"; Flags: runhidden waituntilterminated; Tasks: not autostart
Filename: "{app}\pii-guard.exe"; Parameters: "ensure --quiet"; Description: "지금 바로 개인정보 필터와 화면 토글 위젯 시작"; Flags: nowait postinstall runhidden

[UninstallRun]
Filename: "{app}\pii-guard.exe"; Parameters: "uninstall --remove-user-env"; Flags: runhidden waituntilterminated; RunOnceId: "PiiGuardUninstall"

[Messages]
korean.FinishedLabelNoIcons=설치가 완료되었습니다.%n%n이미 열려 있던 VS Code, Herdr, Orca, 터미널은 한 번 닫았다가 다시 실행해 주세요.%n화면 오른쪽 아래 토글 위젯에서 언제든 ON/OFF와 가림전송을 전환할 수 있습니다.
korean.FinishedLabel=설치가 완료되었습니다.%n%n이미 열려 있던 VS Code, Herdr, Orca, 터미널은 한 번 닫았다가 다시 실행해 주세요.%n화면 오른쪽 아래 토글 위젯에서 언제든 ON/OFF와 가림전송을 전환할 수 있습니다.
