; PII Agent Guard Windows 설치 마법사 (Inno Setup 6)
; 관리자 권한 없이 사용자 폴더({localappdata}\Programs\PII Agent Guard)에 설치되며
; 설치 중 본인이 자주 사용하는 AI 에이전트 · IDE · 환경변수 · 하단 바 스타일을 직접 선택할 수 있다.

#ifndef AppVersion
  #define AppVersion "0.2.8"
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
Name: "desktopicon"; Description: "바탕화면에 'PII 필터 상태바' 바로가기 만들기"; GroupDescription: "바로가기:"

[Files]
Source: "..\dist\pii-guard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\PII 필터 상태바 열기"; Filename: "{app}\pii-guard.exe"; Parameters: "widget"
Name: "{group}\PII 필터 환경 맞춤 설정"; Filename: "{app}\pii-guard.exe"; Parameters: "setup"
Name: "{group}\PII Agent Guard 제거"; Filename: "{uninstallexe}"
Name: "{userdesktop}\PII 필터 상태바"; Filename: "{app}\pii-guard.exe"; Parameters: "widget"; Tasks: desktopicon

[Run]
Filename: "{app}\pii-guard.exe"; Parameters: "{code:GetInitParameters}"; Flags: runhidden waituntilterminated
; 프록시 환경변수만 있고 필터가 꺼져 있으면 AI 도구가 연결되지 않으므로, 마지막 화면의 선택과 상관없이 필터는 켠다.
Filename: "{app}\pii-guard.exe"; Parameters: "start"; Flags: runhidden waituntilterminated
Filename: "{app}\pii-guard.exe"; Parameters: "ensure --quiet"; Description: "지금 바로 개인정보 필터와 하단 상태바 시작"; Flags: nowait postinstall runhidden

[UninstallRun]
Filename: "{app}\pii-guard.exe"; Parameters: "uninstall --remove-user-env"; Flags: runhidden waituntilterminated; RunOnceId: "PiiGuardUninstall"

[Messages]
korean.FinishedLabelNoIcons=설치가 완료되었습니다.%n%n선택하신 환경에 맞춰 개인정보 필터 · 환경변수 · 하단 상태바가 설정되었습니다.%n이미 열려 있던 VS Code, Antigravity IDE, Herdr, Orca, 터미널은 한 번 닫았다가 다시 실행해 주세요.%n설정은 언제든 상태바 [환경] 버튼 또는 'pii-guard setup'에서 바꿀 수 있습니다.
korean.FinishedLabel=설치가 완료되었습니다.%n%n선택하신 환경에 맞춰 개인정보 필터 · 환경변수 · 하단 상태바가 설정되었습니다.%n이미 열려 있던 VS Code, Antigravity IDE, Herdr, Orca, 터미널은 한 번 닫았다가 다시 실행해 주세요.%n설정은 언제든 상태바 [환경] 버튼 또는 'pii-guard setup'에서 바꿀 수 있습니다.

[Code]
var
  EnvToolsPage: TInputOptionWizardPage;
  EnvSystemPage: TInputOptionWizardPage;
  WidgetStylePage: TInputOptionWizardPage;
  ProtectModePage: TInputOptionWizardPage;
  PreserveProfile: Boolean;

function HasDir(const RelPath: String): Boolean;
begin
  Result := DirExists(ExpandConstant(RelPath));
end;

function JoinCsv(const Base, Item: String): String;
begin
  if Base = '' then
    Result := Item
  else
    Result := Base + ',' + Item;
end;

procedure InitializeWizard;
var
  HasClaude, HasCodex, HasAgy: Boolean;
  HasVscode, HasAgyIde, HasCursor, HasWindsurf: Boolean;
  AnyAgent: Boolean;
begin
  HasClaude   := HasDir('{%USERPROFILE}\.claude') or HasDir('{userappdata}\Claude');
  HasCodex    := HasDir('{%USERPROFILE}\.codex');
  HasAgy      := HasDir('{%USERPROFILE}\.gemini') or HasDir('{%USERPROFILE}\.antigravity') or HasDir('{%USERPROFILE}\.antigravity-ide');
  AnyAgent    := HasClaude or HasCodex or HasAgy;
  if not AnyAgent then begin
    HasClaude := True;
    HasCodex  := True;
    HasAgy    := True;
  end;

  HasVscode   := HasDir('{%USERPROFILE}\.vscode\extensions') or HasDir('{localappdata}\Programs\Microsoft VS Code');
  HasAgyIde   := HasDir('{%USERPROFILE}\.antigravity\extensions') or HasDir('{%USERPROFILE}\.antigravity-ide\extensions') or HasDir('{localappdata}\Programs\antigravity');
  HasCursor   := HasDir('{%USERPROFILE}\.cursor') or HasDir('{localappdata}\Programs\cursor');
  HasWindsurf := HasDir('{%USERPROFILE}\.windsurf\extensions') or HasDir('{userappdata}\Windsurf');

  // 1) 사용 중인 AI 에이전트 · IDE · 도킹 앱 선택 페이지
  EnvToolsPage := CreateInputOptionPage(
    wpSelectTasks,
    '사용 중인 AI 도구 및 편집기 선택',
    '이 PC에서 감지된 환경이 자동으로 체크되었습니다.',
    '본인이 자주 사용하는 항목만 선택하면 해당 도구와 하단 상태바만 맞춤 설정됩니다.',
    False,
    False
  );
  EnvToolsPage.Add('Claude Code CLI / Claude Desktop (Code 탭) 보호');
  EnvToolsPage.Add('Codex CLI / Codex 데스크톱 앱 보호');
  EnvToolsPage.Add('Antigravity CLI / Antigravity IDE 보호');
  EnvToolsPage.Add('VS Code 네이티브 하단 상태바 확장 설치');
  EnvToolsPage.Add('Antigravity IDE 네이티브 하단 상태바 확장 설치');
  EnvToolsPage.Add('Cursor 네이티브 하단 상태바 확장 설치');
  EnvToolsPage.Add('Windsurf 네이티브 하단 상태바 확장 설치');
  EnvToolsPage.Add('Herdr · Orca · Paseo · 데스크톱 앱 · 터미널 창 하단 바 도킹');

  EnvToolsPage.Values[0] := HasClaude;
  EnvToolsPage.Values[1] := HasCodex;
  EnvToolsPage.Values[2] := HasAgy;
  EnvToolsPage.Values[3] := HasVscode;
  EnvToolsPage.Values[4] := HasAgyIde;
  EnvToolsPage.Values[5] := HasCursor;
  EnvToolsPage.Values[6] := HasWindsurf;
  EnvToolsPage.Values[7] := True;

  // 2) 환경변수 및 시스템 연동 옵션 페이지
  EnvSystemPage := CreateInputOptionPage(
    EnvToolsPage.ID,
    '환경변수 및 자동 연동 설정',
    '본인 작업 방식에 맞게 환경변수 등록 범위를 선택하세요.',
    'Claude Code만 사용한다면 전역 프록시 환경변수를 끄고 ~/.claude/settings.json만 쓸 수 있습니다. Herdr·Orca·Codex·터미널 사용 시에는 켜 두는 것을 권장합니다.',
    False,
    False
  );
  EnvSystemPage.Add('사용자 PATH에 pii-guard 명령 및 에이전트 래퍼(Shim) 등록 (권장)');
  EnvSystemPage.Add('전역 프록시·CA 환경변수 등록 (HTTPS_PROXY, SSL_CERT_FILE, CODEX_CA_CERTIFICATE)');
  EnvSystemPage.Add('PowerShell 터미널 시작 시 상태 배너 및 자동 확인 연동');
  EnvSystemPage.Add('Windows 로그인 시 개인정보 필터 자동 시작 (권장)');
  EnvSystemPage.Add('네이티브 상태바가 설치된 IDE 창에서는 도킹 바 자동 숨김 (중복 방지)');

  EnvSystemPage.Values[0] := True;
  EnvSystemPage.Values[1] := True;
  EnvSystemPage.Values[2] := True;
  EnvSystemPage.Values[3] := True;
  EnvSystemPage.Values[4] := True;

  // 3) 하단 상태바 표시 스타일 선택 페이지
  WidgetStylePage := CreateInputOptionPage(
    EnvSystemPage.ID,
    '하단 상태바 표시 스타일 선택',
    'Herdr · Orca · 데스크톱 앱 · 터미널에서 표시될 형태를 선택하세요.',
    '설치 후에도 트레이 아이콘 우클릭 또는 [환경] 버튼에서 언제든 바꿀 수 있습니다.',
    True,
    False
  );
  WidgetStylePage.Add('창 맨 아래 밀착 슬림 상태바 (VS Code 하단 바 스타일, 권장)');
  WidgetStylePage.Add('둥근 플로팅 슬라이드 토글 카드 위젯');
  WidgetStylePage.Add('트레이 아이콘만 사용 (창 위젯 숨김)');
  WidgetStylePage.SelectedValueIndex := 0;

  // 4) 기본 보호 모드 선택 페이지
  ProtectModePage := CreateInputOptionPage(
    WidgetStylePage.ID,
    '기본 보호 모드 선택',
    '업무 성격에 맞는 기본 개인정보 검출 강도를 선택하세요.',
    '기본 처리 방식은 가림전송([이름1] 치환)이며 상태바에서 언제든 전환할 수 있습니다.',
    True,
    False
  );
  ProtectModePage.Add('사회복지 모드 (권장 — 사례·요양번호 및 민감정보 단독 차단 포함)');
  ProtectModePage.Add('엄격 모드 (예외 무시 · 이미지/미판독 파일 모두 차단)');
  ProtectModePage.Add('일반 모드 (기본 개인정보 항목 중심)');
  ProtectModePage.SelectedValueIndex := 0;
end;

// 덮어 설치할 때 실행 중인 필터가 실행 파일을 잡고 있으면 교체에 실패한다. 파일을 복사하기 전에 이전 버전을 끝낸다.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Exe: String;
  ResultCode: Integer;
begin
  Result := '';
  Exe := ExpandConstant('{app}\pii-guard.exe');
  // 자동 업데이트 중에는 사용자가 이미 선택한 보호 대상과 모드를 유지한다.
  PreserveProfile := WizardSilent and FileExists(Exe) and
    FileExists(ExpandConstant('{localappdata}\pii-agent-guard\policy.json'));
  if FileExists(Exe) then
    Exec(Exe, 'stop', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function GetInitParameters(Param: String): String;
var
  Agents, Ides, DockApps, StyleName, ModeName, Args: String;
begin
  if PreserveProfile then begin
    Result := 'init --preserve-profile';
    Exit;
  end;

  Agents := '';
  if EnvToolsPage.Values[0] then Agents := JoinCsv(Agents, 'claude');
  if EnvToolsPage.Values[1] then Agents := JoinCsv(Agents, 'codex');
  if EnvToolsPage.Values[2] then Agents := JoinCsv(Agents, 'antigravity');
  if Agents = '' then Agents := 'none';

  Ides := '';
  if EnvToolsPage.Values[3] then Ides := JoinCsv(Ides, 'vscode');
  if EnvToolsPage.Values[4] then Ides := JoinCsv(Ides, 'antigravity');
  if EnvToolsPage.Values[5] then Ides := JoinCsv(Ides, 'cursor');
  if EnvToolsPage.Values[6] then Ides := JoinCsv(Ides, 'windsurf');
  if Ides = '' then Ides := 'none';

  if EnvToolsPage.Values[7] then
    DockApps := 'herdr,orca,paseo,claude,codex,terminal'
  else
    DockApps := 'none';

  case WidgetStylePage.SelectedValueIndex of
    1: StyleName := 'card';
    2: StyleName := 'tray';
  else
    StyleName := 'statusbar';
  end;

  case ProtectModePage.SelectedValueIndex of
    1: ModeName := 'strict';
    2: ModeName := 'normal';
  else
    ModeName := 'welfare';
  end;

  Args := 'init --set-user-env --mode ' + ModeName
        + ' --agents ' + Agents
        + ' --ides ' + Ides
        + ' --dock-apps ' + DockApps
        + ' --widget-style ' + StyleName;

  if EnvSystemPage.Values[0] then Args := Args + ' --add-path' else Args := Args + ' --no-path';
  if EnvSystemPage.Values[1] then Args := Args + ' --proxy-env' else Args := Args + ' --no-proxy-env';
  if EnvSystemPage.Values[2] then Args := Args + ' --shell-profile' else Args := Args + ' --no-shell-profile';
  if EnvSystemPage.Values[3] then Args := Args + ' --autostart' else Args := Args + ' --no-autostart';
  if EnvSystemPage.Values[4] then Args := Args + ' --hide-on-native-ide' else Args := Args + ' --show-on-native-ide';

  Result := Args;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then begin
    MsgBox(
      'PII Agent Guard 설정을 복원했습니다.' + #13#10 + #13#10 +
      '이미 실행 중인 앱은 이전 프록시 주소를 기억하고 있어 연결이 실패할 수 있습니다.' + #13#10 +
      '작업을 저장한 뒤 아래 앱과 백그라운드 프로세스를 완전히 종료하고 다시 열어 주세요.' + #13#10 +
      '새 탭만 열면 이전 설정이 남을 수 있습니다.' + #13#10 + #13#10 +
      '• Herdr 앱 및 herdr-core 백그라운드 프로세스' + #13#10 +
      '• VS Code · Antigravity IDE · Cursor · Windsurf' + #13#10 +
      '• Orca · Paseo · Claude · Codex 앱 · 사례관리 비서실' + #13#10 +
      '• 열려 있던 Windows 터미널 / PowerShell 창',
      mbInformation,
      MB_OK
    );
  end;
end;
