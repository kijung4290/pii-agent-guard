param(
  [Parameter(Mandatory=$true)][string]$CliBin,
  [string]$EntryPath = '',
  [Parameter(Mandatory=$true)][string]$DataDir,
  [switch]$OpenSetup
)

# 실행 중에는 같은 데이터 폴더의 위젯 한 개만 이 파일을 열 수 있다.
# 강제 종료나 재부팅 때도 Windows가 잠금을 해제하므로 PID가 재사용돼도 복구된다.
try {
  $widgetLock = [IO.File]::Open((Join-Path $DataDir 'widget.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
} catch [IO.IOException] {
  if (($_.Exception.HResult -band 0xffff) -eq 32) { exit 0 }
  throw
}
Remove-Item -LiteralPath (Join-Path $DataDir 'widget.start') -Force -ErrorAction SilentlyContinue
$setupRequest = Join-Path $DataDir 'widget.setup'
$showRequest = Join-Path $DataDir 'widget.show'

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Win32 + DWM API: Windows 10/11 투명 그림자 테두리를 제외한 실제 창 프레임 좌표를 구해
# Herdr / Orca / Paseo / Claude Desktop / Codex / 터미널 창 맨 아래에 VS Code 상태바처럼 정밀 밀착 도킹
Add-Type @"
using System;
using System.Runtime.InteropServices;

public static class PiiWin32 {
  [StructLayout(LayoutKind.Sequential)]
  public struct RECT {
    public int Left;
    public int Top;
    public int Right;
    public int Bottom;
  }

  [DllImport("user32.dll")]
  public static extern IntPtr GetForegroundWindow();

  [DllImport("user32.dll")]
  public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

  [DllImport("dwmapi.dll")]
  public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out RECT pvAttribute, int cbAttribute);

  [DllImport("user32.dll")]
  public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

  [DllImport("user32.dll")]
  public static extern bool IsIconic(IntPtr hWnd);

  [DllImport("user32.dll")]
  public static extern bool IsWindowVisible(IntPtr hWnd);

  [DllImport("user32.dll")]
  public static extern uint GetDpiForWindow(IntPtr hWnd);

  public static bool GetVisibleWindowRect(IntPtr hWnd, out RECT rect) {
    const int DWMWA_EXTENDED_FRAME_BOUNDS = 9;
    int hr = DwmGetWindowAttribute(hWnd, DWMWA_EXTENDED_FRAME_BOUNDS, out rect, Marshal.SizeOf(typeof(RECT)));
    if (hr == 0 && (rect.Right - rect.Left) > 50 && (rect.Bottom - rect.Top) > 50) {
      return true;
    }
    return GetWindowRect(hWnd, out rect);
  }
}
"@

# 잠금을 쓰지 않던 구버전에서 덮어 설치했을 때만 같은 경로의 위젯을 정리한다.
$widgetPidFile = Join-Path $DataDir 'widget.pid'
if (Test-Path -LiteralPath $widgetPidFile) {
  try {
    $oldPid = [int](Get-Content -LiteralPath $widgetPidFile -Raw).Trim()
    if ($oldPid -and $oldPid -ne $PID) {
      $oldProc = Get-CimInstance Win32_Process -Filter "ProcessId=$oldPid AND Name='powershell.exe'" -ErrorAction SilentlyContinue
      if ($oldProc -and $oldProc.CommandLine.Contains('-File "' + $PSCommandPath + '"')) {
        Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue
      }
    }
  } catch {}
}
Set-Content -LiteralPath $widgetPidFile -Value $PID -Encoding ASCII

$policyFile   = Join-Path $DataDir 'policy.json'
$runtimeFile  = Join-Path $DataDir 'runtime.json'
$posFile      = Join-Path $DataDir 'widget-pos.json'
$dockPrefFile = Join-Path $DataDir 'widget-dock.json'

function Invoke-GuardCli {
  param([string[]]$CliArgs)
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $CliBin
  $prefix = if ($EntryPath) { @("`"$EntryPath`"") } else { @() }
  $quoted = $prefix + ($CliArgs | ForEach-Object { "`"$_`"" })
  $psi.Arguments = $quoted -join ' '
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
  $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
  $p = [System.Diagnostics.Process]::Start($psi)
  $out = $p.StandardOutput.ReadToEnd()
  $p.WaitForExit(25000) | Out-Null
  return $out
}

function Read-GuardState {
  $st = [ordered]@{
    enabled     = $true
    action      = 'mask'
    mode        = 'welfare'
    running     = $false
    port        = 18765
    token       = ''
    recentCount = 0
  }
  try {
    if (Test-Path $policyFile) {
      $p = Get-Content -Path $policyFile -Raw -Encoding UTF8 | ConvertFrom-Json
      if ($null -ne $p.prefs.enabled) { $st.enabled = [bool]$p.prefs.enabled }
      if ($p.prefs.action) { $st.action = [string]$p.prefs.action }
      if ($p.prefs.mode) { $st.mode = [string]$p.prefs.mode }
      if ($p.prefs.proxyPort) { $st.port = [int]$p.prefs.proxyPort }
    }
  } catch {}
  try {
    if (Test-Path $runtimeFile) {
      $r = Get-Content -Path $runtimeFile -Raw -Encoding UTF8 | ConvertFrom-Json
      if ($r.port) { $st.port = [int]$r.port }
      if ($r.controlToken) { $st.token = [string]$r.controlToken }
      $resp = Invoke-RestMethod -Uri ("http://127.0.0.1:" + $st.port + "/__health") -TimeoutSec 1 -ErrorAction Stop
      if ($resp.ok) { $st.running = $true }
      if ($st.running -and $st.token) {
        $rec = Invoke-RestMethod -Uri ("http://127.0.0.1:" + $st.port + "/__recent") -Headers @{ 'x-pii-guard-token' = $st.token } -TimeoutSec 1 -ErrorAction Stop
        if ($rec.items) { $st.recentCount = @($rec.items).Count }
      }
    }
  } catch {
    $st.running = $false
  }
  return $st
}

[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="PII 필터 상태바"
        WindowStyle="None"
        AllowsTransparency="True"
        Background="Transparent"
        Topmost="True"
        ShowInTaskbar="False"
        ResizeMode="NoResize"
        SizeToContent="WidthAndHeight">
  <Window.Resources>
    <Style x:Key="ChipBtn" TargetType="Button">
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FontFamily" Value="Malgun Gothic"/>
      <Setter Property="FontSize" Value="11"/>
      <Setter Property="Height" Value="26"/>
      <Setter Property="Padding" Value="9,0,9,0"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Bd" Background="{TemplateBinding Background}" CornerRadius="10" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="Bd" Property="Opacity" Value="0.88"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="StatusBarBtn" TargetType="Button">
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FontFamily" Value="Malgun Gothic"/>
      <Setter Property="FontSize" Value="11"/>
      <Setter Property="Height" Value="22"/>
      <Setter Property="Padding" Value="6,0,6,0"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Foreground" Value="#FFE4E4E7"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Bd" Background="{TemplateBinding Background}" CornerRadius="3" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="#33FFFFFF"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
  </Window.Resources>

  <Grid>
    <!-- 1) VS Code 하단 상태바 스타일 (기본 — Herdr·Orca·Claude·Codex·터미널 창 맨 아래 밀착) -->
    <Border x:Name="StatusBarRoot"
            Height="24"
            CornerRadius="4,4,0,0"
            Background="#F518181B"
            BorderBrush="#FF10B981"
            BorderThickness="1,1.5,1,0"
            Padding="5,0,4,0"
            Margin="0">
      <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
        <!-- 원클릭 ON/OFF 상태 버튼 -->
        <Button x:Name="SbToggleBtn" Style="{StaticResource StatusBarBtn}" Padding="5,0,7,0"
                ToolTip="클릭해서 개인정보 보호 켜기(ON) / 끄기(OFF) (드래그: 이동)">
          <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
            <Ellipse x:Name="SbDot" Width="7" Height="7" Fill="#FF10B981" VerticalAlignment="Center" Margin="0,0,5,0"/>
            <TextBlock x:Name="SbStatusTxt" Text="PII ON" Foreground="#FF34D399" FontFamily="Malgun Gothic" FontSize="11" FontWeight="Bold" VerticalAlignment="Center"/>
          </StackPanel>
        </Button>

        <StackPanel x:Name="SbExtraPanel" Orientation="Horizontal" VerticalAlignment="Center">
          <TextBlock Text="·" Foreground="#FF52525B" VerticalAlignment="Center" Margin="1,0,1,0"/>
          <Button x:Name="SbActionBtn" Style="{StaticResource StatusBarBtn}" Content="가림전송" Foreground="#FF93C5FD" FontWeight="SemiBold"
                  ToolTip="클릭해서 가림전송 / 전송차단 전환"/>
          <TextBlock Text="·" Foreground="#FF52525B" VerticalAlignment="Center" Margin="1,0,1,0"/>
          <Button x:Name="SbModeBtn" Style="{StaticResource StatusBarBtn}" Content="사회복지" Foreground="#FFE4E4E7"
                  ToolTip="클릭해서 보호 모드 순환 전환 (사회복지 / 엄격 / 일반)"/>
          <TextBlock Text="·" Foreground="#FF52525B" VerticalAlignment="Center" Margin="1,0,1,0"/>
          <Button x:Name="SbRecentBtn" Style="{StaticResource StatusBarBtn}" Content="기록 0" Foreground="#FFFDE68A"
                  ToolTip="최근 5분간 가림·차단 내역 보기 및 가린 문장 복사"/>
          <Button x:Name="SbUpdateBtn" Style="{StaticResource StatusBarBtn}" Content="새버전" Foreground="#FFFDBA74" FontWeight="Bold" Visibility="Collapsed"
                  ToolTip="새 버전이 있습니다 — 클릭해서 실시간 업데이트"/>
          <TextBlock Text="|" Foreground="#FF3F3F46" VerticalAlignment="Center" Margin="2,0,2,0"/>
          <Button x:Name="SbEnvBtn" Style="{StaticResource StatusBarBtn}" Content="환경" Foreground="#FFA1A1AA"
                  ToolTip="사용 환경 · 환경변수 · IDE/도킹 설정 열기"/>
          <Button x:Name="SbSettingsBtn" Style="{StaticResource StatusBarBtn}" Content="규칙" Foreground="#FFA1A1AA"
                  ToolTip="꼭 막을 말 · 예외 단어 · 이미지 차단 설정"/>
          <Button x:Name="SbHelpBtn" Style="{StaticResource StatusBarBtn}" Content="?" Width="20" Padding="0" Foreground="#FFA1A1AA" FontWeight="Bold"
                  ToolTip="사용방법 도움말 보기"/>
        </StackPanel>

        <Button x:Name="SbCollapseBtn" Style="{StaticResource StatusBarBtn}" Content="◀" Width="18" Padding="0" Foreground="#FF71717A"
                ToolTip="작게 접기 / 펼치기"/>
      </StackPanel>
    </Border>

    <!-- 2) 기존 둥근 플로팅 슬라이드 카드 스타일 (언제든 전환 가능) -->
    <Border x:Name="CardBorder"
            Visibility="Collapsed"
            CornerRadius="18"
            Background="#F7111827"
            BorderBrush="#FF10B981"
            BorderThickness="1.8"
            Padding="10,7,8,7"
            Margin="6">
      <Border.Effect>
        <DropShadowEffect Color="#66000000" BlurRadius="12" ShadowDepth="2" Opacity="0.45"/>
      </Border.Effect>
      <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
        <StackPanel x:Name="DragHandle" Orientation="Horizontal" VerticalAlignment="Center" Cursor="SizeAll" Margin="0,0,8,0" ToolTip="끌어서 원하는 위치로 이동">
          <Ellipse x:Name="StatusDot" Width="9" Height="9" Fill="#FF10B981" VerticalAlignment="Center" Margin="0,0,6,0"/>
          <TextBlock Text="PII 필터" Foreground="#FFF9FAFB" FontFamily="Malgun Gothic" FontSize="12" FontWeight="Bold" VerticalAlignment="Center"/>
        </StackPanel>

        <Border x:Name="ToggleTrack" Width="58" Height="26" CornerRadius="13" Background="#FF059669" Cursor="Hand" Margin="0,0,7,0"
                ToolTip="클릭해서 개인정보 보호 켜기(ON) / 끄기(OFF)">
          <Grid>
            <TextBlock x:Name="ToggleLabel" Text="ON" Foreground="#FFFFFFFF" FontFamily="Malgun Gothic" FontSize="10.5" FontWeight="Bold"
                       VerticalAlignment="Center" HorizontalAlignment="Left" Margin="9,0,0,0"/>
            <Ellipse x:Name="ToggleKnob" Width="20" Height="20" Fill="#FFFFFFFF" VerticalAlignment="Center" HorizontalAlignment="Right" Margin="3,0,3,0">
              <Ellipse.Effect>
                <DropShadowEffect Color="#55000000" BlurRadius="4" ShadowDepth="1" Opacity="0.5"/>
              </Ellipse.Effect>
            </Ellipse>
          </Grid>
        </Border>

        <StackPanel x:Name="ExtraPanel" Orientation="Horizontal" VerticalAlignment="Center">
          <Button x:Name="ActionBtn" Style="{StaticResource ChipBtn}" Content="가림전송" Margin="0,0,5,0"
                  Foreground="#FFEFF6FF" Background="#FF1D4ED8" FontWeight="SemiBold"
                  ToolTip="클릭해서 가림전송 / 전송차단 전환"/>

          <Button x:Name="ModeBtn" Style="{StaticResource ChipBtn}" Content="사회복지" Margin="0,0,5,0"
                  Foreground="#FFE5E7EB" Background="#FF374151"
                  ToolTip="클릭해서 보호 모드 전환 (사회복지 / 엄격 / 일반)"/>

          <Button x:Name="RecentBtn" Style="{StaticResource ChipBtn}" Content="기록 0" Margin="0,0,4,0"
                  Foreground="#FFFDE68A" Background="#FF374151"
                  ToolTip="최근 5분간 가림·차단 내역 및 가린 문장 복사"/>

          <Button x:Name="UpdateBtn" Style="{StaticResource ChipBtn}" Content="새버전" Margin="0,0,4,0"
                  Foreground="#FFFFFFFF" Background="#FFEA580C" FontWeight="Bold" Visibility="Collapsed"
                  ToolTip="새 버전이 있습니다 — 클릭해서 실시간 업데이트"/>

          <Button x:Name="SettingsBtn" Style="{StaticResource ChipBtn}" Content="설정" Margin="0,0,4,0"
                  Foreground="#FFE5E7EB" Background="#FF374151"
                  ToolTip="사용 환경 · 환경변수 · 보호 규칙 설정"/>

          <Button x:Name="HelpBtn" Style="{StaticResource ChipBtn}" Content="?" Width="26" Padding="0" Margin="0,0,4,0"
                  Foreground="#FFD1D5DB" Background="#FF374151" FontWeight="Bold"
                  ToolTip="사용방법 도움말 보기"/>
        </StackPanel>

        <Button x:Name="CollapseBtn" Style="{StaticResource ChipBtn}" Content="◀" Width="24" Padding="0"
                Foreground="#FF9CA3AF" Background="Transparent"
                ToolTip="작게 접기 / 펼치기 (화면에서 사라지지 않음)"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
"@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [Windows.Markup.XamlReader]::Load($reader)

# StatusBar 컨트롤
$statusBarRoot = $window.FindName('StatusBarRoot')
$sbToggleBtn   = $window.FindName('SbToggleBtn')
$sbDot         = $window.FindName('SbDot')
$sbStatusTxt   = $window.FindName('SbStatusTxt')
$sbExtraPanel  = $window.FindName('SbExtraPanel')
$sbActionBtn   = $window.FindName('SbActionBtn')
$sbModeBtn     = $window.FindName('SbModeBtn')
$sbRecentBtn   = $window.FindName('SbRecentBtn')
$sbUpdateBtn   = $window.FindName('SbUpdateBtn')
$sbEnvBtn      = $window.FindName('SbEnvBtn')
$sbSettingsBtn = $window.FindName('SbSettingsBtn')
$sbHelpBtn     = $window.FindName('SbHelpBtn')
$sbCollapseBtn = $window.FindName('SbCollapseBtn')

# Card 컨트롤
$cardBorder  = $window.FindName('CardBorder')
$dragHandle  = $window.FindName('DragHandle')
$statusDot   = $window.FindName('StatusDot')
$toggleTrack = $window.FindName('ToggleTrack')
$toggleLabel = $window.FindName('ToggleLabel')
$toggleKnob  = $window.FindName('ToggleKnob')
$extraPanel  = $window.FindName('ExtraPanel')
$actionBtn   = $window.FindName('ActionBtn')
$modeBtn     = $window.FindName('ModeBtn')
$recentBtn   = $window.FindName('RecentBtn')
$updateBtn   = $window.FindName('UpdateBtn')
$settingsBtn = $window.FindName('SettingsBtn')
$helpBtn     = $window.FindName('HelpBtn')
$collapseBtn = $window.FindName('CollapseBtn')

$script:currentState = Read-GuardState
$script:latestUpdate = $null
$script:collapsed = $false
$script:allowHideToTray = $false
$script:dockToApps = $true
$script:dockCorner = 'BottomRight'   # BottomRight | BottomLeft | TopRight
$script:widgetStyle = 'statusbar'    # statusbar | card | tray
$script:dockApps = @('herdr','orca','paseo','claude','codex','terminal')
$script:hideOnNativeIde = $true
$script:installedNativeIdes = @()
$script:lastTargetHwnd = [IntPtr]::Zero
$script:dockFileStamp = [DateTime]::MinValue

$script:appProcMap = @{
  'herdr'    = @('herdr-app','herdr')
  'orca'     = @('orca')
  'paseo'    = @('paseo')
  'claude'   = @('claude')
  'codex'    = @('codex')
  'terminal' = @('windowsterminal','wt','powershell','pwsh','cmd')
}
$script:ideProcMap = @{
  'vscode'      = @('code','code - insiders')
  'antigravity' = @('antigravity','antigravity-ide')
  'cursor'      = @('cursor')
  'windsurf'    = @('windsurf')
}

function Load-DockPref {
  if (Test-Path $dockPrefFile) {
    try {
      $fi = Get-Item -Path $dockPrefFile -ErrorAction Stop
      $script:dockFileStamp = $fi.LastWriteTimeUtc
      $dp = Get-Content -Path $dockPrefFile -Raw -Encoding UTF8 | ConvertFrom-Json
      if ($null -ne $dp.dockToApps) { $script:dockToApps = [bool]$dp.dockToApps }
      if ($dp.dockCorner) { $script:dockCorner = [string]$dp.dockCorner }
      if ($dp.widgetStyle) { $script:widgetStyle = [string]$dp.widgetStyle }
      if ($null -ne $dp.dockApps) { $script:dockApps = @($dp.dockApps | ForEach-Object { [string]$_ }) }
      if ($null -ne $dp.hideOnNativeIde) { $script:hideOnNativeIde = [bool]$dp.hideOnNativeIde }
      if ($null -ne $dp.installedNativeIdes) { $script:installedNativeIdes = @($dp.installedNativeIdes | ForEach-Object { [string]$_ }) }
    } catch {}
  }
}

function Save-DockPref {
  try {
    @{
      dockToApps          = $script:dockToApps
      dockCorner          = $script:dockCorner
      widgetStyle         = $script:widgetStyle
      dockApps            = @($script:dockApps)
      hideOnNativeIde     = $script:hideOnNativeIde
      installedNativeIdes = @($script:installedNativeIdes)
    } | ConvertTo-Json | Set-Content -Path $dockPrefFile -Encoding UTF8
    $script:dockFileStamp = (Get-Item -Path $dockPrefFile).LastWriteTimeUtc
  } catch {}
}

function Apply-WidgetStyle {
  if ($script:widgetStyle -eq 'card') {
    $statusBarRoot.Visibility = 'Collapsed'
    $cardBorder.Visibility    = 'Visible'
  } else {
    $statusBarRoot.Visibility = 'Visible'
    $cardBorder.Visibility    = 'Collapsed'
  }
  $window.UpdateLayout()
}

function Sync-DockPrefIfChanged {
  if (Test-Path $dockPrefFile) {
    try {
      $ts = (Get-Item -Path $dockPrefFile).LastWriteTimeUtc
      if ($ts -ne $script:dockFileStamp) {
        Load-DockPref
        Apply-WidgetStyle
        Sync-AppDock
      }
    } catch {}
  }
}

function Test-ShouldDockProcess([string]$procName) {
  if (-not $procName) { return $false }
  # 1) 네이티브 상태바 확장이 설치된 IDE 창에서는 중복 숨김
  if ($script:hideOnNativeIde) {
    foreach ($ide in $script:installedNativeIdes) {
      if ($script:ideProcMap.ContainsKey($ide) -and ($script:ideProcMap[$ide] -contains $procName)) {
        return $false
      }
    }
  }
  # 2) 사용자가 선택한 도킹 대상 앱 확인
  foreach ($app in $script:dockApps) {
    if ($script:appProcMap.ContainsKey($app) -and ($script:appProcMap[$app] -contains $procName)) {
      return $true
    }
  }
  # 3) hideOnNativeIde가 꺼져 있으면 IDE 창에도 표시 허용
  if (-not $script:hideOnNativeIde) {
    foreach ($ide in $script:ideProcMap.Keys) {
      if ($script:ideProcMap[$ide] -contains $procName) { return $true }
    }
  }
  return $false
}

function Sync-AppDock {
  if ($script:allowHideToTray -or $script:widgetStyle -eq 'tray') {
    if ($window.IsVisible) { $window.Hide() }
    return
  }
  if (-not $script:dockToApps) {
    if (-not $window.IsVisible) { $window.Show() }
    if ($window.WindowState -eq [System.Windows.WindowState]::Minimized) {
      $window.WindowState = [System.Windows.WindowState]::Normal
    }
    $window.Topmost = $true
    return
  }

  $fg = [PiiWin32]::GetForegroundWindow()
  if ($fg -eq [IntPtr]::Zero) { return }

  $selfHandle = (New-Object System.Windows.Interop.WindowInteropHelper($window)).Handle
  $fgPid = [uint32]0
  [PiiWin32]::GetWindowThreadProcessId($fg, [ref]$fgPid) | Out-Null
  if ($fg -eq $selfHandle -or $fgPid -eq $PID) {
    if ($script:lastTargetHwnd -ne [IntPtr]::Zero -and [PiiWin32]::IsWindowVisible($script:lastTargetHwnd) -and -not [PiiWin32]::IsIconic($script:lastTargetHwnd)) {
      $fg = $script:lastTargetHwnd
    } else {
      return
    }
  } else {
    $procName = ''
    try { $procName = (Get-Process -Id $fgPid -ErrorAction Stop).ProcessName.ToLower() } catch {}
    if (-not (Test-ShouldDockProcess $procName)) {
      if ($window.IsVisible) { $window.Hide() }
      return
    }
    $script:lastTargetHwnd = $fg
  }

  if ([PiiWin32]::IsIconic($fg) -or -not [PiiWin32]::IsWindowVisible($fg)) {
    if ($window.IsVisible) { $window.Hide() }
    return
  }

  $rect = New-Object PiiWin32+RECT
  if (-not [PiiWin32]::GetVisibleWindowRect($fg, [ref]$rect)) { return }
  $wPx = $rect.Right - $rect.Left
  $hPx = $rect.Bottom - $rect.Top
  if ($wPx -lt 300 -or $hPx -lt 150) { return }

  $dpi = 96.0
  try {
    $d = [PiiWin32]::GetDpiForWindow($fg)
    if ($d -gt 0) { $dpi = [double]$d }
  } catch {}
  $scale = $dpi / 96.0

  $leftDip   = $rect.Left / $scale
  $topDip    = $rect.Top / $scale
  $rightDip  = $rect.Right / $scale
  $bottomDip = $rect.Bottom / $scale

  $isSlim = ($script:widgetStyle -ne 'card')
  $ww = if ($window.ActualWidth -gt 40) { $window.ActualWidth } elseif ($isSlim) { 350 } else { 490 }
  $wh = if ($window.ActualHeight -gt 16) { $window.ActualHeight } elseif ($isSlim) { 24 } else { 52 }

  if ($isSlim) {
    # VS Code 하단 상태바처럼 창 실제 바닥선 바로 안쪽에 정밀 밀착
    if ($script:dockCorner -eq 'TopRight') {
      $targetLeft = [Math]::Max($leftDip + 8, $rightDip - $ww - 140)
      $targetTop  = $topDip + 5
    } elseif ($script:dockCorner -eq 'BottomLeft') {
      $targetLeft = $leftDip + 8
      $targetTop  = [Math]::Max($topDip + 30, $bottomDip - $wh - 1)
    } else {
      $targetLeft = [Math]::Max($leftDip + 8, $rightDip - $ww - 8)
      $targetTop  = [Math]::Max($topDip + 30, $bottomDip - $wh - 1)
    }
  } else {
    if ($script:dockCorner -eq 'TopRight') {
      $targetLeft = [Math]::Max($leftDip + 12, $rightDip - $ww - 150)
      $targetTop  = $topDip + 36
    } elseif ($script:dockCorner -eq 'BottomLeft') {
      $targetLeft = $leftDip + 18
      $targetTop  = [Math]::Max($topDip + 40, $bottomDip - $wh - 32)
    } else {
      $targetLeft = [Math]::Max($leftDip + 12, $rightDip - $ww - 18)
      $targetTop  = [Math]::Max($topDip + 40, $bottomDip - $wh - 32)
    }
  }

  if (-not $window.IsVisible) {
    $window.Show()
  }
  if ($window.WindowState -eq [System.Windows.WindowState]::Minimized) {
    $window.WindowState = [System.Windows.WindowState]::Normal
  }
  if ([Math]::Abs($window.Left - $targetLeft) -gt 1.5 -or [Math]::Abs($window.Top - $targetTop) -gt 1.5) {
    $window.Left = $targetLeft
    $window.Top  = $targetTop
  }
  if (-not $window.Topmost) { $window.Topmost = $true }
}

function Set-DefaultPosition {
  $wa = [System.Windows.SystemParameters]::WorkArea
  $w = if ($script:widgetStyle -eq 'card') { 460 } else { 360 }
  $h = if ($script:widgetStyle -eq 'card') { 66 } else { 28 }
  $window.Left = [Math]::Max(10, $wa.Right - $w)
  $window.Top  = [Math]::Max(10, $wa.Bottom - $h)
}

Load-DockPref
Apply-WidgetStyle

if (Test-Path $posFile) {
  try {
    $pos = Get-Content -Path $posFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $wa = [System.Windows.SystemParameters]::WorkArea
    if ($pos.left -ge 0 -and $pos.left -lt ($wa.Right - 100) -and $pos.top -ge 0 -and $pos.top -lt ($wa.Bottom - 24)) {
      $window.Left = [double]$pos.left
      $window.Top  = [double]$pos.top
    } else {
      Set-DefaultPosition
    }
  } catch { Set-DefaultPosition }
} else {
  Set-DefaultPosition
}

function Save-Position {
  try {
    @{ left = $window.Left; top = $window.Top } | ConvertTo-Json | Set-Content -Path $posFile -Encoding UTF8
  } catch {}
}

$dragHandle.Add_MouseLeftButtonDown({
  try { $window.DragMove(); Save-Position } catch {}
})
$cardBorder.Add_MouseLeftButtonDown({
  if ($_.OriginalSource -eq $cardBorder) {
    try { $window.DragMove(); Save-Position } catch {}
  }
})
$statusBarRoot.Add_MouseLeftButtonDown({
  if ($_.OriginalSource -eq $statusBarRoot) {
    try { $window.DragMove(); Save-Position } catch {}
  }
})

# Win+D(바탕화면 보기)나 외부 최소화로 창이 없어지는 현상 자동 방어
$window.Add_StateChanged({
  if (-not $script:allowHideToTray -and $script:widgetStyle -ne 'tray' -and $window.WindowState -eq [System.Windows.WindowState]::Minimized) {
    $window.WindowState = [System.Windows.WindowState]::Normal
    $window.Topmost = $true
  }
})

function Convert-Brush($hex) {
  return (New-Object System.Windows.Media.BrushConverter).ConvertFromString($hex)
}

function Render-State {
  $st = Read-GuardState
  $script:currentState = $st

  if (-not $script:allowHideToTray -and $script:widgetStyle -ne 'tray') {
    if ($window.WindowState -eq [System.Windows.WindowState]::Minimized) {
      $window.WindowState = [System.Windows.WindowState]::Normal
    }
    if ($window.IsVisible -and -not $window.Topmost) {
      $window.Topmost = $true
    }
  }

  if ($st.enabled -and $st.running) {
    # StatusBar
    $statusBarRoot.BorderBrush = Convert-Brush '#FF10B981'
    $sbDot.Fill                = Convert-Brush '#FF10B981'
    $sbStatusTxt.Text          = 'PII ON'
    $sbStatusTxt.Foreground    = Convert-Brush '#FF34D399'
    # Card
    $cardBorder.BorderBrush      = Convert-Brush '#FF10B981'
    $statusDot.Fill              = Convert-Brush '#FF10B981'
    $toggleTrack.Background      = Convert-Brush '#FF059669'
    $toggleLabel.Text            = 'ON'
    $toggleLabel.HorizontalAlignment = 'Left'
    $toggleLabel.Margin          = '9,0,0,0'
    $toggleKnob.HorizontalAlignment = 'Right'
  } elseif ($st.enabled -and -not $st.running) {
    $statusBarRoot.BorderBrush = Convert-Brush '#FFF59E0B'
    $sbDot.Fill                = Convert-Brush '#FFF59E0B'
    $sbStatusTxt.Text          = 'PII 잠금'
    $sbStatusTxt.Foreground    = Convert-Brush '#FFFBBF24'

    $cardBorder.BorderBrush      = Convert-Brush '#FFF59E0B'
    $statusDot.Fill              = Convert-Brush '#FFF59E0B'
    $toggleTrack.Background      = Convert-Brush '#FFD97706'
    $toggleLabel.Text            = '잠금'
    $toggleLabel.HorizontalAlignment = 'Left'
    $toggleLabel.Margin          = '7,0,0,0'
    $toggleKnob.HorizontalAlignment = 'Right'
  } else {
    $statusBarRoot.BorderBrush = Convert-Brush '#FFEF4444'
    $sbDot.Fill                = Convert-Brush '#FFEF4444'
    $sbStatusTxt.Text          = 'PII OFF'
    $sbStatusTxt.Foreground    = Convert-Brush '#FFF87171'

    $cardBorder.BorderBrush      = Convert-Brush '#FF6B7280'
    $statusDot.Fill              = Convert-Brush '#FF9CA3AF'
    $toggleTrack.Background      = Convert-Brush '#FF4B5563'
    $toggleLabel.Text            = 'OFF'
    $toggleLabel.HorizontalAlignment = 'Right'
    $toggleLabel.Margin          = '0,0,7,0'
    $toggleKnob.HorizontalAlignment = 'Left'
  }

  if ($st.action -eq 'mask') {
    $sbActionBtn.Content    = '가림전송'
    $sbActionBtn.Foreground = Convert-Brush '#FF93C5FD'
    $actionBtn.Content      = '가림전송'
    $actionBtn.Background   = Convert-Brush '#FF1D4ED8'
    $actionBtn.Foreground   = Convert-Brush '#FFEFF6FF'
  } else {
    $sbActionBtn.Content    = '전송차단'
    $sbActionBtn.Foreground = Convert-Brush '#FFFCA5A5'
    $actionBtn.Content      = '전송차단'
    $actionBtn.Background   = Convert-Brush '#FF991B1B'
    $actionBtn.Foreground   = Convert-Brush '#FFFEF2F2'
  }

  $modeLabels = @{ 'welfare' = '사회복지'; 'strict' = '엄격'; 'normal' = '일반' }
  $ml = if ($modeLabels.ContainsKey($st.mode)) { $modeLabels[$st.mode] } else { $st.mode }
  $sbModeBtn.Content   = $ml
  $modeBtn.Content     = $ml
  $sbRecentBtn.Content = "기록 $($st.recentCount)"
  $recentBtn.Content   = "기록 $($st.recentCount)"

  if ($script:trayIcon) {
    $statusText = if ($st.enabled) { if ($st.action -eq 'mask') { '켜짐 · 가림전송' } else { '켜짐 · 전송차단' } } else { '꺼짐(일시중지)' }
    $script:trayIcon.Text = "PII Agent Guard ($statusText)"
  }
}

function Invoke-ToggleProtection {
  if ($script:currentState.enabled -and $script:currentState.running) {
    Invoke-GuardCli @('off') | Out-Null
  } else {
    Invoke-GuardCli @('on') | Out-Null
  }
  Render-State
}

function Invoke-ToggleAction {
  $next = if ($script:currentState.action -eq 'mask') { 'block' } else { 'mask' }
  Invoke-GuardCli @('policy', 'action', $next) | Out-Null
  Render-State
}

function Invoke-CycleMode {
  $order = @('welfare', 'strict', 'normal')
  $idx = [Array]::IndexOf($order, $script:currentState.mode)
  $next = $order[($idx + 1) % $order.Count]
  Invoke-GuardCli @('policy', 'mode', $next) | Out-Null
  Render-State
}

function Invoke-ToggleCollapse {
  $script:collapsed = -not $script:collapsed
  if ($script:collapsed) {
    $sbExtraPanel.Visibility = 'Collapsed'
    $extraPanel.Visibility   = 'Collapsed'
    $sbCollapseBtn.Content   = '▶'
    $collapseBtn.Content     = '▶'
    $sbCollapseBtn.ToolTip   = '펼치기'
    $collapseBtn.ToolTip     = '펼치기'
  } else {
    $sbExtraPanel.Visibility = 'Visible'
    $extraPanel.Visibility   = 'Visible'
    $sbCollapseBtn.Content   = '◀'
    $collapseBtn.Content     = '◀'
    $sbCollapseBtn.ToolTip   = '작게 접기'
    $collapseBtn.ToolTip     = '작게 접기 (화면에서 사라지지 않음)'
  }
  $window.UpdateLayout()
  Sync-AppDock
}

$sbToggleBtn.Add_Click({ Invoke-ToggleProtection })
$toggleTrack.Add_MouseLeftButtonDown({ $_.Handled = $true; Invoke-ToggleProtection })

$sbActionBtn.Add_Click({ Invoke-ToggleAction })
$actionBtn.Add_Click({ Invoke-ToggleAction })

$sbModeBtn.Add_Click({ Invoke-CycleMode })
$modeBtn.Add_Click({ Invoke-CycleMode })

$sbCollapseBtn.Add_Click({ Invoke-ToggleCollapse })
$collapseBtn.Add_Click({ Invoke-ToggleCollapse })

function Show-RecentDialog {
  $st = Read-GuardState
  $items = @()
  if ($st.running -and $st.token) {
    try {
      $rec = Invoke-RestMethod -Uri ("http://127.0.0.1:" + $st.port + "/__recent") -Headers @{ 'x-pii-guard-token' = $st.token } -TimeoutSec 2 -ErrorAction Stop
      if ($rec.items) { $items = @($rec.items) }
    } catch {}
  }

  $dlg = New-Object System.Windows.Window
  $dlg.Title = 'PII Agent Guard — 최근 5분 처리 내역'
  $dlg.Width = 520
  $dlg.Height = 360
  $dlg.WindowStartupLocation = 'CenterScreen'
  $dlg.Topmost = $true
  $dlg.Background = Convert-Brush '#FF111827'

  $root = New-Object System.Windows.Controls.DockPanel
  $root.Margin = '12'

  $topInfo = New-Object System.Windows.Controls.TextBlock
  $topInfo.Text = if ($items.Count -gt 0) { "최근 5분간 가림·차단된 항목 $($items.Count)건 (메모리 전용, 디스크 미저장)" } else { '최근 5분간 가림·차단된 내역이 없습니다.' }
  $topInfo.Foreground = Convert-Brush '#FFE5E7EB'
  $topInfo.FontFamily = 'Malgun Gothic'
  $topInfo.FontSize = 12
  $topInfo.Margin = '0,0,0,8'
  [System.Windows.Controls.DockPanel]::SetDock($topInfo, 'Top')
  $root.Children.Add($topInfo) | Out-Null

  $scroll = New-Object System.Windows.Controls.ScrollViewer
  $listPanel = New-Object System.Windows.Controls.StackPanel
  for ($i = $items.Count - 1; $i -ge 0; $i--) {
    $it = $items[$i]
    $box = New-Object System.Windows.Controls.Border
    $box.Background = Convert-Brush '#FF1F2937'
    $box.CornerRadius = '8'
    $box.Padding = '10'
    $box.Margin = '0,0,0,8'

    $sp = New-Object System.Windows.Controls.StackPanel
    $badge = if ($it.outcome -eq 'masked') { '[가림 전송]' } else { '[전송 차단]' }
    $hdr = New-Object System.Windows.Controls.TextBlock
    $hdr.Text = "$badge $($it.host) — $($it.summary)"
    $hdr.Foreground = if ($it.outcome -eq 'masked') { Convert-Brush '#FF93C5FD' } else { Convert-Brush '#FFFCA5A5' }
    $hdr.FontFamily = 'Malgun Gothic'
    $hdr.FontWeight = 'Bold'
    $hdr.FontSize = 12
    $sp.Children.Add($hdr) | Out-Null

    if ($it.masked) {
      $tb = New-Object System.Windows.Controls.TextBox
      $tb.Text = [string]$it.masked
      $tb.IsReadOnly = $true
      $tb.TextWrapping = 'Wrap'
      $tb.Background = Convert-Brush '#FF0F172A'
      $tb.Foreground = Convert-Brush '#FFF9FAFB'
      $tb.BorderThickness = '0'
      $tb.Padding = '6'
      $tb.Margin = '0,6,0,6'
      $tb.FontFamily = 'Malgun Gothic'
      $tb.FontSize = 11.5
      $sp.Children.Add($tb) | Out-Null

      $copyBtn = New-Object System.Windows.Controls.Button
      $copyBtn.Content = '가린 문장 복사'
      $copyBtn.HorizontalAlignment = 'Left'
      $copyBtn.Padding = '10,4,10,4'
      $copyBtn.Background = Convert-Brush '#FF2563EB'
      $copyBtn.Foreground = Convert-Brush '#FFFFFFFF'
      $copyBtn.BorderThickness = '0'
      $copyBtn.Tag = [string]$it.masked
      $copyBtn.Add_Click({
        [System.Windows.Clipboard]::SetText($this.Tag)
        $this.Content = '복사됨!'
      })
      $sp.Children.Add($copyBtn) | Out-Null
    }
    $box.Child = $sp
    $listPanel.Children.Add($box) | Out-Null
  }
  $scroll.Content = $listPanel
  $root.Children.Add($scroll) | Out-Null
  $dlg.Content = $root
  $dlg.ShowDialog() | Out-Null
}

$sbRecentBtn.Add_Click({ Show-RecentDialog })
$recentBtn.Add_Click({ Show-RecentDialog })

function Show-HelpDialog {
  $dlg = New-Object System.Windows.Window
  $dlg.Title = 'PII Agent Guard — 사용방법 도움말'
  $dlg.Width = 560
  $dlg.Height = 470
  $dlg.WindowStartupLocation = 'CenterScreen'
  $dlg.Topmost = $true
  $dlg.Background = Convert-Brush '#FF111827'

  $root = New-Object System.Windows.Controls.DockPanel
  $root.Margin = '14'

  $title = New-Object System.Windows.Controls.TextBlock
  $title.Text = 'PII Agent Guard 사용방법 (VS Code · Antigravity · Herdr · Orca)'
  $title.Foreground = Convert-Brush '#FF34D399'
  $title.FontFamily = 'Malgun Gothic'
  $title.FontSize = 14
  $title.FontWeight = 'Bold'
  $title.Margin = '0,0,0,10'
  [System.Windows.Controls.DockPanel]::SetDock($title, 'Top')
  $root.Children.Add($title) | Out-Null

  $helpText = @"
1. 창 하단 상태바 사용법
  • VS Code · Antigravity IDE · Cursor · Windsurf
    → IDE 자체 하단 상태 표시줄 오른쪽에 네이티브 버튼(🛡️ PII ON)이 자동 표시됩니다.
  • Herdr · Orca · Paseo · Claude Desktop · Codex 앱 · Windows 터미널
    → 활성화된 앱 창 맨 아래 테두리에 얇은 상태바가 자동 밀착 도킹됩니다.
    → [PII ON/OFF] 클릭으로 즉시 켜기/끄기, [가림전송/전송차단], [사회복지/엄격/일반] 전환,
      [환경] 버튼으로 내 PC에 맞는 환경변수·IDE·도킹 앱을 언제든 변경할 수 있습니다.
    → 트레이 방패 아이콘 우클릭으로 '슬림 상태바 ↔ 둥근 카드' 및 '오른쪽 아래/왼쪽 아래/오른쪽 위' 전환 가능.

2. 내 환경에 맞춘 세팅 (환경변수 선택 포함)
  • [환경] 버튼 또는 터미널 'pii-guard setup'에서 본인이 쓰는 도구만 선택할 수 있습니다.
  • Claude Code만 쓰는 경우 '전역 프록시·CA 환경변수'를 꺼도 ~/.claude/settings.json으로 보호됩니다.
  • Herdr · Orca · Codex 데스크톱 앱 · 일반 터미널에서는 PATH와 전역 프록시·CA 환경변수를 켜 두는 것을 권장합니다.

3. 터미널 주요 명령어
  • pii-guard off / on                  : 보호 끄기 / 켜기 (에이전트 재시작 불필요)
  • pii-guard setup                     : 환경 맞춤 설정 창 열기
  • pii-guard detect                    : 현재 PC 설치 환경 자동 감지
  • pii-guard bar                       : Herdr·Orca·터미널 내장형 토글 바
  • pii-guard recent                    : 최근 5분 가림·차단 문장 확인
  • pii-guard uninstall --remove-user-env : 기존 훅을 보존하며 완전 제거
"@

  $tb = New-Object System.Windows.Controls.TextBox
  $tb.Text = $helpText
  $tb.IsReadOnly = $true
  $tb.TextWrapping = 'Wrap'
  $tb.VerticalScrollBarVisibility = 'Auto'
  $tb.Background = Convert-Brush '#FF1F2937'
  $tb.Foreground = Convert-Brush '#FFF3F4F6'
  $tb.BorderThickness = '0'
  $tb.Padding = '10'
  $tb.FontFamily = 'Malgun Gothic'
  $tb.FontSize = 11.5
  $root.Children.Add($tb) | Out-Null

  $dlg.Content = $root
  $dlg.ShowDialog() | Out-Null
}

function Check-UpdateAsync {
  try {
    $raw = Invoke-GuardCli @('update', '--check', '--json')
    if ($raw) {
      $info = $raw | ConvertFrom-Json
      $script:latestUpdate = $info
      if ($info.hasUpdate) {
        $label = "v$($info.latestVersion) ↑"
        $sbUpdateBtn.Content    = $label
        $sbUpdateBtn.Visibility = 'Visible'
        $updateBtn.Content      = $label
        $updateBtn.Visibility   = 'Visible'
      } else {
        $sbUpdateBtn.Visibility = 'Collapsed'
        $updateBtn.Visibility   = 'Collapsed'
      }
      return $info
    }
  } catch {}
  return $null
}

function Run-UpdateFlow {
  $info = Check-UpdateAsync
  if (-not $info) {
    [System.Windows.MessageBox]::Show('GitHub 릴리스 확인에 실패했습니다. 네트워크 연결을 확인하세요.', 'PII Agent Guard 업데이트') | Out-Null
    return
  }
  if (-not $info.hasUpdate) {
    [System.Windows.MessageBox]::Show("이미 최신 버전(v$($info.currentVersion))을 사용 중입니다.", 'PII Agent Guard 업데이트') | Out-Null
    return
  }
  $ans = [System.Windows.MessageBox]::Show(
    "새 버전(v$($info.latestVersion))이 출시되었습니다.`n현재 버전: v$($info.currentVersion)`n`n지금 다운로드(SHA-256 검증) 후 자동 재시작할까요?",
    'PII Agent Guard 실시간 업데이트',
    [System.Windows.MessageBoxButton]::YesNo,
    [System.Windows.MessageBoxImage]::Information
  )
  if ($ans -ne [System.Windows.MessageBoxResult]::Yes) { return }
  $out = Invoke-GuardCli @('update')
  [System.Windows.MessageBox]::Show($out, 'PII Agent Guard 업데이트 결과') | Out-Null
}

function New-DarkCheckBox([string]$label, [bool]$checked) {
  $cb = New-Object System.Windows.Controls.CheckBox
  $cb.Content = $label
  $cb.IsChecked = $checked
  $cb.Foreground = Convert-Brush '#FFF3F4F6'
  $cb.FontFamily = 'Malgun Gothic'
  $cb.FontSize = 11.5
  $cb.Margin = '0,0,12,5'
  return $cb
}

function Show-SettingsDialog {
  param([string]$InitialTab = 'env')

  if ($script:settingsDialog -and $script:settingsDialog.IsVisible) {
    $script:settingsDialog.Activate() | Out-Null
    return
  }
  $dlg = New-Object System.Windows.Window
  $script:settingsDialog = $dlg
  $dlg.Title = 'PII Agent Guard — 설정'
  $dlg.Width = 540
  $dlg.Height = 610
  $dlg.WindowStartupLocation = 'CenterScreen'
  $dlg.Topmost = $true
  $dlg.Background = Convert-Brush '#FF111827'

  $polRaw = Invoke-GuardCli @('policy', 'show')
  $pol = if ($polRaw) { $polRaw | ConvertFrom-Json } else { $null }
  $prof = if ($pol -and $pol.installProfile) { $pol.installProfile } else { $null }

  $rootDock = New-Object System.Windows.Controls.DockPanel
  $rootDock.Margin = '12'

  $hdr = New-Object System.Windows.Controls.TextBlock
  $hdr.Text = "PII Agent Guard 설정 (v$(if ($pol.version) { $pol.version } else { '?' }))"
  $hdr.Foreground = Convert-Brush '#FF34D399'
  $hdr.FontFamily = 'Malgun Gothic'
  $hdr.FontSize = 14
  $hdr.FontWeight = 'Bold'
  $hdr.Margin = '0,0,0,8'
  [System.Windows.Controls.DockPanel]::SetDock($hdr, 'Top')
  $rootDock.Children.Add($hdr) | Out-Null

  $tabs = New-Object System.Windows.Controls.TabControl
  $tabs.Background = Convert-Brush '#FF1F2937'
  $tabs.BorderBrush = Convert-Brush '#FF374151'

  # ==================== 탭 1: 사용 환경 · 환경변수 · 상태바 ====================
  $envTab = New-Object System.Windows.Controls.TabItem
  $envTab.Header = '사용 환경 · 환경변수'
  $envScroll = New-Object System.Windows.Controls.ScrollViewer
  $envScroll.VerticalScrollBarVisibility = 'Auto'
  $envPanel = New-Object System.Windows.Controls.StackPanel
  $envPanel.Margin = '12'
  $envPanel.Background = Convert-Brush '#FF111827'

  $topRow = New-Object System.Windows.Controls.DockPanel
  $topRow.Margin = '0,0,0,10'
  $detectBtn = New-Object System.Windows.Controls.Button
  $detectBtn.Content = '현재 PC 자동 감지'
  $detectBtn.Padding = '10,4,10,4'
  $detectBtn.Background = Convert-Brush '#FF059669'
  $detectBtn.Foreground = Convert-Brush '#FFFFFFFF'
  $detectBtn.FontFamily = 'Malgun Gothic'
  $detectBtn.FontSize = 11
  $detectBtn.BorderThickness = '0'
  [System.Windows.Controls.DockPanel]::SetDock($detectBtn, 'Right')
  $envDesc = New-Object System.Windows.Controls.TextBlock
  $envDesc.Text = '자주 사용하는 에이전트·편집기·환경변수만 골라 맞춤 적용합니다.'
  $envDesc.Foreground = Convert-Brush '#FF9CA3AF'
  $envDesc.FontFamily = 'Malgun Gothic'
  $envDesc.FontSize = 11
  $envDesc.VerticalAlignment = 'Center'
  $envDesc.TextWrapping = 'Wrap'
  $topRow.Children.Add($detectBtn) | Out-Null
  $topRow.Children.Add($envDesc) | Out-Null
  $envPanel.Children.Add($topRow) | Out-Null

  $curAgents   = if ($prof -and $null -ne $prof.agents) { @($prof.agents) } else { @('claude','codex','antigravity') }
  $curIdes     = if ($prof -and $null -ne $prof.ides) { @($prof.ides) } else { @('vscode','antigravity','cursor','windsurf') }
  $curDockApps = if ($prof -and $null -ne $prof.dockApps) { @($prof.dockApps) } else { @('herdr','orca','paseo','claude','codex','terminal') }

  function Add-SecTitle($parent, [string]$text) {
    $t = New-Object System.Windows.Controls.TextBlock
    $t.Text = $text
    $t.Foreground = Convert-Brush '#FF93C5FD'
    $t.FontFamily = 'Malgun Gothic'
    $t.FontWeight = 'Bold'
    $t.FontSize = 12
    $t.Margin = '0,6,0,5'
    $parent.Children.Add($t) | Out-Null
  }

  # 1) AI 에이전트
  Add-SecTitle $envPanel '1. 보호할 AI 에이전트'
  $agWrap = New-Object System.Windows.Controls.WrapPanel
  $chkAgClaude = New-DarkCheckBox 'Claude Code / Desktop(Code)' ($curAgents -contains 'claude')
  $chkAgCodex  = New-DarkCheckBox 'Codex CLI / 데스크톱 앱' ($curAgents -contains 'codex')
  $chkAgAgy    = New-DarkCheckBox 'Antigravity CLI / IDE' ($curAgents -contains 'antigravity')
  $agWrap.Children.Add($chkAgClaude) | Out-Null
  $agWrap.Children.Add($chkAgCodex) | Out-Null
  $agWrap.Children.Add($chkAgAgy) | Out-Null
  $envPanel.Children.Add($agWrap) | Out-Null

  # 2) 네이티브 하단 상태바 IDE
  Add-SecTitle $envPanel '2. 네이티브 하단 상태바 확장 설치 (VS Code 계열 IDE)'
  $ideWrap = New-Object System.Windows.Controls.WrapPanel
  $chkIdeVscode   = New-DarkCheckBox 'VS Code' ($curIdes -contains 'vscode')
  $chkIdeAgy      = New-DarkCheckBox 'Antigravity IDE' ($curIdes -contains 'antigravity')
  $chkIdeCursor   = New-DarkCheckBox 'Cursor' ($curIdes -contains 'cursor')
  $chkIdeWindsurf = New-DarkCheckBox 'Windsurf' ($curIdes -contains 'windsurf')
  $ideWrap.Children.Add($chkIdeVscode) | Out-Null
  $ideWrap.Children.Add($chkIdeAgy) | Out-Null
  $ideWrap.Children.Add($chkIdeCursor) | Out-Null
  $ideWrap.Children.Add($chkIdeWindsurf) | Out-Null
  $envPanel.Children.Add($ideWrap) | Out-Null

  # 3) 창 하단 밀착 도킹 대상 앱
  Add-SecTitle $envPanel '3. 창 하단 상태바 도킹 대상 앱 (확장 API 없는 앱)'
  $dkWrap = New-Object System.Windows.Controls.WrapPanel
  $chkDkHerdr    = New-DarkCheckBox 'Herdr' ($curDockApps -contains 'herdr')
  $chkDkOrca     = New-DarkCheckBox 'Orca' ($curDockApps -contains 'orca')
  $chkDkPaseo    = New-DarkCheckBox 'Paseo' ($curDockApps -contains 'paseo')
  $chkDkClaude   = New-DarkCheckBox 'Claude Desktop' ($curDockApps -contains 'claude')
  $chkDkCodex    = New-DarkCheckBox 'Codex 앱' ($curDockApps -contains 'codex')
  $chkDkTerminal = New-DarkCheckBox 'Windows 터미널 / PowerShell' ($curDockApps -contains 'terminal')
  $dkWrap.Children.Add($chkDkHerdr) | Out-Null
  $dkWrap.Children.Add($chkDkOrca) | Out-Null
  $dkWrap.Children.Add($chkDkPaseo) | Out-Null
  $dkWrap.Children.Add($chkDkClaude) | Out-Null
  $dkWrap.Children.Add($chkDkCodex) | Out-Null
  $dkWrap.Children.Add($chkDkTerminal) | Out-Null
  $envPanel.Children.Add($dkWrap) | Out-Null

  # 4) 환경변수 및 시스템 연동
  Add-SecTitle $envPanel '4. 환경변수 · 시작 옵션'
  $chkAddPath    = New-DarkCheckBox '사용자 PATH에 pii-guard · 래퍼(Shim) 등록' ($(if ($prof -and $null -ne $prof.addPath) { [bool]$prof.addPath } else { $true }))
  $chkProxyEnv   = New-DarkCheckBox '전역 프록시·CA 환경변수 등록 (Herdr·Orca·Codex·터미널용)' ($(if ($prof -and $null -ne $prof.setProxyEnv) { [bool]$prof.setProxyEnv } else { $true }))
  $chkShellProf  = New-DarkCheckBox 'PowerShell 터미널 시작 배너 및 자동 확인' ($(if ($prof -and $null -ne $prof.shellProfile) { [bool]$prof.shellProfile } else { $true }))
  $chkAutoStart  = New-DarkCheckBox 'Windows 로그인 시 자동 시작' ($(if ($prof -and $null -ne $prof.autostart) { [bool]$prof.autostart } else { $false }))
  $chkHideIde    = New-DarkCheckBox '네이티브 상태바가 설치된 IDE 창에서는 도킹 바 자동 숨김' ($(if ($prof -and $null -ne $prof.hideOnNativeIde) { [bool]$prof.hideOnNativeIde } else { $true }))
  $envPanel.Children.Add($chkAddPath) | Out-Null
  $envPanel.Children.Add($chkProxyEnv) | Out-Null
  $envPanel.Children.Add($chkShellProf) | Out-Null
  $envPanel.Children.Add($chkAutoStart) | Out-Null
  $envPanel.Children.Add($chkHideIde) | Out-Null

  # 5) 위젯 표시 스타일 및 도킹 위치
  Add-SecTitle $envPanel '5. 하단 바 스타일 및 도킹 위치'
  $styleRow = New-Object System.Windows.Controls.StackPanel
  $styleRow.Orientation = 'Horizontal'
  $styleRow.Margin = '0,0,0,10'

  $styleCombo = New-Object System.Windows.Controls.ComboBox
  $styleCombo.Width = 235
  $styleCombo.Height = 26
  $styleCombo.Margin = '0,0,10,0'
  $styleCombo.Items.Add('창 하단 슬림 바 (VS Code 스타일)') | Out-Null
  $styleCombo.Items.Add('둥근 플로팅 카드 위젯') | Out-Null
  $styleCombo.Items.Add('트레이 아이콘만 (바 숨김)') | Out-Null
  $curStyle = if ($prof -and $prof.widgetStyle) { [string]$prof.widgetStyle } else { $script:widgetStyle }
  $styleCombo.SelectedIndex = if ($curStyle -eq 'card') { 1 } elseif ($curStyle -eq 'tray') { 2 } else { 0 }

  $cornerCombo = New-Object System.Windows.Controls.ComboBox
  $cornerCombo.Width = 175
  $cornerCombo.Height = 26
  $cornerCombo.Items.Add('창 오른쪽 아래 (권장)') | Out-Null
  $cornerCombo.Items.Add('창 왼쪽 아래') | Out-Null
  $cornerCombo.Items.Add('창 오른쪽 위') | Out-Null
  $curCorner = if ($prof -and $prof.dockCorner) { [string]$prof.dockCorner } else { $script:dockCorner }
  $cornerCombo.SelectedIndex = if ($curCorner -eq 'BottomLeft') { 1 } elseif ($curCorner -eq 'TopRight') { 2 } else { 0 }

  $styleRow.Children.Add($styleCombo) | Out-Null
  $styleRow.Children.Add($cornerCombo) | Out-Null
  $envPanel.Children.Add($styleRow) | Out-Null

  $detectBtn.Add_Click({
    try {
      $dRaw = Invoke-GuardCli @('detect', '--json')
      if ($dRaw) {
        $det = $dRaw | ConvertFrom-Json
        $chkAgClaude.IsChecked    = (@($det.agents) -contains 'claude')
        $chkAgCodex.IsChecked     = (@($det.agents) -contains 'codex')
        $chkAgAgy.IsChecked       = (@($det.agents) -contains 'antigravity')
        $chkIdeVscode.IsChecked   = (@($det.ides) -contains 'vscode')
        $chkIdeAgy.IsChecked      = (@($det.ides) -contains 'antigravity')
        $chkIdeCursor.IsChecked   = (@($det.ides) -contains 'cursor')
        $chkIdeWindsurf.IsChecked = (@($det.ides) -contains 'windsurf')
        $chkDkHerdr.IsChecked     = (@($det.dockApps) -contains 'herdr')
        $chkDkOrca.IsChecked      = (@($det.dockApps) -contains 'orca')
        $chkDkPaseo.IsChecked     = (@($det.dockApps) -contains 'paseo')
        $chkDkClaude.IsChecked    = (@($det.dockApps) -contains 'claude')
        $chkDkCodex.IsChecked     = (@($det.dockApps) -contains 'codex')
        $chkDkTerminal.IsChecked  = (@($det.dockApps) -contains 'terminal')
        # Herdr·Orca·Paseo·Codex를 쓰지 않고 Claude/Antigravity만 쓰면 전역 프록시 환경변수는 선택 사항으로 제안
        $needsGlobalProxy = ($chkAgCodex.IsChecked -or $chkDkHerdr.IsChecked -or $chkDkOrca.IsChecked -or $chkDkPaseo.IsChecked)
        $chkProxyEnv.IsChecked = [bool]$needsGlobalProxy
      }
    } catch {}
  })

  $applyEnvBtn = New-Object System.Windows.Controls.Button
  $applyEnvBtn.Content = '선택한 환경으로 지금 적용 (환경변수 · IDE 확장 · 도킹 바)'
  $applyEnvBtn.Height = 34
  $applyEnvBtn.Margin = '0,6,0,0'
  $applyEnvBtn.Background = Convert-Brush '#FF2563EB'
  $applyEnvBtn.Foreground = Convert-Brush '#FFFFFFFF'
  $applyEnvBtn.FontFamily = 'Malgun Gothic'
  $applyEnvBtn.FontWeight = 'Bold'
  $applyEnvBtn.BorderThickness = '0'
  $applyEnvBtn.Add_Click({
    $selAgents = @()
    if ($chkAgClaude.IsChecked) { $selAgents += 'claude' }
    if ($chkAgCodex.IsChecked)  { $selAgents += 'codex' }
    if ($chkAgAgy.IsChecked)    { $selAgents += 'antigravity' }

    $selIdes = @()
    if ($chkIdeVscode.IsChecked)   { $selIdes += 'vscode' }
    if ($chkIdeAgy.IsChecked)      { $selIdes += 'antigravity' }
    if ($chkIdeCursor.IsChecked)   { $selIdes += 'cursor' }
    if ($chkIdeWindsurf.IsChecked) { $selIdes += 'windsurf' }

    $selDocks = @()
    if ($chkDkHerdr.IsChecked)    { $selDocks += 'herdr' }
    if ($chkDkOrca.IsChecked)     { $selDocks += 'orca' }
    if ($chkDkPaseo.IsChecked)    { $selDocks += 'paseo' }
    if ($chkDkClaude.IsChecked)   { $selDocks += 'claude' }
    if ($chkDkCodex.IsChecked)    { $selDocks += 'codex' }
    if ($chkDkTerminal.IsChecked) { $selDocks += 'terminal' }

    $wStyle = if ($styleCombo.SelectedIndex -eq 1) { 'card' } elseif ($styleCombo.SelectedIndex -eq 2) { 'tray' } else { 'statusbar' }
    $dCorner = if ($cornerCombo.SelectedIndex -eq 1) { 'BottomLeft' } elseif ($cornerCombo.SelectedIndex -eq 2) { 'TopRight' } else { 'BottomRight' }

    $cliArgs = @(
      'init',
      '--set-user-env',
      '--agents', $(if ($selAgents.Count) { $selAgents -join ',' } else { 'none' }),
      '--ides', $(if ($selIdes.Count) { $selIdes -join ',' } else { 'none' }),
      '--dock-apps', $(if ($selDocks.Count) { $selDocks -join ',' } else { 'none' }),
      '--widget-style', $wStyle,
      '--dock-corner', $dCorner,
      $(if ($chkAddPath.IsChecked)   { '--add-path' } else { '--no-path' }),
      $(if ($chkProxyEnv.IsChecked)  { '--proxy-env' } else { '--no-proxy-env' }),
      $(if ($chkShellProf.IsChecked) { '--shell-profile' } else { '--no-shell-profile' }),
      $(if ($chkAutoStart.IsChecked) { '--autostart' } else { '--no-autostart' }),
      $(if ($chkHideIde.IsChecked)   { '--hide-on-native-ide' } else { '--show-on-native-ide' })
    )
    $out = Invoke-GuardCli $cliArgs
    Load-DockPref
    $script:allowHideToTray = ($script:widgetStyle -eq 'tray')
    Apply-WidgetStyle
    Sync-AppDock
    [System.Windows.MessageBox]::Show("선택한 환경 설정을 적용했습니다.`n`n$out", 'PII Agent Guard 환경 적용 완료') | Out-Null
  })
  $envPanel.Children.Add($applyEnvBtn) | Out-Null

  $envScroll.Content = $envPanel
  $envTab.Content = $envScroll
  $tabs.Items.Add($envTab) | Out-Null

  # ==================== 탭 2: 보호 규칙 · 업데이트 ====================
  $ruleTab = New-Object System.Windows.Controls.TabItem
  $ruleTab.Header = '보호 규칙 · 업데이트'
  $sp = New-Object System.Windows.Controls.StackPanel
  $sp.Margin = '12'
  $sp.Background = Convert-Brush '#FF111827'

  $imgChk = New-Object System.Windows.Controls.CheckBox
  $imgChk.Content = '이미지 첨부 차단 (스크린샷 등 글자 가림 불가 항목)'
  $imgChk.IsChecked = if ($pol) { [bool]$pol.blockImages } else { $true }
  $imgChk.Foreground = Convert-Brush '#FFF3F4F6'
  $imgChk.FontFamily = 'Malgun Gothic'
  $imgChk.Margin = '0,0,0,12'
  $imgChk.Add_Click({
    $v = if ($this.IsChecked) { 'on' } else { 'off' }
    Invoke-GuardCli @('policy', 'images', $v) | Out-Null
  })
  $sp.Children.Add($imgChk) | Out-Null

  $lbl1 = New-Object System.Windows.Controls.TextBlock
  $lbl1.Text = '꼭 막을 말 (기관명·별칭 등 2글자 이상, 암호화 저장)'
  $lbl1.Foreground = Convert-Brush '#FFD1D5DB'
  $lbl1.FontFamily = 'Malgun Gothic'
  $lbl1.Margin = '0,0,0,4'
  $sp.Children.Add($lbl1) | Out-Null

  $row1 = New-Object System.Windows.Controls.DockPanel
  $row1.Margin = '0,0,0,6'
  $addBlockBtn = New-Object System.Windows.Controls.Button
  $addBlockBtn.Content = '추가'
  $addBlockBtn.Width = 60
  $addBlockBtn.Background = Convert-Brush '#FF2563EB'
  $addBlockBtn.Foreground = Convert-Brush '#FFFFFFFF'
  $addBlockBtn.BorderThickness = '0'
  [System.Windows.Controls.DockPanel]::SetDock($addBlockBtn, 'Right')
  $remBlockBtn = New-Object System.Windows.Controls.Button
  $remBlockBtn.Content = '빼기'
  $remBlockBtn.Width = 60
  $remBlockBtn.Margin = '4,0,4,0'
  $remBlockBtn.Background = Convert-Brush '#FF4B5563'
  $remBlockBtn.Foreground = Convert-Brush '#FFFFFFFF'
  $remBlockBtn.BorderThickness = '0'
  [System.Windows.Controls.DockPanel]::SetDock($remBlockBtn, 'Right')
  $blockInput = New-Object System.Windows.Controls.TextBox
  $blockInput.Height = 26
  $blockInput.Padding = '5,3,5,3'
  $row1.Children.Add($addBlockBtn) | Out-Null
  $row1.Children.Add($remBlockBtn) | Out-Null
  $row1.Children.Add($blockInput) | Out-Null
  $sp.Children.Add($row1) | Out-Null

  $blockListTxt = New-Object System.Windows.Controls.TextBlock
  $blockListTxt.Foreground = Convert-Brush '#FF93C5FD'
  $blockListTxt.TextWrapping = 'Wrap'
  $blockListTxt.FontFamily = 'Malgun Gothic'
  $blockListTxt.FontSize = 11
  $blockListTxt.Margin = '0,0,0,12'
  $sp.Children.Add($blockListTxt) | Out-Null

  function Refresh-Blocks {
    try {
      $b = (Invoke-GuardCli @('policy', 'blocks')) | ConvertFrom-Json
      $blockListTxt.Text = if ($b.items.Count -gt 0) { '등록됨: ' + ($b.items -join ', ') } else { '등록된 단어 없음' }
    } catch { $blockListTxt.Text = '' }
  }
  Refresh-Blocks

  $addBlockBtn.Add_Click({
    if ($blockInput.Text.Trim().Length -ge 2) {
      Invoke-GuardCli @('policy', 'block-add', $blockInput.Text.Trim()) | Out-Null
      $blockInput.Text = ''
      Refresh-Blocks
    }
  })
  $remBlockBtn.Add_Click({
    if ($blockInput.Text.Trim()) {
      Invoke-GuardCli @('policy', 'block-remove', $blockInput.Text.Trim()) | Out-Null
      $blockInput.Text = ''
      Refresh-Blocks
    }
  })

  $lbl2 = New-Object System.Windows.Controls.TextBlock
  $lbl2.Text = '검사하지 않을 말 (기관 대표번호 등 — 원문 없이 지문만 저장)'
  $lbl2.Foreground = Convert-Brush '#FFD1D5DB'
  $lbl2.FontFamily = 'Malgun Gothic'
  $lbl2.Margin = '0,0,0,4'
  $sp.Children.Add($lbl2) | Out-Null

  $row2 = New-Object System.Windows.Controls.DockPanel
  $row2.Margin = '0,0,0,6'
  $addAllowBtn = New-Object System.Windows.Controls.Button
  $addAllowBtn.Content = '추가'
  $addAllowBtn.Width = 60
  $addAllowBtn.Background = Convert-Brush '#FF059669'
  $addAllowBtn.Foreground = Convert-Brush '#FFFFFFFF'
  $addAllowBtn.BorderThickness = '0'
  [System.Windows.Controls.DockPanel]::SetDock($addAllowBtn, 'Right')
  $remAllowBtn = New-Object System.Windows.Controls.Button
  $remAllowBtn.Content = '빼기'
  $remAllowBtn.Width = 60
  $remAllowBtn.Margin = '4,0,4,0'
  $remAllowBtn.Background = Convert-Brush '#FF4B5563'
  $remAllowBtn.Foreground = Convert-Brush '#FFFFFFFF'
  $remAllowBtn.BorderThickness = '0'
  [System.Windows.Controls.DockPanel]::SetDock($remAllowBtn, 'Right')
  $allowInput = New-Object System.Windows.Controls.TextBox
  $allowInput.Height = 26
  $allowInput.Padding = '5,3,5,3'
  $row2.Children.Add($addAllowBtn) | Out-Null
  $row2.Children.Add($remAllowBtn) | Out-Null
  $row2.Children.Add($allowInput) | Out-Null
  $sp.Children.Add($row2) | Out-Null

  $allowCountTxt = New-Object System.Windows.Controls.TextBlock
  $allowCountTxt.Text = "현재 등록된 예외 지문: $(if ($pol) { $pol.exceptionsCount } else { 0 })개"
  $allowCountTxt.Foreground = Convert-Brush '#FF9CA3AF'
  $allowCountTxt.FontFamily = 'Malgun Gothic'
  $allowCountTxt.FontSize = 11
  $allowCountTxt.Margin = '0,0,0,16'
  $sp.Children.Add($allowCountTxt) | Out-Null

  $addAllowBtn.Add_Click({
    if ($allowInput.Text.Trim()) {
      Invoke-GuardCli @('policy', 'allow-add', $allowInput.Text.Trim()) | Out-Null
      $allowInput.Text = ''
      $p2 = (Invoke-GuardCli @('policy', 'show')) | ConvertFrom-Json
      $allowCountTxt.Text = "현재 등록된 예외 지문: $($p2.exceptionsCount)개"
    }
  })
  $remAllowBtn.Add_Click({
    if ($allowInput.Text.Trim()) {
      Invoke-GuardCli @('policy', 'allow-remove', $allowInput.Text.Trim()) | Out-Null
      $allowInput.Text = ''
      $p2 = (Invoke-GuardCli @('policy', 'show')) | ConvertFrom-Json
      $allowCountTxt.Text = "현재 등록된 예외 지문: $($p2.exceptionsCount)개"
    }
  })

  $updBtn = New-Object System.Windows.Controls.Button
  $updBtn.Content = 'GitHub 최신 버전 확인 및 실시간 업데이트'
  $updBtn.Height = 32
  $updBtn.Background = Convert-Brush '#FF1D4ED8'
  $updBtn.Foreground = Convert-Brush '#FFFFFFFF'
  $updBtn.FontFamily = 'Malgun Gothic'
  $updBtn.FontWeight = 'SemiBold'
  $updBtn.BorderThickness = '0'
  $updBtn.Add_Click({ Run-UpdateFlow })
  $sp.Children.Add($updBtn) | Out-Null

  $ruleTab.Content = $sp
  $tabs.Items.Add($ruleTab) | Out-Null

  $tabs.SelectedIndex = if ($InitialTab -eq 'rules') { 1 } else { 0 }
  $rootDock.Children.Add($tabs) | Out-Null
  $dlg.Content = $rootDock
  try { $dlg.ShowDialog() | Out-Null } finally { $script:settingsDialog = $null }
}

$sbUpdateBtn.Add_Click({ Run-UpdateFlow })
$updateBtn.Add_Click({ Run-UpdateFlow })
$sbEnvBtn.Add_Click({ Show-SettingsDialog -InitialTab 'env' })
$sbSettingsBtn.Add_Click({ Show-SettingsDialog -InitialTab 'rules' })
$settingsBtn.Add_Click({ Show-SettingsDialog -InitialTab 'env' })
$sbHelpBtn.Add_Click({ Show-HelpDialog })
$helpBtn.Add_Click({ Show-HelpDialog })

# 시스템 트레이 아이콘
$script:trayIcon = New-Object System.Windows.Forms.NotifyIcon
$script:trayIcon.Icon = [System.Drawing.SystemIcons]::Shield
$script:trayIcon.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$mShow   = $menu.Items.Add('상태바 보이기 / 트레이로 숨기기')
$mStyle  = $menu.Items.Add('스타일 전환: 창 하단 슬림 바 ↔ 둥근 카드')
$mDock   = $menu.Items.Add('표시 방식 전환: 앱 창 안 도킹 ↔ 항상 화면 고정')
$mCorner = $menu.Items.Add('도킹 위치 전환: 오른쪽 아래 → 왼쪽 아래 → 오른쪽 위')
$menu.Items.Add('-') | Out-Null
$mToggle = $menu.Items.Add('보호 켜기 / 끄기')
$mAction = $menu.Items.Add('가림전송 / 전송차단 전환')
$mEnv    = $menu.Items.Add('사용 환경 · 환경변수 설정...')
$mRules  = $menu.Items.Add('보호 규칙 · 예외 단어 설정...')
$mHelp   = $menu.Items.Add('사용방법 도움말')
$mUpd    = $menu.Items.Add('지금 업데이트 확인')
$mReset  = $menu.Items.Add('위젯 위치 초기화')
$menu.Items.Add('-') | Out-Null
$mExit   = $menu.Items.Add('위젯 종료 (백그라운드 보호 유지)')

$mShow.Add_Click({
  if ($window.IsVisible) {
    $script:allowHideToTray = $true
    $window.Hide()
  } else {
    $script:allowHideToTray = $false
    if ($script:widgetStyle -eq 'tray') { $script:widgetStyle = 'statusbar'; Apply-WidgetStyle; Save-DockPref }
    $window.Show()
    $window.WindowState = [System.Windows.WindowState]::Normal
    $window.Topmost = $true
    $window.Activate() | Out-Null
  }
})
$mStyle.Add_Click({
  $script:widgetStyle = if ($script:widgetStyle -eq 'card') { 'statusbar' } else { 'card' }
  $script:allowHideToTray = $false
  Apply-WidgetStyle
  Save-DockPref
  Sync-AppDock
})
$mDock.Add_Click({
  $script:dockToApps = -not $script:dockToApps
  Save-DockPref
  if (-not $script:dockToApps) {
    $script:allowHideToTray = $false
    if ($script:widgetStyle -eq 'tray') { $script:widgetStyle = 'statusbar'; Apply-WidgetStyle }
    Set-DefaultPosition
    $window.Show()
  }
  Sync-AppDock
})
$mCorner.Add_Click({
  $order = @('BottomRight', 'BottomLeft', 'TopRight')
  $idx = [Array]::IndexOf($order, $script:dockCorner)
  $script:dockCorner = $order[($idx + 1) % $order.Count]
  Save-DockPref
  Sync-AppDock
})
$mToggle.Add_Click({ Invoke-ToggleProtection })
$mAction.Add_Click({ Invoke-ToggleAction })
$mEnv.Add_Click({ Show-SettingsDialog -InitialTab 'env' })
$mRules.Add_Click({ Show-SettingsDialog -InitialTab 'rules' })
$mHelp.Add_Click({ Show-HelpDialog })
$mUpd.Add_Click({ Run-UpdateFlow })
$mReset.Add_Click({
  $script:allowHideToTray = $false
  if ($script:widgetStyle -eq 'tray') { $script:widgetStyle = 'statusbar'; Apply-WidgetStyle; Save-DockPref }
  Set-DefaultPosition
  Save-Position
  $window.Show()
  $window.WindowState = [System.Windows.WindowState]::Normal
  $window.Topmost = $true
})
$mExit.Add_Click({
  $script:trayIcon.Visible = $false
  $script:trayIcon.Dispose()
  $window.Close()
})
$script:trayIcon.ContextMenuStrip = $menu
$script:trayIcon.Add_MouseClick({
  if ($_.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
    if ($window.IsVisible) {
      $script:allowHideToTray = $true
      $window.Hide()
    } else {
      $script:allowHideToTray = $false
      if ($script:widgetStyle -eq 'tray') { $script:widgetStyle = 'statusbar'; Apply-WidgetStyle; Save-DockPref }
      $window.Show()
      $window.WindowState = [System.Windows.WindowState]::Normal
      $window.Topmost = $true
      $window.Activate() | Out-Null
    }
  }
})

# 터미널 자동 시작은 표시 상태를 보존한다. 직접 실행한 widget과 setup만 기존 창에 전달한다.
function Receive-WidgetRequest {
  if ([IO.File]::Exists($showRequest)) {
    [IO.File]::Delete($showRequest)
    if (-not $window.IsVisible) { $mShow.PerformClick() }
  }
  if ([IO.File]::Exists($setupRequest)) {
    [IO.File]::Delete($setupRequest)
    Show-SettingsDialog -InitialTab 'env'
  }
}

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(2)
$timer.Add_Tick({
  Render-State
  Sync-DockPrefIfChanged
  Receive-WidgetRequest
})
$timer.Start()

# Herdr / Orca / Paseo / Claude / Codex / 터미널 창 이동·전환을 부드럽게 따라가는 도킹 타이머 (120ms)
$dockTimer = New-Object System.Windows.Threading.DispatcherTimer
$dockTimer.Interval = [TimeSpan]::FromMilliseconds(120)
$dockTimer.Add_Tick({ Sync-AppDock })
$dockTimer.Start()

# 3시간마다 GitHub 릴리스 자동 업데이트 확인 (시작 후 10초 뒤 1회)
$updateTimer = New-Object System.Windows.Threading.DispatcherTimer
$updateTimer.Interval = [TimeSpan]::FromSeconds(10)
$updateTimer.Add_Tick({
  $updateTimer.Interval = [TimeSpan]::FromHours(3)
  Check-UpdateAsync | Out-Null
})
$updateTimer.Start()

Render-State
$window.Add_Loaded({
  Sync-AppDock
  if ($OpenSetup) {
    $window.Dispatcher.BeginInvoke([Action]{ Show-SettingsDialog -InitialTab 'env' }) | Out-Null
  }
})
$window.Add_Closed({
  $timer.Stop()
  $dockTimer.Stop()
  $updateTimer.Stop()
  if ($script:trayIcon) {
    $script:trayIcon.Visible = $false
    $script:trayIcon.Dispose()
  }
  Remove-Item -LiteralPath $widgetPidFile -Force -ErrorAction SilentlyContinue
  [System.Windows.Threading.Dispatcher]::CurrentDispatcher.InvokeShutdown()
})

if ($script:widgetStyle -eq 'tray' -and -not $OpenSetup) {
  $script:allowHideToTray = $true
  $window.Show()
  $window.Hide()
} else {
  $window.Show()
  Sync-AppDock
}
try { [System.Windows.Threading.Dispatcher]::Run() } finally { $widgetLock.Dispose() }
