param(
  [Parameter(Mandatory=$true)][string]$CliBin,
  [string]$EntryPath = '',
  [Parameter(Mandatory=$true)][string]$DataDir
)

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# Win32 API: Herdr / VS Code / Orca / Paseo / 터미널 창 안쪽 모서리에 자동 도킹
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

  [DllImport("user32.dll")]
  public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

  [DllImport("user32.dll")]
  public static extern bool IsIconic(IntPtr hWnd);

  [DllImport("user32.dll")]
  public static extern bool IsWindowVisible(IntPtr hWnd);

  [DllImport("user32.dll")]
  public static extern uint GetDpiForWindow(IntPtr hWnd);
}
"@

# 단일 인스턴스 보장 (PID 파일 + 프로세스 정리)
$widgetPidFile = Join-Path $DataDir 'widget.pid'
if (Test-Path $widgetPidFile) {
  try {
    $oldPid = [int](Get-Content $widgetPidFile -Raw).Trim()
    if ($oldPid -and $oldPid -ne $PID) {
      $oldProc = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
      if ($oldProc) { Stop-Process -Id $oldPid -Force -ErrorAction SilentlyContinue }
    }
  } catch {}
}
Set-Content -Path $widgetPidFile -Value $PID -Encoding ASCII

$policyFile  = Join-Path $DataDir 'policy.json'
$runtimeFile = Join-Path $DataDir 'runtime.json'
$posFile     = Join-Path $DataDir 'widget-pos.json'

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
  $p.WaitForExit(20000) | Out-Null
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
        Title="PII 필터 위젯"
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
  </Window.Resources>

  <Border x:Name="CardBorder"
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
      <!-- 드래그 핸들 -->
      <StackPanel x:Name="DragHandle" Orientation="Horizontal" VerticalAlignment="Center" Cursor="SizeAll" Margin="0,0,8,0" ToolTip="끌어서 원하는 위치로 이동">
        <Ellipse x:Name="StatusDot" Width="9" Height="9" Fill="#FF10B981" VerticalAlignment="Center" Margin="0,0,6,0"/>
        <TextBlock Text="PII 필터" Foreground="#FFF9FAFB" FontFamily="Malgun Gothic" FontSize="12" FontWeight="Bold" VerticalAlignment="Center"/>
      </StackPanel>

      <!-- 진짜 슬라이드 토글 스위치 (누가 봐도 토글 버튼) -->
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

      <!-- 접기/펼치기 대상 세부 컨트롤 영역 -->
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
                ToolTip="꼭 막을 말 · 예외 단어 · 이미지 차단 · 업데이트 설정"/>

        <Button x:Name="HelpBtn" Style="{StaticResource ChipBtn}" Content="?" Width="26" Padding="0" Margin="0,0,4,0"
                Foreground="#FFD1D5DB" Background="#FF374151" FontWeight="Bold"
                ToolTip="사용방법 도움말 보기"/>
      </StackPanel>

      <!-- 작게 접기 / 펼치기 버튼 (사라지지 않고 미니 토글 바로 접힘) -->
      <Button x:Name="CollapseBtn" Style="{StaticResource ChipBtn}" Content="◀" Width="24" Padding="0"
              Foreground="#FF9CA3AF" Background="Transparent"
              ToolTip="작게 접기 / 펼치기 (화면에서 사라지지 않음)"/>
    </StackPanel>
  </Border>
</Window>
"@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [Windows.Markup.XamlReader]::Load($reader)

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
$script:dockCorner = 'BottomRight' # BottomRight | TopRight
$script:lastTargetHwnd = [IntPtr]::Zero
$script:dockProcesses = @('herdr-app','herdr','code','code - insiders','orca','paseo','antigravity','antigravity-ide','claude','codex','cursor','windowsterminal','wt','powershell','pwsh')

$dockPrefFile = Join-Path $DataDir 'widget-dock.json'
if (Test-Path $dockPrefFile) {
  try {
    $dp = Get-Content -Path $dockPrefFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -ne $dp.dockToApps) { $script:dockToApps = [bool]$dp.dockToApps }
    if ($dp.dockCorner) { $script:dockCorner = [string]$dp.dockCorner }
  } catch {}
}

function Save-DockPref {
  try {
    @{ dockToApps = $script:dockToApps; dockCorner = $script:dockCorner } | ConvertTo-Json | Set-Content -Path $dockPrefFile -Encoding UTF8
  } catch {}
}

function Sync-AppDock {
  if ($script:allowHideToTray) { return }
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
  # 위젯 자체(또는 설정/기록 팝업)가 포커스일 때는 현재 도킹 상태 유지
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
    if (-not ($script:dockProcesses -contains $procName)) {
      # 바탕화면이나 일반 앱(크롬·탐색기 등)일 때는 위젯을 숨김 (바탕화면에 둥둥 안 떠 있음)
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
  if (-not [PiiWin32]::GetWindowRect($fg, [ref]$rect)) { return }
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

  $ww = if ($window.ActualWidth -gt 40) { $window.ActualWidth } else { 490 }
  $wh = if ($window.ActualHeight -gt 20) { $window.ActualHeight } else { 52 }

  if ($script:dockCorner -eq 'TopRight') {
    $targetLeft = [Math]::Max($leftDip + 12, $rightDip - $ww - 150)
    $targetTop  = $topDip + 36
  } else {
    $targetLeft = [Math]::Max($leftDip + 12, $rightDip - $ww - 18)
    $targetTop  = [Math]::Max($topDip + 40, $bottomDip - $wh - 32)
  }

  if (-not $window.IsVisible) {
    $window.Show()
  }
  if ($window.WindowState -eq [System.Windows.WindowState]::Minimized) {
    $window.WindowState = [System.Windows.WindowState]::Normal
  }
  if ([Math]::Abs($window.Left - $targetLeft) -gt 2 -or [Math]::Abs($window.Top - $targetTop) -gt 2) {
    $window.Left = $targetLeft
    $window.Top  = $targetTop
  }
  # Electron/Tauri 앱(Herdr·VS Code)이 포커스를 잡을 때 가리지 않도록 Topmost 유지
  if (-not $window.Topmost) { $window.Topmost = $true }
}

function Set-DefaultPosition {
  $wa = [System.Windows.SystemParameters]::WorkArea
  $window.Left = [Math]::Max(10, $wa.Right - 460)
  $window.Top  = [Math]::Max(10, $wa.Bottom - 66)
}

if (Test-Path $posFile) {
  try {
    $pos = Get-Content -Path $posFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $wa = [System.Windows.SystemParameters]::WorkArea
    if ($pos.left -ge 0 -and $pos.left -lt ($wa.Right - 100) -and $pos.top -ge 0 -and $pos.top -lt ($wa.Bottom - 36)) {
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

# Win+D(바탕화면 보기)나 외부 최소화로 창이 없어지는 현상 자동 방어
$window.Add_StateChanged({
  if (-not $script:allowHideToTray -and $window.WindowState -eq [System.Windows.WindowState]::Minimized) {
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

  # 최소화 방어 보강
  if (-not $script:allowHideToTray) {
    if ($window.WindowState -eq [System.Windows.WindowState]::Minimized) {
      $window.WindowState = [System.Windows.WindowState]::Normal
    }
    if ($window.IsVisible -and -not $window.Topmost) {
      $window.Topmost = $true
    }
  }

  if ($st.enabled -and $st.running) {
    $cardBorder.BorderBrush      = Convert-Brush '#FF10B981'
    $statusDot.Fill              = Convert-Brush '#FF10B981'
    $toggleTrack.Background      = Convert-Brush '#FF059669'
    $toggleLabel.Text            = 'ON'
    $toggleLabel.HorizontalAlignment = 'Left'
    $toggleLabel.Margin          = '9,0,0,0'
    $toggleKnob.HorizontalAlignment = 'Right'
  } elseif ($st.enabled -and -not $st.running) {
    $cardBorder.BorderBrush      = Convert-Brush '#FFF59E0B'
    $statusDot.Fill              = Convert-Brush '#FFF59E0B'
    $toggleTrack.Background      = Convert-Brush '#FFD97706'
    $toggleLabel.Text            = '잠금'
    $toggleLabel.HorizontalAlignment = 'Left'
    $toggleLabel.Margin          = '7,0,0,0'
    $toggleKnob.HorizontalAlignment = 'Right'
  } else {
    $cardBorder.BorderBrush      = Convert-Brush '#FF6B7280'
    $statusDot.Fill              = Convert-Brush '#FF9CA3AF'
    $toggleTrack.Background      = Convert-Brush '#FF4B5563'
    $toggleLabel.Text            = 'OFF'
    $toggleLabel.HorizontalAlignment = 'Right'
    $toggleLabel.Margin          = '0,0,7,0'
    $toggleKnob.HorizontalAlignment = 'Left'
  }

  if ($st.action -eq 'mask') {
    $actionBtn.Content    = '가림전송'
    $actionBtn.Background = Convert-Brush '#FF1D4ED8'
    $actionBtn.Foreground = Convert-Brush '#FFEFF6FF'
  } else {
    $actionBtn.Content    = '전송차단'
    $actionBtn.Background = Convert-Brush '#FF991B1B'
    $actionBtn.Foreground = Convert-Brush '#FFFEF2F2'
  }

  $modeLabels = @{ 'welfare' = '사회복지'; 'strict' = '엄격'; 'normal' = '일반' }
  $modeBtn.Content = if ($modeLabels.ContainsKey($st.mode)) { $modeLabels[$st.mode] } else { $st.mode }
  $recentBtn.Content = "기록 $($st.recentCount)"

  if ($script:trayIcon) {
    $statusText = if ($st.enabled) { if ($st.action -eq 'mask') { '켜짐 · 가림전송' } else { '켜짐 · 전송차단' } } else { '꺼짐(일시중지)' }
    $script:trayIcon.Text = "PII Agent Guard ($statusText)"
  }
}

# 슬라이드 토글 스위치 클릭
$toggleTrack.Add_MouseLeftButtonDown({
  $_.Handled = $true
  if ($script:currentState.enabled -and $script:currentState.running) {
    Invoke-GuardCli @('off') | Out-Null
  } else {
    Invoke-GuardCli @('on') | Out-Null
  }
  Render-State
})

$actionBtn.Add_Click({
  $next = if ($script:currentState.action -eq 'mask') { 'block' } else { 'mask' }
  Invoke-GuardCli @('policy', 'action', $next) | Out-Null
  Render-State
})

$modeBtn.Add_Click({
  $order = @('welfare', 'strict', 'normal')
  $idx = [Array]::IndexOf($order, $script:currentState.mode)
  $next = $order[($idx + 1) % $order.Count]
  Invoke-GuardCli @('policy', 'mode', $next) | Out-Null
  Render-State
})

# 접기/펼치기 (사라지지 않고 [PII 필터 + ON/OFF 스위치] 미니 캡슐만 남김)
$collapseBtn.Add_Click({
  $script:collapsed = -not $script:collapsed
  if ($script:collapsed) {
    $extraPanel.Visibility = 'Collapsed'
    $collapseBtn.Content = '▶'
    $collapseBtn.ToolTip = '펼치기'
  } else {
    $extraPanel.Visibility = 'Visible'
    $collapseBtn.Content = '◀'
    $collapseBtn.ToolTip = '작게 접기 (화면에서 사라지지 않음)'
  }
})

$recentBtn.Add_Click({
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
})

function Show-HelpDialog {
  $dlg = New-Object System.Windows.Window
  $dlg.Title = 'PII Agent Guard — 사용방법 도움말'
  $dlg.Width = 560
  $dlg.Height = 460
  $dlg.WindowStartupLocation = 'CenterScreen'
  $dlg.Topmost = $true
  $dlg.Background = Convert-Brush '#FF111827'

  $root = New-Object System.Windows.Controls.DockPanel
  $root.Margin = '14'

  $title = New-Object System.Windows.Controls.TextBlock
  $title.Text = 'PII Agent Guard 사용방법 (VS Code · Herdr · Orca · Paseo)'
  $title.Foreground = Convert-Brush '#FF34D399'
  $title.FontFamily = 'Malgun Gothic'
  $title.FontSize = 14
  $title.FontWeight = 'Bold'
  $title.Margin = '0,0,0,10'
  [System.Windows.Controls.DockPanel]::SetDock($title, 'Top')
  $root.Children.Add($title) | Out-Null

  $helpText = @"
1. 슬라이드 토글 위젯 사용법
  • [ON ●] / [● OFF] 스위치 : 클릭해서 즉시 보호 켜기 / 끄기 (에이전트 재시작 불필요)
  • 가림전송 / 전송차단      : [이름1]로 가려 보낼지, 아예 막을지 전환
  • 사회복지 / 엄격 / 일반   : 보호 강도 순환 전환
  • 기록 N                   : 최근 5분간 가림·차단 내역 확인 및 가린 문장 복사
  • ◀ / ▶                    : 작게 접기 / 펼치기 (최소화·Win+D에도 화면에서 안 사라짐)
  • PII 필터 (드래그)        : 원하는 위치로 끌어다 놓기 (위치 자동 저장)

2. 앱 안에 붙여서 쓰는 방법 (바탕화면 위젯 대신)
  • VS Code : 하단 상태 표시줄 오른쪽에 네이티브 버튼(🛡️ PII ON)이 자동 표시됩니다.
              클릭하면 ON/OFF·가림전송·모드·기록 메뉴가 바로 열립니다.
  • Herdr / Orca : 앱 안에 작은 터미널 패널 하나를 열어 'pii-guard bar'를 실행하면
                   앱 레이아웃 내부에 고정된 토글 바로 쓸 수 있습니다.
                   ([Space] ON/OFF, [A] 가림전송/차단, [M] 모드, [R] 기록, [H] 도움말)

3. 터미널 명령어
  • pii-guard off / on                 : 보호 끄기 / 켜기
  • pii-guard bar                      : Herdr·Orca·터미널 내장형 토글 바 실행
  • pii-guard widget                   : 바탕화면 플로팅 위젯 다시 열기
  • pii-guard recent                   : 최근 5분 가림·차단 문장 확인
  • pii-guard help                     : 전체 도움말 보기
  • pii-guard uninstall --remove-user-env : 완전 제거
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
        $updateBtn.Content = "v$($info.latestVersion) ↑"
        $updateBtn.Visibility = 'Visible'
      } else {
        $updateBtn.Visibility = 'Collapsed'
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

function Show-SettingsDialog {
  $dlg = New-Object System.Windows.Window
  $dlg.Title = 'PII Agent Guard — 설정'
  $dlg.Width = 480
  $dlg.Height = 470
  $dlg.WindowStartupLocation = 'CenterScreen'
  $dlg.Topmost = $true
  $dlg.Background = Convert-Brush '#FF111827'

  $sp = New-Object System.Windows.Controls.StackPanel
  $sp.Margin = '14'

  $polRaw = Invoke-GuardCli @('policy', 'show')
  $pol = if ($polRaw) { $polRaw | ConvertFrom-Json } else { $null }

  $hdr = New-Object System.Windows.Controls.TextBlock
  $hdr.Text = "PII Agent Guard 설정 (v$(if ($pol.version) { $pol.version } else { '0.2.0' }))"
  $hdr.Foreground = Convert-Brush '#FF34D399'
  $hdr.FontFamily = 'Malgun Gothic'
  $hdr.FontSize = 14
  $hdr.FontWeight = 'Bold'
  $hdr.Margin = '0,0,0,10'
  $sp.Children.Add($hdr) | Out-Null

  # 이미지 첨부 차단 체크박스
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

  # 꼭 막을 말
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

  # 검사하지 않을 말 (예외)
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

  # 업데이트 버튼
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

  $dlg.Content = $sp
  $dlg.ShowDialog() | Out-Null
}

$updateBtn.Add_Click({ Run-UpdateFlow })
$settingsBtn.Add_Click({ Show-SettingsDialog })
$helpBtn.Add_Click({ Show-HelpDialog })

# 시스템 트레이 아이콘
$script:trayIcon = New-Object System.Windows.Forms.NotifyIcon
$script:trayIcon.Icon = [System.Drawing.SystemIcons]::Shield
$script:trayIcon.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$mShow   = $menu.Items.Add('위젯 보이기 / 트레이로 숨기기')
$mDock   = $menu.Items.Add('표시 방식 전환: 앱 창 안 도킹 ↔ 항상 화면 고정')
$mCorner = $menu.Items.Add('도킹 위치 전환: 앱 오른쪽 아래 ↔ 앱 오른쪽 위')
$mToggle = $menu.Items.Add('보호 켜기 / 끄기')
$mAction = $menu.Items.Add('가림전송 / 전송차단 전환')
$mHelp   = $menu.Items.Add('사용방법 도움말')
$mSet    = $menu.Items.Add('설정 (꼭 막을 말 · 예외 · 업데이트)')
$mUpd    = $menu.Items.Add('지금 업데이트 확인')
$mReset  = $menu.Items.Add('위젯 위치 초기화 (오른쪽 아래)')
$menu.Items.Add('-') | Out-Null
$mExit   = $menu.Items.Add('위젯 종료 (백그라운드 보호 유지)')

$mShow.Add_Click({
  if ($window.IsVisible) {
    $script:allowHideToTray = $true
    $window.Hide()
  } else {
    $script:allowHideToTray = $false
    $window.Show()
    $window.WindowState = [System.Windows.WindowState]::Normal
    $window.Topmost = $true
    $window.Activate() | Out-Null
  }
})
$mDock.Add_Click({
  $script:dockToApps = -not $script:dockToApps
  Save-DockPref
  if (-not $script:dockToApps) {
    $script:allowHideToTray = $false
    Set-DefaultPosition
    $window.Show()
  }
  Sync-AppDock
})
$mCorner.Add_Click({
  $script:dockCorner = if ($script:dockCorner -eq 'BottomRight') { 'TopRight' } else { 'BottomRight' }
  Save-DockPref
  Sync-AppDock
})
$mToggle.Add_Click({
  if ($script:currentState.enabled) { Invoke-GuardCli @('off') | Out-Null } else { Invoke-GuardCli @('on') | Out-Null }
  Render-State
})
$mAction.Add_Click({
  $next = if ($script:currentState.action -eq 'mask') { 'block' } else { 'mask' }
  Invoke-GuardCli @('policy', 'action', $next) | Out-Null
  Render-State
})
$mHelp.Add_Click({ Show-HelpDialog })
$mSet.Add_Click({ Show-SettingsDialog })
$mUpd.Add_Click({ Run-UpdateFlow })
$mReset.Add_Click({
  $script:allowHideToTray = $false
  Set-DefaultPosition
  Save-Position
  $window.Show()
  $window.WindowState = [System.Windows.WindowState]::Normal
  $window.Topmost = $true
})
$script:isExiting = $false
$mExit.Add_Click({
  $script:isExiting = $true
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
      $window.Show()
      $window.WindowState = [System.Windows.WindowState]::Normal
      $window.Topmost = $true
      $window.Activate() | Out-Null
    }
  }
})

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(2)
$timer.Add_Tick({ Render-State })
$timer.Start()

# Herdr / VS Code / Orca / 터미널 창 이동·전환을 부드럽게 따라가는 도킹 타이머 (150ms)
$dockTimer = New-Object System.Windows.Threading.DispatcherTimer
$dockTimer.Interval = [TimeSpan]::FromMilliseconds(150)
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
$window.Add_Loaded({ Sync-AppDock })
$window.Add_Closed({
  $timer.Stop()
  $dockTimer.Stop()
  $updateTimer.Stop()
  if ($script:trayIcon) {
    $script:trayIcon.Visible = $false
    $script:trayIcon.Dispose()
  }
  Remove-Item -Path $widgetPidFile -Force -ErrorAction SilentlyContinue
  [System.Windows.Threading.Dispatcher]::CurrentDispatcher.InvokeShutdown()
})

# ShowDialog()는 Hide() 호출 시 즉시 종료되므로, 비모달 Show() + Dispatcher 루프 사용
$window.Show()
Sync-AppDock
[System.Windows.Threading.Dispatcher]::Run()
