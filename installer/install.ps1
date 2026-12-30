# PII Agent Guard Windows 원클릭 설치기
# 기본 설치 (현재 PC 환경 자동 감지):
#   irm https://raw.githubusercontent.com/kijung4290/pii-agent-guard/main/installer/install.ps1 | iex
#
# 맞춤 설치 예시 (설치 직후 환경 선택 창 열기 또는 옵션 지정):
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/kijung4290/pii-agent-guard/main/installer/install.ps1))) -Custom
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/kijung4290/pii-agent-guard/main/installer/install.ps1))) -Agents claude,antigravity -Ides vscode,antigravity -NoProxyEnv
param(
  [string]$Repo = 'kijung4290/pii-agent-guard',
  [ValidateSet('welfare','strict','normal')][string]$Mode = 'welfare',
  [ValidateSet('statusbar','card','tray')][string]$WidgetStyle = 'statusbar',
  [string]$Agents = '',
  [string]$Ides = '',
  [string]$DockApps = '',
  [switch]$NoPath,
  [switch]$NoProxyEnv,
  [switch]$NoShellProfile,
  [switch]$NoAutoStart,
  [switch]$Custom
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host '[PII Agent Guard] 최신 GitHub 릴리스를 확인하는 중...' -ForegroundColor Cyan
$apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
$release = Invoke-RestMethod -Uri $apiUrl -Headers @{ 'User-Agent' = 'pii-agent-guard-installer' }
$tag = $release.tag_name
$exeAsset = $release.assets | Where-Object { $_.name -eq 'pii-guard.exe' } | Select-Object -First 1
$sumAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1

if (-not $exeAsset) {
  throw "릴리스($tag)에서 pii-guard.exe 파일을 찾지 못했습니다."
}

$installDir = Join-Path $env:LOCALAPPDATA 'Programs\PII Agent Guard'
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
$tmpExe = Join-Path $env:TEMP ("pii-guard-" + [Guid]::NewGuid().ToString('N') + '.exe')

Write-Host "[PII Agent Guard] $tag 다운로드 중..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $exeAsset.browser_download_url -OutFile $tmpExe -UseBasicParsing

if ($sumAsset) {
  $sumText = (Invoke-WebRequest -Uri $sumAsset.browser_download_url -UseBasicParsing).Content
  $expected = $null
  foreach ($line in ($sumText -split "`r?`n")) {
    if ($line -match '^([a-fA-F0-9]{64})\s+\*?pii-guard\.exe$') { $expected = $Matches[1].ToLower() }
  }
  if (-not $expected) { throw 'SHA256SUMS.txt에서 pii-guard.exe 해시를 찾지 못했습니다.' }
  $actual = (Get-FileHash -Path $tmpExe -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $expected) {
    Remove-Item -Path $tmpExe -Force -ErrorAction SilentlyContinue
    throw "SHA-256 검증 실패 (기대: $expected, 실제: $actual)"
  }
  Write-Host '[PII Agent Guard] SHA-256 무결성 검증 통과' -ForegroundColor Green
}

$targetExe = Join-Path $installDir 'pii-guard.exe'
if (Test-Path $targetExe) {
  try { & $targetExe stop | Out-Null } catch {}
  $oldExe = "$targetExe.old"
  Remove-Item -Path $oldExe -Force -ErrorAction SilentlyContinue
  Move-Item -Path $targetExe -Destination $oldExe -Force
}
Move-Item -Path $tmpExe -Destination $targetExe -Force

Write-Host '[PII Agent Guard] 현재 PC 환경에 맞춰 초기 설정 적용 중...' -ForegroundColor Cyan
$initArgs = @('init', '--mode', $Mode, '--widget-style', $WidgetStyle, '--set-user-env')
if (-not $Agents -and -not $Ides -and -not $DockApps) {
  $initArgs += '--auto-detect'
}
if ($Agents)   { $initArgs += @('--agents', $Agents) }
if ($Ides)     { $initArgs += @('--ides', $Ides) }
if ($DockApps) { $initArgs += @('--dock-apps', $DockApps) }
if ($NoPath)         { $initArgs += '--no-path' }         else { $initArgs += '--add-path' }
if ($NoProxyEnv)     { $initArgs += '--no-proxy-env' }    else { $initArgs += '--proxy-env' }
if ($NoShellProfile) { $initArgs += '--no-shell-profile' } else { $initArgs += '--shell-profile' }
if ($NoAutoStart)    { $initArgs += '--no-autostart' }    else { $initArgs += '--autostart' }

& $targetExe @initArgs
& $targetExe ensure

if ($Custom) {
  Write-Host '[PII Agent Guard] 환경 맞춤 설정 창을 엽니다...' -ForegroundColor Cyan
  & $targetExe setup
}

Write-Host "`n[설치 완료] PII Agent Guard $tag 이(가) 설치되었습니다." -ForegroundColor Green
Write-Host '사용 환경·환경변수·하단 바 스타일을 직접 조정하려면: pii-guard setup' -ForegroundColor Cyan
Write-Host '이미 열려 있던 VS Code · Antigravity IDE · Herdr · Orca · 터미널을 한 번 재시작해 주세요.' -ForegroundColor Yellow
