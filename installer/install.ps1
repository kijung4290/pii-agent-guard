# PII Agent Guard Windows 원클릭 설치기
# 이 파일에는 BOM을 넣지 않는다. irm | iex 로 실행하면 BOM이 첫 글자로 남아 구문 오류가 난다.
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

# iex는 현재 창에서 바로 실행되므로, 아래 설정이 사용자의 PowerShell 창에 남지 않게 별도 범위에서 실행한다.
& {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host '[PII Agent Guard] 최신 GitHub 릴리스를 확인하는 중...' -ForegroundColor Cyan
# GitHub API는 같은 인터넷 주소에서 1시간에 60번까지만 조회할 수 있어, 최신 릴리스 페이지의 이동 주소로 버전을 확인한다.
$latest = (Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest" -UseBasicParsing).BaseResponse
$latestUri = if ($latest.ResponseUri) { $latest.ResponseUri } else { $latest.RequestMessage.RequestUri }
$tag = $latestUri.Segments[-1]
if ($tag -notmatch '^v\d') { throw '최신 릴리스 버전을 확인하지 못했습니다.' }
$downloadUrl = "https://github.com/$Repo/releases/download/$tag"

$installDir = Join-Path $env:LOCALAPPDATA 'Programs\PII Agent Guard'
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
$tmpExe = Join-Path $env:TEMP ("pii-guard-" + [Guid]::NewGuid().ToString('N') + '.exe')
$tmpSum = "$tmpExe.sha256"

Write-Host "[PII Agent Guard] $tag 다운로드 중..." -ForegroundColor Cyan
try {
  Invoke-WebRequest -Uri "$downloadUrl/pii-guard.exe" -OutFile $tmpExe -UseBasicParsing
  # .Content는 이 파일을 바이트 배열로 돌려주므로 파일로 받아 읽는다.
  Invoke-WebRequest -Uri "$downloadUrl/SHA256SUMS.txt" -OutFile $tmpSum -UseBasicParsing
  $expected = $null
  foreach ($line in (Get-Content -LiteralPath $tmpSum)) {
    if ($line -match '^([a-fA-F0-9]{64})\s+\*?pii-guard\.exe$') { $expected = $Matches[1].ToLower() }
  }
  if (-not $expected) { throw 'SHA256SUMS.txt에서 pii-guard.exe 해시를 찾지 못했습니다.' }
  $actual = (Get-FileHash -LiteralPath $tmpExe -Algorithm SHA256).Hash.ToLower()
  if ($actual -ne $expected) { throw "SHA-256 검증 실패 (기대: $expected, 실제: $actual)" }
} catch {
  Remove-Item -LiteralPath $tmpExe -Force -ErrorAction SilentlyContinue
  throw
} finally {
  Remove-Item -LiteralPath $tmpSum -Force -ErrorAction SilentlyContinue
}
Write-Host '[PII Agent Guard] SHA-256 무결성 검증 통과' -ForegroundColor Green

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
}
