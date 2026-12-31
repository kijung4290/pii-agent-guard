// 화면 옆 플로팅 토글 위젯 실행기 (Windows WPF + 시스템 트레이, SEA 단일 exe 호환)
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { PACKAGE_ROOT, getPaths } from './paths.mjs';
import { getSelfInvoke, readAssetText } from './runtime.mjs';

// 위젯이 살아 있는 동안 Windows가 독점 잠금을 유지한다. 강제 종료 뒤 남은 파일은 열 수 있다.
export function isWidgetRunning(dataDir) {
  try {
    fs.closeSync(fs.openSync(path.join(dataDir, 'widget.lock'), 'r'));
    return false;
  } catch (err) {
    if (err.code === 'EBUSY') return true;
    if (err.code === 'ENOENT') return false;
    throw err;
  }
}

// PowerShell이 잠금을 잡기 전 여러 터미널이 동시에 도착해도 한 곳만 실행을 준비한다.
function reserveStartup(file) {
  try {
    const stat = fs.statSync(file, { throwIfNoEntry: false });
    if (stat) {
      if (Date.now() - stat.mtimeMs < 15000) return false;
      fs.unlinkSync(file);
    }
    fs.closeSync(fs.openSync(file, 'wx'));
    return true;
  } catch (err) {
    if (err.code === 'EEXIST' || err.code === 'ENOENT') return false;
    throw err;
  }
}

export function launchWidget({ openSetup = false, automatic = false } = {}) {
  if (process.platform !== 'win32') {
    throw new Error('플로팅 토글 위젯은 현재 Windows에서만 지원됩니다.');
  }
  const paths = getPaths();
  fs.mkdirSync(paths.shimsDir, { recursive: true });

  const asciiWidget = path.join(paths.shimsDir, 'pii-guard-widget.ps1');
  const starting = path.join(paths.dataDir, 'widget.start');
  const reuse = () => {
    if (!automatic) {
      fs.writeFileSync(path.join(paths.dataDir, openSetup ? 'widget.setup' : 'widget.show'), '');
    }
    return { launched: false, script: asciiWidget, openSetup };
  };
  if (isWidgetRunning(paths.dataDir) || !reserveStartup(starting)) return reuse();
  try {
    // 실행 예약 직전에 먼저 출발한 위젯이 초기화를 마쳤을 수도 있다.
    if (isWidgetRunning(paths.dataDir)) {
      fs.rmSync(starting, { force: true });
      return reuse();
    }
    return startWidget(paths, asciiWidget, openSetup);
  } catch (err) {
    fs.rmSync(starting, { force: true });
    throw err;
  }
}

function startWidget(paths, asciiWidget, openSetup) {
  // Windows PowerShell 5.1 UTF-8 한글 호환을 위해 BOM을 붙여 ASCII 경로로 동기화
  const srcWidget = path.join(PACKAGE_ROOT, 'src', 'widget.ps1');
  const content = readAssetText('widget.ps1', srcWidget).replace(/^\uFEFF/, '');
  fs.writeFileSync(asciiWidget, `\uFEFF${content}`, 'utf8');

  const invoke = getSelfInvoke(paths, PACKAGE_ROOT);
  const entryArg = invoke.prefixArgs[0] || '';
  const extraFlag = openSetup ? ' -OpenSetup' : '';

  const args = `-NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File "${asciiWidget}" -CliBin "${invoke.bin}" -EntryPath "${entryArg}" -DataDir "${paths.dataDir}"${extraFlag}`;
  // WMI는 호출한 터미널과 독립적으로 실행한다. 별도 데이터 폴더를 지정한 경우에는
  // 호출한 쪽의 환경 변수를 물려받아야 하므로 Start-Process를 사용한다.
  const start = `Start-Process -FilePath powershell.exe -ArgumentList $widgetArgs -WindowStyle Hidden`;
  const psCmd = `
    $ErrorActionPreference = 'Stop'
    $widgetArgs = '${args.replace(/'/g, "''")}'
    if ($env:PII_GUARD_HOME) { ${start}; exit 0 }
    try {
      $si = New-CimInstance -ClassName Win32_ProcessStartup -Property @{ ShowWindow = [uint16]0 } -ClientOnly
      $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe $widgetArgs"; ProcessStartupInformation = $si }
      if ($r.ReturnValue -eq 0) { exit 0 }
    } catch {}
    ${start}
  `;
  execFileSync('powershell.exe', ['-NoProfile', '-Command', psCmd], { stdio: 'ignore', timeout: 8000, windowsHide: true });
  return { launched: true, script: asciiWidget, openSetup };
}
