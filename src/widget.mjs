// 화면 옆 플로팅 토글 위젯 실행기 (Windows WPF + 시스템 트레이, SEA 단일 exe 호환)
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { PACKAGE_ROOT, getPaths } from './paths.mjs';
import { getSelfInvoke, readAssetText } from './runtime.mjs';

export function launchWidget({ openSetup = false } = {}) {
  if (process.platform !== 'win32') {
    throw new Error('플로팅 토글 위젯은 현재 Windows에서만 지원됩니다.');
  }
  const paths = getPaths();
  fs.mkdirSync(paths.shimsDir, { recursive: true });

  // Windows PowerShell 5.1 UTF-8 한글 호환을 위해 BOM을 붙여 ASCII 경로로 동기화
  const srcWidget = path.join(PACKAGE_ROOT, 'src', 'widget.ps1');
  const asciiWidget = path.join(paths.shimsDir, 'pii-guard-widget.ps1');
  const content = readAssetText('widget.ps1', srcWidget).replace(/^\uFEFF/, '');
  fs.writeFileSync(asciiWidget, `\uFEFF${content}`, 'utf8');

  const invoke = getSelfInvoke(paths, PACKAGE_ROOT);
  const entryArg = invoke.prefixArgs[0] || '';
  const extraFlag = openSetup ? ' -OpenSetup' : '';

  const cmdLine = `powershell.exe -NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File "${asciiWidget}" -CliBin "${invoke.bin}" -EntryPath "${entryArg}" -DataDir "${paths.dataDir}"${extraFlag}`;

  try {
    const psCmd = `$si = New-CimInstance -ClassName Win32_ProcessStartup -Property @{ ShowWindow = [uint16]0 } -ClientOnly; Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = '${cmdLine.replace(/'/g, "''")}'; ProcessStartupInformation = $si } | Out-Null`;
    execFileSync('powershell', ['-NoProfile', '-Command', psCmd], { stdio: 'ignore', timeout: 8000 });
  } catch {
    const spawnArgs = [
      '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass',
      '-File', asciiWidget,
      '-CliBin', invoke.bin,
      '-EntryPath', entryArg,
      '-DataDir', paths.dataDir,
    ];
    if (openSetup) spawnArgs.push('-OpenSetup');
    const child = spawn('powershell.exe', spawnArgs, { detached: true, stdio: 'ignore', windowsHide: true });
    child.unref();
  }
  return { launched: true, script: asciiWidget, openSetup };
}
