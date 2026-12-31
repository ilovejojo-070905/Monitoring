<#
InfraSight 에이전트 제거 스크립트 (Windows)
============================================
이 PC에서 돌아가는 InfraSight 에이전트를 깨끗하게 제거한다:
  - 실행 중인 InfraSightAgent.exe / 상태 아이콘(InfraSightTray.exe) 종료
  - 예약 작업 'InfraSight Agent', 'InfraSight Agent Tray' 삭제
  - 로그온 자동 시작 등록 해제 (시작프로그램 폴더의 .vbs/레거시 .bat)
  - 설치 폴더 삭제 (%LOCALAPPDATA%\InfraSightAgent -- 복사된 실행 파일 +
    설정 파일, agent.py의 relocate_and_relaunch_if_needed/config_path가
    쓰는 바로 그 폴더)

에이전트를 설치한 Windows 계정으로 로그인해서 실행해야 한다(설치 위치가 그
계정의 %LOCALAPPDATA%). '로그인 없이 실행' 예약 작업으로 설치된 경우에는
그 작업을 지울 때만 관리자 권한(UAC)을 요청한다.

종료 코드: 0 = 깨끗이 제거됨(또는 설치된 것이 없음), 1 = 오류, 2 = 남은 항목 있음

사용법:
    powershell -ExecutionPolicy Bypass -File uninstall-agent.ps1
    powershell -ExecutionPolicy Bypass -File uninstall-agent.ps1 -Force   # 확인 없이 바로 삭제
#>
param(
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$exitCode = 0

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "    $msg" -ForegroundColor Yellow }

try {

Write-Host '============================================================' -ForegroundColor Cyan
Write-Host ' InfraSight 에이전트 제거' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan

$installDir = Join-Path $env:LOCALAPPDATA 'InfraSightAgent'
$startupDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'

if (-not $Force) {
    Write-Host ''
    Write-Host '    이 PC에서 InfraSight 에이전트를 제거합니다:' -ForegroundColor Yellow
    Write-Host '      - 실행 중인 에이전트와 상태 아이콘 종료, 예약 작업 삭제 (관리자 권한 창이 뜨면 "예")' -ForegroundColor Yellow
    Write-Host '      - 로그온 자동 시작 등록 해제 (+ 바탕화면 "InfraSight 네트워크 점검" 바로가기 삭제)' -ForegroundColor Yellow
    Write-Host "      - 설치 폴더 삭제: $installDir" -ForegroundColor Yellow
    Write-Host ''
    $confirm = Read-Host '계속하려면 정확히 "삭제"를 입력하세요 (다른 입력은 모두 취소)'
    if ($confirm -ne '삭제') {
        Write-Warn2 '취소되었습니다.'
        Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
        try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }
        exit 0
    }
}

Write-Step '[1/3] 실행 중인 프로세스와 예약 작업 정리'
# 작업을 먼저 지운다 -- 남아 있으면 1분 안에 에이전트가 다시 뜬다.
# 이름은 정확히 일치해야 한다: InfraSight 서버 PC의 'InfraSight Server Tray'
# (InfraSightServerTray.exe)와 'InfraSight Supervisor'는 에이전트가 아니므로 건드리지 않는다.
$taskNames = @('InfraSight Agent', 'InfraSight Agent Tray')      # 에이전트, 상태 아이콘(1.7.0~)
$procNames = @('InfraSightAgent', 'InfraSightTray')
function Get-LeftTasks { @($taskNames | Where-Object { Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue }) }
function Get-LeftProcs { @(Get-Process -Name $procNames -ErrorAction SilentlyContinue) }

$foundTasks = Get-LeftTasks
$foundProcs = Get-LeftProcs
foreach ($t in $foundTasks) {
    try { Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue } catch {}
    try { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction Stop } catch {}
}
Get-LeftProcs | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1
# '로그인 없이 실행' 작업과 그 작업으로 뜬 에이전트(다른 로그온 세션)는 일반 권한으로
# 못 지운다 -- 남은 것이 있을 때만 관리자 권한(UAC)을 한 번 요청한다.
if ((Get-LeftTasks).Count -or (Get-LeftProcs).Count) {
    Write-Warn2 '남은 예약 작업/프로세스를 지우기 위해 관리자 권한을 요청합니다 (UAC 창에서 "예")...'
    $cmd = "foreach (`$t in 'InfraSight Agent','InfraSight Agent Tray') { " +
           "Stop-ScheduledTask -TaskName `$t -ErrorAction SilentlyContinue; " +
           "Unregister-ScheduledTask -TaskName `$t -Confirm:`$false -ErrorAction SilentlyContinue }; " +
           "Get-Process InfraSightAgent,InfraSightTray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue"
    try {
        Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList @('-NoProfile', '-Command', $cmd)
    } catch {
        Write-Warn2 "관리자 권한을 받지 못했습니다: $_"
    }
    Start-Sleep -Seconds 1
}
if (-not ($foundTasks.Count -or $foundProcs.Count)) {
    Write-Ok '실행 중인 에이전트와 예약 작업이 없습니다.'
} elseif (-not ((Get-LeftTasks).Count -or (Get-LeftProcs).Count)) {
    Write-Ok "정리됨 (프로세스 $($foundProcs.Count)개, 예약 작업 $($foundTasks.Count)개)"
}

Write-Step '[2/3] 로그온 자동 시작 해제'
$removed = $false
foreach ($name in @('InfraSightAgent.vbs', 'InfraSightAgent.bat')) {
    $p = Join-Path $startupDir $name
    if (Test-Path $p) {
        Remove-Item $p -Force -ErrorAction SilentlyContinue
        $removed = $true
    }
}
if ($removed) { Write-Ok '자동 시작 등록 해제됨' } else { Write-Ok '등록된 자동 시작이 없습니다.' }
# PC 에이전트가 만든 바탕화면 "InfraSight 네트워크 점검" 바로가기도 지운다(사용자 요청
# 2026-12-10 -- 예전엔 agent.exe --uninstall만 지우고 이 제거 프로그램은 남겼음).
# 바탕화면이 OneDrive 등으로 옮겨진 경우도 있어 실제 바탕화면 경로를 Windows에 묻는다.
$shortcut = Join-Path ([Environment]::GetFolderPath('Desktop')) 'InfraSight 네트워크 점검.lnk'
if (Test-Path $shortcut) {
    Remove-Item $shortcut -Force -ErrorAction SilentlyContinue
    Write-Ok '바탕화면 "InfraSight 네트워크 점검" 바로가기 삭제됨'
}

Write-Step '[3/3] 설치 폴더 삭제'
# 랜섬웨어 의심 감지(1.11.0)용 미끼 파일: 에이전트가 만든 그대로인 것만 지운다(내용이 다르면 남긴다).
$decoyHash = '2DAB4935869C5B0CB5D40807CD24C703A24A8417476DA5A32C748EC3CC1A4B07'
$decoyDirs = @([Environment]::GetFolderPath('MyDocuments'), [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('MyPictures'))
$dl = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -ErrorAction SilentlyContinue).'{374DE290-123F-4565-9164-39C4925E467B}'
$decoyDirs += $(if ($dl) { [Environment]::ExpandEnvironmentVariables($dl) } else { Join-Path $env:USERPROFILE 'Downloads' })
$decoys = 0
foreach ($d in ($decoyDirs | Where-Object { $_ } | Select-Object -Unique)) {
    foreach ($n in @('!InfraSight-보안확인.doc', 'zz-InfraSight-보안확인.doc')) {
        $f = Join-Path $d $n
        if ((Test-Path -LiteralPath $f) -and (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash -eq $decoyHash) {
            Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
            $decoys++
        }
    }
}
if ($decoys) { Write-Ok "보안 확인용 숨김 파일 $($decoys)개 삭제됨" }

$hadDir = Test-Path $installDir
if ($hadDir) {
    # 방금 끈 프로그램의 파일 잠금이 풀리는 데 잠깐 걸릴 수 있어 몇 번 다시 시도한다.
    for ($i = 0; $i -lt 5 -and (Test-Path $installDir); $i++) {
        if ($i) { Start-Sleep -Seconds 1 }
        Remove-Item $installDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path $installDir)) { Write-Ok "삭제 완료: $installDir" }
} else {
    Write-Ok '설치 폴더가 이미 없습니다.'
}

# 정말 다 지워졌는지 마지막에 확인한다 -- 남았는데 "완료"라고 하지 않기 위해.
$left = @()
foreach ($t in (Get-LeftTasks)) { $left += "예약 작업 '$t' (작업 스케줄러에서 삭제)" }
foreach ($q in (Get-LeftProcs)) { $left += "실행 중인 프로그램 $($q.Name).exe (PID $($q.Id))" }
foreach ($name in @('InfraSightAgent.vbs', 'InfraSightAgent.bat')) {
    if (Test-Path (Join-Path $startupDir $name)) { $left += "자동 시작 파일 $(Join-Path $startupDir $name)" }
}
if (Test-Path $shortcut) { $left += "바탕화면 바로가기 $shortcut" }
if (Test-Path $installDir) { $left += "설치 폴더 $installDir" }

if ($left.Count) {
    $exitCode = 2
    Write-Host "`n============================================================" -ForegroundColor Red
    Write-Host ' 제거가 끝나지 않았습니다. 남은 항목:' -ForegroundColor Red
    foreach ($x in $left) { Write-Host "   - $x" -ForegroundColor Red }
    Write-Host ' 설치 폴더를 열어 둔 창이 있으면 닫고 다시 실행해주세요. 관리자 권한 창(UAC)이 뜨면 "예"를 눌러주세요.' -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
} elseif (-not ($hadDir -or $foundTasks.Count -or $foundProcs.Count -or $removed)) {
    Write-Warn2 "이 Windows 계정($env:USERNAME)에는 설치된 에이전트가 없습니다."
    Write-Warn2 '다른 계정으로 설치했다면 그 계정으로 로그인해서 실행해주세요.'
} else {
    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host ' 에이전트 제거가 완료되었습니다.' -ForegroundColor Green
    Write-Host '============================================================' -ForegroundColor Green
}
Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }

} catch {
    $exitCode = 1
    Write-Host "`n============================================================" -ForegroundColor Red
    Write-Host ' 제거 중 오류가 발생했습니다' -ForegroundColor Red
    Write-Host " $_" -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
    Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
    try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }
}
exit $exitCode
