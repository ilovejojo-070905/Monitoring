<#
InfraSight 제거 스크립트
========================
이 PC에 설치된 InfraSight를 깨끗하게 제거한다:
  - 실행 중인 프로세스(백엔드 + Caddy) 정상 종료
  - 자동 시작 작업(예약 작업) 해제
  - 방화벽 인바운드 규칙 제거 (install.ps1이 연 것과 동일한 4개)
  - 원격 접속(SSH/Telnet) Native Messaging Host 등록 해제 + 관련 파일 삭제
  - (확인 후) 설치 폴더 전체 삭제 -- 데이터베이스(등록 장비/알림 이력/계정)
    포함이라 되돌릴 수 없음. 기본적으로 지우기 전에 현재 DB/키와, backups\
    폴더(매일 자동 생성되는 과거 백업 이력)를 전부 바탕화면에 복사해둔다 --
    "운영 데이터"(현재 DB)와 "백업"(backups\ 이력)을 각각 별도 스위치로
    독립적으로 제어할 수 있다(아래 사용법 참고).

이 스크립트가 **건드리지 않는** 것 (다른 프로그램이 같이 쓸 수 있어서):
  - winget으로 설치된 Git / Python / Caddy / mkcert / PuTTY 자체
  - mkcert가 이 PC에 등록해둔 로컬 CA 신뢰 (다른 로컬 개발 인증서에도 쓰일 수 있음)
  - Chrome에 직접 "압축해제된 확장 프로그램"으로 로드해둔 확장 프로그램 자체
    (chrome://extensions에서 직접 제거해야 함 -- InfraSight 폴더 밖에 있어서
    이 스크립트가 어디 있는지 알 방법이 없음)

사용법:
    powershell -ExecutionPolicy Bypass -File uninstall.ps1
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -InstallDir "D:\InfraSight"
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -NoBackup            # 현재 DB/키 백업 생략
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -DeleteBackupHistory # backups\ 과거 이력도 보존하지 않고 같이 삭제
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -Force               # 확인 문구 입력 없이 바로 삭제 (주의)
#>
param(
    [string]$InstallDir,
    [switch]$NoBackup,
    # 신규(2026-10-17, "제거 과정에서 운영 데이터와 백업의 삭제 여부를
    # 명확하게 제어한다"): 이전엔 backups\ 폴더(scheduler.py가 매일 새벽
    # 만드는 자동 백업 이력)가 "운영 데이터"(현재 DB)와 분리해서 제어할
    # 방법이 전혀 없이, -NoBackup 여부와 무관하게 항상 설치 폴더 전체
    # 삭제에 묻혀 같이 사라졌다(어디에도 복사되지 않음) -- 이 스크립트
    # 자신의 예전 주석조차 "DB만 바탕화면에 백업한다"고 스스로 인정하고
    # 있었음. 기본값은 "보존"(현재 DB와 같은 안전한 기본값) -- 완전히
    # 지우려면 이 스위치를 명시적으로 켜야 한다.
    [switch]$DeleteBackupHistory,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "    $msg" -ForegroundColor Yellow }

# ---------------------------------------------------------------- elevation --
# install.ps1과 동일한 이유로 필요하다 -- 예약 작업 해제(Unregister-ScheduledTask)와
# 방화벽 규칙 제거는 관리자 권한이 있어야 한다. 실측 확인: 관리자 권한 없이
# 돌렸더니 Unregister-ScheduledTask가 "액세스가 거부되었습니다"로 조용히
# 실패했는데, 그 뒤에 무조건 찍히던 "해제했습니다" 메시지 때문에 실제로는
# 작업이 그대로 남아있는데도 성공한 것처럼 보였다 (이 메시지 자체도 아래에서
# 같이 고침).
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) {
    Write-Host "관리자 권한이 필요합니다 (예약 작업 해제 · 방화벽 규칙 제거). UAC 승인 창을 확인해주세요..." -ForegroundColor Yellow
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($InstallDir) { $argList += @('-InstallDir', $InstallDir) }
    if ($NoBackup)    { $argList += '-NoBackup' }
    if ($DeleteBackupHistory) { $argList += '-DeleteBackupHistory' }
    if ($Force)       { $argList += '-Force' }
    try {
        Start-Process powershell -Verb RunAs -ArgumentList $argList -Wait
    } catch {
        Write-Host "`n관리자 권한 승인이 취소되었거나 실패했습니다." -ForegroundColor Red
        Write-Host "이 파일을 다시 실행한 뒤, UAC 창에서 '예'를 눌러주세요." -ForegroundColor Yellow
        Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
        try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }
    }
    exit
}

try {

Write-Host '============================================================' -ForegroundColor Cyan
Write-Host ' InfraSight 제거' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan

# ------------------------------------------------------ [1] 설치 폴더 --
# 패치적용.ps1과 동일한 이유/방식: 기본 추정 경로가 틀리면(커스텀 경로에
# 설치한 경우가 흔함) 물어보기 전에 "InfraSight Supervisor" 예약 작업의
# WorkingDirectory에서 실제 설치 경로를 먼저 자동으로 찾아본다.
Write-Step '[1/7] 설치 폴더 확인'
function Find-InstallDirFromTask {
    try {
        $task = Get-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction SilentlyContinue
        if ($task -and $task.Actions -and $task.Actions[0].WorkingDirectory) {
            return $task.Actions[0].WorkingDirectory
        }
    } catch {}
    return $null
}

if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'InfraSight' }
if (-not (Test-Path (Join-Path $InstallDir 'server.py'))) {
    $fromTask = Find-InstallDirFromTask
    if ($fromTask -and (Test-Path (Join-Path $fromTask 'server.py'))) {
        $InstallDir = $fromTask
        Write-Ok "예약 작업에서 설치 경로를 자동으로 찾았습니다: $InstallDir"
    }
}
while (-not (Test-Path (Join-Path $InstallDir 'server.py'))) {
    Write-Warn2 "InfraSight 설치 폴더를 찾을 수 없습니다: $InstallDir"
    Write-Warn2 '(모르시면: 작업 스케줄러(taskschd.msc) 실행 -> "InfraSight Supervisor" 찾기 -> 속성 -> 동작 탭의 "시작 위치"가 설치 경로입니다)'
    $InstallDir = Read-Host 'InfraSight가 설치된 폴더 경로를 입력해주세요 (취소하려면 Ctrl+C)'
}
Write-Ok "설치 폴더: $InstallDir"

# ------------------------------------------------- [2] 자동 시작 해제 --
# 프로세스를 먼저 죽이고 예약 작업을 나중에 해제하면, 그 사이의 짧은 틈에
# 1분마다 살아있는지 재확인하는 감시(watchdog) 트리거가 끼어들어 방금 죽인
# 프로세스를 다시 띄워버릴 수 있다 -- 실측으로 겪은 문제: 이 순서 그대로
# 돌렸는데도 설치 폴더가 끝까지 안 지워졌고, 원인을 보니 삭제 직전에 새
# Caddy/백엔드 프로세스가 떠서 파일을 다시 잠그고 있었다. 예약 작업부터
# 먼저 없애서 그 창(window) 자체를 없앤다.
Write-Step '[2/7] 로그온 자동 시작 해제'
$unregScript = Join-Path $InstallDir 'ops\unregister-task.ps1'
if (Test-Path $unregScript) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $unregScript
} else {
    Write-Warn2 'ops\unregister-task.ps1을 찾을 수 없어 건너뜁니다.'
}

# --------------------------------------------------- [3] 프로세스 종료 --
# ops\stop.ps1을 찾으면 그걸로 정상 종료를 먼저 시도하지만(supervisor.log에
# "정상 종료"로 남게), 그 파일을 못 찾는 경우(설치 폴더가 이미 일부 손상된
# 경우 등)에도 정리 자체는 반드시 되어야 한다 -- stop.ps1 자신의 마지막
# 블록(이름/커맨드라인 기준 머신 전체 정리, 이 설치 소유 여부 무관)을 그대로
# 인라인해서 무조건 한 번 더 실행한다. 이렇게 해야 재설치(install.ps1의
# [1/10])가 시작될 때 포트를 쥔 프로세스가 하나도 없다고 확실히 보장된다.
Write-Step '[3/7] 실행 중인 프로세스 종료'
$stopScript = Join-Path $InstallDir 'ops\stop.ps1'
if (Test-Path $stopScript) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $stopScript
} else {
    Write-Warn2 'ops\stop.ps1을 찾을 수 없어 이 단계에서 직접 정리합니다.'
}
$staleBackend = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*server.py*' }
$staleCaddy = Get-Process caddy -ErrorAction SilentlyContinue
if ($staleBackend -or $staleCaddy) {
    $staleBackend | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    $staleCaddy | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}
Write-Ok '프로세스 정리 완료'

# ----------------------------------------------------- [4] 방화벽 규칙 --
Write-Step '[4/7] 방화벽 인바운드 규칙 제거'
$ruleNames = @(
    'InfraSight HTTPS (Caddy)',
    'InfraSight HTTP (agents)',
    'InfraSight NetFlow (UDP)',
    'InfraSight sFlow (UDP)',
    'InfraSight Syslog (UDP)'   # install.ps1이 만드는데 제거 목록에서 빠져 있었음
)
foreach ($name in $ruleNames) {
    if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) {
        try {
            Remove-NetFirewallRule -DisplayName $name -ErrorAction Stop
            Write-Ok "제거됨: $name"
        } catch {
            Write-Warn2 "제거 실패: $name ($_)"
        }
    }
}

# 설치 때 "Windows Defender 예외 등록"을 골랐다면(ops\defender-exclusion.ps1) 그 예외도 지운다 --
# 이 설치 폴더 아래 경로만 골라서 지우므로 사용자가 따로 넣은 다른 예외는 건드리지 않는다.
try {
    $mp = Get-MpPreference -ErrorAction Stop
    $prefix = $InstallDir.TrimEnd('\') + '\'
    $ours = @($mp.ExclusionPath | Where-Object { $_ -and $_.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) })
    if ($ours.Count) {
        Remove-MpPreference -ExclusionPath $ours -ErrorAction Stop
        Write-Ok "Windows Defender 예외 해제: $($ours -join ', ')"
    }
} catch {
    # Defender가 없거나(다른 백신) 정책으로 잠긴 PC -- 제거 자체는 계속
}

# --------------------------------------------- [5] 원격 접속 구성 해제 --
# ops\setup-remote-access.ps1이 만든 native-host\, extension\은 이제
# $InstallDir 바로 아래에 있어서(이전엔 %LOCALAPPDATA%\InfraSight라는 별도
# 고정 위치였음) 사실 [7]의 설치 폴더 전체 삭제에 같이 포함되지만, 레지스트리
# 키는 설치 폴더 밖(HKCU)에 있어서 그쪽만큼은 여기서 따로 지워야 한다.
Write-Step '[5/7] 원격 접속(SSH/Telnet) 구성 해제'
$regKeyPath = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.infrasight.remote'
if (Test-Path $regKeyPath) {
    # 버그 수정(2026-10-17, 실제 운영 서버 제거 테스트로 실측 발견): 단 1회
    # Remove-Item이 조용히 아무 효과 없이 끝난 사례가 있었음(같은 명령을
    # 바로 다시 실행하면 즉시 성공 -- 그 순간 다른 프로세스가 키 핸들을
    # 쥐고 있었을 가능성 추정). 짧게 한 번 더 재시도하면 이런 일시적
    # 상황에도 안전해진다.
    for ($i = 1; $i -le 3; $i++) {
        Remove-Item $regKeyPath -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path $regKeyPath)) { break }
        Start-Sleep -Milliseconds 300
    }
    if (-not (Test-Path $regKeyPath)) {
        Write-Ok 'Native Messaging Host 레지스트리 등록 해제됨'
    } else {
        Write-Warn2 '레지스트리 등록 해제에 실패했습니다.'
    }
}
foreach ($sub in @('native-host', 'extension')) {
    $p = Join-Path $InstallDir $sub
    if (Test-Path $p) {
        Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path $p)) {
            Write-Ok "삭제됨: $p"
        } else {
            Write-Warn2 "삭제 실패: $p"
        }
    }
}
Write-Warn2  'Chrome에 직접 로드해둔 확장 프로그램은 chrome://extensions에서 따로 제거해주세요 (이 스크립트가 어디 있는지 알 수 없음).'

# --------------------------------------------------------- [6] 백업 --
Write-Step '[6/7] 삭제 전 데이터 백업'
# infrasight.db 백업만으로는 부족하다 -- 장비 SSH/SNMP 접속 정보 같은
# credentials 테이블 값은 DB 안에 평문이 아니라, DB와는 별도 파일인
# .infrasight_credentials_key(Fernet 키)로 암호화되어 있다
# (secrets_crypto.py 자신의 주석: "DB 백업만 있고 이 키가 없으면 무용지물").
# 이 키 없이 DB만 복원하면 그 장비 자격증명들은 영구히 복호화할 수 없게
# 된다 -- 새로 설치하면서 새 키가 생성되기 전에 반드시 같이 챙겨야 한다.
# .infrasight_secret_key(Flask 세션 서명 키)는 잃어도 전체 재로그인 정도로
# 끝나는 문제라 치명적이진 않지만, 같이 백업해두면 재설치 후 세션 끊김 없이
# 넘어갈 수 있어 같이 챙긴다.
$backupTargets = @(
    (Join-Path $InstallDir 'infrasight.db'),
    (Join-Path $InstallDir '.infrasight_credentials_key'),
    (Join-Path $InstallDir '.infrasight_secret_key')
)
# 버그 수정(2026-10-17, "운영 데이터와 백업의 삭제 여부를 명확하게
# 제어한다"): backups\(scheduler.py의 _run_backup_job이 매일 새벽
# 만들어 30일간 보관하는 자동 백업 이력)는 이전엔 위 "현재 DB" 백업과는
# 완전히 무관하게, -NoBackup 여부와도 상관없이 설치 폴더 전체 삭제에
# 그냥 같이 묻혀 사라졌다 -- 복사도, 경고 메시지 하나도 없이. "운영
# 데이터"(현재 DB, 위 backupTargets)와 "백업"(과거 이력, backups\)을
# 각각 독립된 스위치로 제어: -NoBackup은 현재 DB/키만, -DeleteBackupHistory
# 는 backups\만 건너뛴다 -- 기본값은 둘 다 "보존"(바탕화면에 복사).
$backupHistoryDir = Join-Path $InstallDir 'backups'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
# 바탕화면에 곧바로 "infrasight-backup-<시각>" 폴더를 만들면, 제거를
# 여러 번 반복할 때마다(테스트 등) 바탕화면에 폴더가 계속 쌓인다 --
# 실측으로 지적받음. 한 단계 아래 "InfraSight-Backups" 폴더 하나만
# 바탕화면에 두고, 그 안에 시각별 하위 폴더를 모아서 바탕화면 자체는
# 항상 폴더 1개로 유지한다.
$backupDir = Join-Path ([Environment]::GetFolderPath('Desktop')) "InfraSight-Backups\$stamp"

if (-not $NoBackup) {
    $anyBackedUp = $false
    foreach ($f in $backupTargets) {
        if (Test-Path $f) {
            if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Force -Path $backupDir | Out-Null }
            Copy-Item $f (Join-Path $backupDir (Split-Path $f -Leaf)) -ErrorAction SilentlyContinue
            $anyBackedUp = $true
        }
    }
    if ($anyBackedUp) {
        Write-Ok "바탕화면\InfraSight-Backups\$stamp\ 에 백업됨 (현재 DB + 암호화 키)"
    } else {
        Write-Warn2 '백업할 현재 DB/키 파일을 찾지 못했습니다 (그래도 계속 진행합니다).'
    }
} else {
    Write-Warn2 '-NoBackup 지정됨 -- 현재 DB/키 백업을 건너뜁니다.'
}

if (-not $DeleteBackupHistory) {
    if (Test-Path $backupHistoryDir) {
        $historyFileCount = (Get-ChildItem $backupHistoryDir -File -ErrorAction SilentlyContinue | Measure-Object).Count
        if ($historyFileCount -gt 0) {
            $destHistoryDir = Join-Path $backupDir 'backups'
            New-Item -ItemType Directory -Force -Path $destHistoryDir | Out-Null
            Copy-Item (Join-Path $backupHistoryDir '*') $destHistoryDir -Recurse -ErrorAction SilentlyContinue
            Write-Ok "바탕화면\InfraSight-Backups\$stamp\backups\ 에 백업 이력 보존됨 (파일 $historyFileCount 개)"
        } else {
            Write-Warn2 'backups\ 폴더가 비어있어 보존할 이력이 없습니다.'
        }
    } else {
        Write-Warn2 'backups\ 폴더를 찾지 못했습니다 (자동 백업이 한 번도 실행되지 않았을 수 있습니다).'
    }
    # 장비 설정(config) .cfg 파일 사본도 같은 "백업 이력"으로 취급해 함께 보존.
    $cfgFilesDir = Join-Path $InstallDir 'config-backups'
    $cfgFileCount = (Get-ChildItem $cfgFilesDir -File -Recurse -Filter *.cfg -ErrorAction SilentlyContinue | Measure-Object).Count
    if ($cfgFileCount -gt 0) {
        if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Force -Path $backupDir | Out-Null }
        Copy-Item $cfgFilesDir (Join-Path $backupDir 'config-backups') -Recurse -ErrorAction SilentlyContinue
        Write-Ok "바탕화면\InfraSight-Backups\$stamp\config-backups\ 에 장비 설정 파일 보존됨 (파일 $cfgFileCount 개)"
    }
} else {
    Write-Warn2 '-DeleteBackupHistory 지정됨 -- backups\ 과거 백업 이력을 보존하지 않고 같이 삭제합니다.'
}

if ((-not $NoBackup) -or (-not $DeleteBackupHistory)) {
    Write-Warn2 '재설치 후 기존 데이터를 그대로 쓰려면, 새로 설치된 폴더에 이 백업 폴더 안의 파일들을 전부 덮어써주세요 (첫 로그인 전에).'
}

# ----------------------------------------------- [7] 설치 폴더 삭제 --
Write-Step '[7/7] 설치 폴더 삭제'
Write-Host ''
Write-Host "    아래 폴더와 그 안의 모든 내용(데이터베이스, 인증서, 로그 포함)을" -ForegroundColor Yellow
Write-Host "    완전히 삭제합니다. 되돌릴 수 없습니다:" -ForegroundColor Yellow
Write-Host "      $InstallDir" -ForegroundColor Yellow
Write-Host ''

if (-not $Force) {
    $confirm = Read-Host '계속하려면 정확히 "삭제"를 입력하세요 (다른 입력은 모두 취소)'
    if ($confirm -ne '삭제') {
        Write-Warn2 '취소되었습니다. 설치 폴더는 그대로 남아있습니다.'
        Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
        try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }
        exit 0
    }
}

Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
$folderFullyRemoved = -not (Test-Path $InstallDir)
if ($folderFullyRemoved) {
    Write-Ok '설치 폴더 삭제 완료'
} else {
    Write-Warn2 "일부 파일이 삭제되지 않았습니다 (다른 프로그램이 사용 중일 수 있음): $InstallDir"
    Write-Warn2 '해당 폴더를 직접 확인 후 남은 파일을 지워주세요.'
}

# 버그 수정(2026-10-16): 위에서 일부 파일 삭제 실패 경고를 찍어도, 바로
# 아래 녹색 "제거가 완료되었습니다" 배너가 무조건 떠서 그 경고를 덮어
# 가려버렸음(터미널이 스크롤되면 경고를 놓치고 "완료" 배너만 보임) --
# 실제로 폴더가 통째로 안 지워졌는지에 따라 배너 자체를 다르게 보여줌.
if ($folderFullyRemoved) {
    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host ' InfraSight 제거가 완료되었습니다.' -ForegroundColor Green
    Write-Host '============================================================' -ForegroundColor Green
} else {
    Write-Host "`n============================================================" -ForegroundColor Yellow
    Write-Host ' InfraSight 제거가 일부만 완료되었습니다 (위 경고 참고).' -ForegroundColor Yellow
    Write-Host '============================================================' -ForegroundColor Yellow
}
Write-Host "`n참고: Git/Python/Caddy/mkcert/PuTTY 자체와 mkcert의 로컬 CA 신뢰는" -ForegroundColor DarkGray
Write-Host "그대로 남아있습니다 (다른 프로그램이 쓰고 있을 수 있어 건드리지 않습니다)." -ForegroundColor DarkGray

Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }

} catch {
    Write-Host "`n============================================================" -ForegroundColor Red
    Write-Host ' 제거 중 오류가 발생했습니다' -ForegroundColor Red
    Write-Host " $_" -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
    Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
    try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }
}
