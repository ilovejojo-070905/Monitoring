<#
Windows Defender 예외 등록/해제 (InfraSight 서버 PC)
==================================================
사용자 요청(2026-12-10, "백신 실시간 감시하면 문제 되는 부분" -> "둘다 해줘"):
InfraSight는 DB(infrasight.db, -wal, -shm)에 몇 초마다 기록하는데, 실시간 감시가
쓸 때마다 검사하면 디스크 사용이 늘고 화면이 느려지며 드물게 "database is
locked"가 난다. 매일 만드는 DB 백업 복사본과 로그도 매번 검사된다.

예외 대상은 이 데이터 파일/폴더로만 좁힌다 -- 프로그램 파일(python.exe, 소스,
Caddy)은 계속 검사받게 둔다(설치 폴더 전체나 python.exe 프로세스를 예외로 하면
그 안의 어떤 파일/스크립트도 검사를 안 받게 돼 보안상 너무 넓다).

  - <설치 폴더>\infrasight.db, infrasight.db-wal, infrasight.db-shm
  - <설치 폴더>\backups   (매일 DB 백업)
  - <설치 폴더>\logs

Windows Defender에만 적용된다. 다른 백신(V3, 알약 등)을 쓰면 그 백신 관리 화면에서
같은 경로를 직접 예외로 등록해야 한다.

사용 (관리자 PowerShell):
    powershell -ExecutionPolicy Bypass -File ops\defender-exclusion.ps1 -InstallDir C:\InfraSight
    powershell -ExecutionPolicy Bypass -File ops\defender-exclusion.ps1 -InstallDir C:\InfraSight -Remove

종료 코드: 0 = 처리됨, 2 = Defender를 쓸 수 없음(다른 백신/명령 없음), 3 = 관리자 권한 아님
#>
param(
    [string]$InstallDir = (Split-Path -Parent $PSScriptRoot),
    [switch]$Remove
)

function Write-Ok($m)    { Write-Host "    $m" -ForegroundColor Green }
function Write-Warn2($m) { Write-Host "    $m" -ForegroundColor Yellow }

$InstallDir = $InstallDir.TrimEnd('\')
$paths = @(
    (Join-Path $InstallDir 'infrasight.db'),
    (Join-Path $InstallDir 'infrasight.db-wal'),
    (Join-Path $InstallDir 'infrasight.db-shm'),
    (Join-Path $InstallDir 'backups'),
    (Join-Path $InstallDir 'logs')
)

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warn2 'Windows Defender 예외 등록/해제에는 관리자 권한이 필요합니다 (관리자 PowerShell에서 다시 실행하세요).'
    exit 3
}
if (-not (Get-Command Add-MpPreference -ErrorAction SilentlyContinue)) {
    Write-Warn2 'Windows Defender 명령을 찾을 수 없습니다 (Defender가 없거나 다른 백신 사용 중). 사용하는 백신에서 아래 경로를 직접 예외로 등록하세요:'
    $paths | ForEach-Object { Write-Warn2 "  $_" }
    exit 2
}

# 다른 백신이 주 백신이면 Defender는 수동(Passive) 모드라 예외를 넣어도 효과가 없다 -- 안내만.
$mode = $null
try { $mode = (Get-MpComputerStatus -ErrorAction Stop).AMRunningMode } catch { }

try {
    if ($Remove) {
        Remove-MpPreference -ExclusionPath $paths -ErrorAction Stop
        Write-Ok 'Windows Defender 예외를 해제했습니다:'
    } else {
        Add-MpPreference -ExclusionPath $paths -ErrorAction Stop
        Write-Ok 'Windows Defender 실시간 검사 예외를 등록했습니다 (DB · 백업 · 로그만, 프로그램 파일은 계속 검사):'
    }
    $paths | ForEach-Object { Write-Ok "  $_" }
} catch {
    # 회사 정책(그룹 정책/Intune)으로 Defender 설정이 잠겨 있으면 여기로 온다.
    Write-Warn2 "Windows Defender 예외 처리에 실패했습니다: $($_.Exception.Message)"
    Write-Warn2 '회사 보안 정책으로 Defender 설정이 관리되는 PC일 수 있습니다. 보안 담당자에게 위 경로의 예외 등록을 요청하세요.'
    exit 2
}
if (-not $Remove -and $mode -and $mode -ne 'Normal') {
    Write-Warn2 "참고: Windows Defender가 '$mode' 모드입니다 -- 다른 백신이 주 백신으로 동작 중이면 그 백신에도 같은 경로를 예외로 등록하세요."
}
exit 0
