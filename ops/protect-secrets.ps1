<#
InfraSight 중요 파일 권한 제한 (제로 트러스트 가이드라인 4.2.2 / 6.3.1, 2026-12-20)

설치 폴더(암호 키, 로그인 서명 키, HTTPS 인증서 키, DB, 백업, 프로그램 파일)를 "서버를 실행하는
계정 / SYSTEM / 관리자"만 읽고 바꿀 수 있게 한다. 지금까지는 C:\ 의 권한을 물려받아 이 PC의 모든 계정이
읽고 바꿀 수 있었다. 프로그램 파일까지 포함하는 이유: server.py를 고칠 수 있으면 키도 빼낼 수 있다.

- 관리자 권한이 필요하다(파일 소유자가 관리자 그룹). 관리자가 아니면 UAC 창을 띄워 다시 실행한다.
- 서버를 재시작하지 않는다. 실행 중인 서버는 같은 계정으로 계속 읽고 쓴다.
- 바꾸기 전 권한을 run\acl-backup-<시각>.txt에 저장한다. 되돌리기: -Undo
- 여러 번 실행해도 결과는 같다.

사용법:
  powershell -ExecutionPolicy Bypass -File C:\InfraSight\ops\protect-secrets.ps1
  ... -CheckOnly   지금 상태만 확인 (바꾸지 않음)
  ... -Undo        설치 폴더에서 물려받는 예전 권한으로 되돌림
#>
param(
    [string]$InstallDir = (Split-Path $PSScriptRoot -Parent),
    [string]$Account = '',
    [switch]$CheckOnly,
    [switch]$Undo,
    [switch]$NoElevate,
    [switch]$Elevated
)
$ErrorActionPreference = 'Stop'

# '.'는 설치 폴더 자체. 나머지는 따로 권한이 지정돼 있었거나(예전 패치) 특히 중요한 것들.
$names = @('.', '.infrasight_credentials_key', '.infrasight_secret_key', 'certs', 'infrasight.db', 'backups', 'config-backups')
# 이름이 아니라 SID로 비교한다 -- Windows 언어에 따라 그룹 이름이 다르다.
$SID_SYSTEM = 'S-1-5-18'; $SID_ADMINS = 'S-1-5-32-544'

function Get-ServiceAccountSid {
    # 서버(Supervisor 예약 작업)를 실행하는 계정. 이 계정이 빠지면 서버가 DB를 못 쓰므로, 못 찾으면 중단한다.
    if ($Account) { return (New-Object Security.Principal.NTAccount($Account)).Translate([Security.Principal.SecurityIdentifier]).Value }
    $task = Get-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction SilentlyContinue
    if ($task -and $task.Principal.UserId) {
        $id = $task.Principal.UserId
        if ($id -match '^S-1-') { return $id }
        return (New-Object Security.Principal.NTAccount($id)).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    return $null
}

function Get-OpenEntries([string]$Path, [string]$ServiceSid) {
    # 허용된 세 주체 말고 접근이 허용된 항목
    $allowed = @($SID_SYSTEM, $SID_ADMINS, $ServiceSid)
    $acl = Get-Acl -LiteralPath $Path
    @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.AccessControlType -eq 'Allow' -and $allowed -notcontains $_.IdentityReference.Value })
}

$InstallDir = (Resolve-Path -LiteralPath $InstallDir).Path.TrimEnd('\')
if (-not (Test-Path (Join-Path $InstallDir 'server.py'))) { Write-Host "InfraSight 설치 폴더가 아닙니다: $InstallDir" -ForegroundColor Red; exit 1 }
$targets = @($names | ForEach-Object { if ($_ -eq '.') { $InstallDir } else { Join-Path $InstallDir $_ } } | Where-Object { Test-Path -LiteralPath $_ })
if (-not $targets) { Write-Host "보호할 파일이 없습니다: $InstallDir" -ForegroundColor Yellow; exit 1 }
$svc = Get-ServiceAccountSid
if (-not $svc) {
    Write-Host "서버를 실행하는 계정을 찾지 못해 중단했습니다 (바꾼 것 없음). -Account 계정이름 으로 지정해주세요." -ForegroundColor Red
    exit 1
}

if ($CheckOnly) {
    $bad = 0
    foreach ($t in $targets) {
        try { $open = Get-OpenEntries $t $svc } catch { Write-Host "  [확인 불가] $t" -ForegroundColor Yellow; $bad++; continue }
        if ($open) { $bad++; Write-Host "  [열려 있음] $t" -ForegroundColor Yellow } else { Write-Host "  [보호됨]   $t" -ForegroundColor Green }
    }
    if ($bad) { exit 3 } else { exit 0 }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ($NoElevate) { Write-Host '관리자 권한이 필요합니다.' -ForegroundColor Yellow; exit 2 }
    Write-Host '관리자 권한 확인 창(UAC)이 뜨면 "예"를 눌러주세요.'
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-InstallDir', "`"$InstallDir`"", '-Elevated')
    if ($Account) { $a += @('-Account', "`"$Account`"") }
    if ($Undo) { $a += '-Undo' }
    try { $p = Start-Process powershell -Verb RunAs -ArgumentList $a -Wait -PassThru }
    catch { Write-Host '취소했습니다 (바꾼 것 없음).' -ForegroundColor Yellow; exit 2 }
    if ($p.ExitCode -eq 0) { Write-Host '완료했습니다.' -ForegroundColor Green } else { Write-Host "실패했습니다 (코드 $($p.ExitCode))." -ForegroundColor Red }
    exit $p.ExitCode
}

$code = 0
try {
    $runDir = Join-Path $InstallDir 'run'
    New-Item -ItemType Directory -Force -Path $runDir | Out-Null
    $log = Join-Path $runDir ("acl-backup-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $targets | ForEach-Object { "$_`r`n    $((Get-Acl -LiteralPath $_).Sddl)" } | Out-File -FilePath $log -Encoding utf8
    foreach ($t in $targets) {
        $isDir = (Get-Item -LiteralPath $t -Force).PSIsContainer
        if ($Undo) {
            if ($isDir -and $t -ne $InstallDir) { & icacls $t /reset /T /Q | Out-Null } else { & icacls $t /reset /Q | Out-Null }
        } else {
            $inh = if ($isDir) { '(OI)(CI)' } else { '' }
            # 세 주체를 먼저 허용한 뒤 상속을 끊는다 -- 중간에 실패해도 서버 계정의 접근은 끊기지 않는다.
            & icacls $t /grant:r "*${SID_SYSTEM}:${inh}(F)" "*${SID_ADMINS}:${inh}(F)" "*${svc}:${inh}(M)" /Q | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "권한 설정 실패: $t" }
            & icacls $t /inheritance:r /Q | Out-Null
            foreach ($e in (Get-OpenEntries $t $svc)) { & icacls $t /remove "*$($e.IdentityReference.Value)" /Q | Out-Null }
            if ($isDir -and $t -ne $InstallDir) {
                # 안의 파일들은 이 폴더의 권한만 물려받게 한다
                Get-ChildItem -LiteralPath $t -Force | ForEach-Object { & icacls $_.FullName /reset /T /Q | Out-Null }
            }
        }
        if ($LASTEXITCODE -ne 0) { throw "권한 설정 실패: $t" }
        if (-not $Undo -and (Get-OpenEntries $t $svc)) { throw "확인 실패: $t" }
        Write-Host "  $(if ($Undo) { '되돌림' } else { '보호함' }): $t" -ForegroundColor Green
    }
    Write-Host "이전 권한 기록: $log"
} catch {
    Write-Host "오류: $_" -ForegroundColor Red
    $code = 1
}
if ($Elevated) { Start-Sleep -Seconds 3 }
exit $code
