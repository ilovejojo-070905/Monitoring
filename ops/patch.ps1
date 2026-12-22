<#
InfraSight patch (PowerShell)
=============================
Lightweight updater for a PC that already has InfraSight installed via
install.ps1 -- unlike re-running the full Setup.exe, this skips the tool
checks, certificate issuance, admin-account creation and firewall rules
(all already done), and just: force-syncs the install folder to the
latest GitHub main (git fetch + reset --hard, not a merge -- see the
comment in install.ps1's own [2/8] step for why), reinstalls Python
dependencies in case any changed, then stops and restarts the running
backend/Caddy so the new code actually takes effect.

No admin rights needed (nothing here touches the firewall or a
machine-wide certificate store).

Usage:
    powershell -ExecutionPolicy Bypass -File patch.ps1
    powershell -ExecutionPolicy Bypass -File patch.ps1 -InstallDir "D:\InfraSight"
#>

param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'InfraSight'),
    # 기본값은 실제 운영 경로 그대로 -- 일반 사용자는 이 값을 몰라도 되고,
    # 동작도 전혀 안 바뀐다. 회귀 테스트(ops\patch_full_rollback_test.ps1)가
    # 격리된 디스포저블 Caddy 포트를 가리키도록 오버라이드할 수 있게 하기
    # 위한 용도로만 추가 -- 전에는 Test-PatchedHealthy에 포트가 그대로
    # 하드코딩돼 있어서, 패치 전체 흐름(특히 헬스체크 실패->자동 롤백 분기)을
    # 실제 운영 포트가 아닌 별도 디스포저블 설치로 끝까지 재현할 방법이
    # 전혀 없었다.
    [string]$HealthCheckUrl = 'https://localhost:8443/api/system/health-public'
)

$ErrorActionPreference = 'Stop'

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "    $msg" -ForegroundColor Yellow }

# git/pip routinely write normal progress or status text to STDERR (e.g.
# git fetch's own "From https://..." line) -- with $ErrorActionPreference
# ='Stop' in effect, PowerShell can treat that as a terminating error and
# abort the whole script even though the command actually succeeded (exit
# code 0). Confirmed live: a Patch.exe run died right after printing git
# fetch's completely normal "From https://github.com/..." status line, with
# no real failure at all. Every native exe call below goes through this so
# stderr chatter can't be mistaken for a real failure; callers still check
# $LASTEXITCODE themselves afterward to catch an ACTUAL failure.
# SilentlyContinue (not just Continue) also hides the resulting "ERROR:
# From https://..." lines from the console entirely -- confirmed live that
# even non-terminating, these still print in red and look exactly like a
# real failure to someone just trying to double-click their way through a
# patch.
function Invoke-Native([scriptblock]$Command) {
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'SilentlyContinue'
    try { & $Command } finally { $ErrorActionPreference = $prevEAP }
}

# install.ps1의 Protect-SensitiveFiles와 동일(그 함수 쪽 주석에 전체 배경).
# 여기 다시 두는 이유: 이 설치가 그 보안 강화(2026-10-17)보다 먼저
# 설치됐다면 infrasight.db/backups/암호화 키가 여전히 느슨한 상속 ACL
# (Authenticated Users: 수정)을 가진 채로 남아있을 수 있어서, 패치 때도
# 같은 강화를 다시 적용해야 한다 -- 이미 적용돼 있으면(Authenticated
# Users가 이미 없음) icacls가 그냥 조용히 아무 변화 없이 끝나므로 매번
# 패치마다 돌려도 안전(멱등).
function Protect-SensitiveFiles {
    param([string]$InstallDir)
    $targets = @(
        (Join-Path $InstallDir 'backups'),
        # 장비 설정 .cfg 사본(비밀번호 해시/SNMP 커뮤니티 등 포함) -- DB 백업과 같은 수준으로 보호.
        (Join-Path $InstallDir 'config-backups'),
        (Join-Path $InstallDir 'infrasight.db'),
        (Join-Path $InstallDir '.infrasight_credentials_key'),
        (Join-Path $InstallDir '.infrasight_secret_key'),
        (Join-Path $InstallDir 'certs')
    )
    # 파일 소유자가 관리자 그룹이면 이 스크립트(일반 권한)로는 바꿀 수 없다 -- 매 패치마다 icacls의
    # "액세스가 거부되었습니다"만 찍고 끝나던 것을, 한 번 실행할 명령을 안내하는 것으로 바꿨다(2026-12-20).
    $protect = Join-Path $InstallDir 'ops\protect-secrets.ps1'
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and (Test-Path $protect)) {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $protect -InstallDir $InstallDir -CheckOnly | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warn2 '암호 키 등 중요 파일을 이 PC의 다른 계정도 읽을 수 있습니다. 아래 명령을 한 번 실행하면 막을 수 있습니다(관리자 확인 창이 뜸):'
            Write-Warn2 "  powershell -ExecutionPolicy Bypass -File $protect"
        }
        $global:LASTEXITCODE = 0
        return
    }
    foreach ($target in $targets) {
        if (-not (Test-Path $target)) { continue }
        # 버그 수정(2026-10-17, 운영 서버에 실제 패치 적용 중 실측 발견):
        # 이미 강화되어 있는(Authenticated Users가 이미 없는) 파일에도
        # 매번 icacls /inheritance:d 등을 그냥 시도했음 -- ACL을
        # "바꾸는" 명령 자체는(설령 결과적으로 아무것도 안 바뀌는
        # no-op이라도) WRITE_DAC 권한이 있어야 호출할 수 있는데, 이
        # 스크립트는 일부러 관리자 권한 없이 돈다(파일 맨 위 주석).
        # 그래서 "이미 끝난 상태에 또 손대려다 거부당함" -> icacls
        # 자신이 콘솔에 바로 "Access is denied"를 찍는(이건 .NET 예외가
        # 아니라 icacls 자체의 출력이라 try/catch로도 못 잡힘) 소음이
        # 매 패치마다 반복됐다 -- 기능상 문제는 없었지만(이미 올바른
        # 상태였으니) Patch.exe를 돌리는 사람 입장에서는 뭔가 깨진 것
        # 처럼 보였음. 이미 강화돼 있으면(Authenticated Users 부재)
        # 아예 시도조차 안 하도록 먼저 확인.
        $currentAcl = & icacls $target 2>$null
        if ($currentAcl -match 'Authenticated Users') {
            try {
                & icacls $target /inheritance:d | Out-Null
                & icacls $target /remove:g "NT AUTHORITY\Authenticated Users" | Out-Null
                if ((Get-Item $target) -is [System.IO.DirectoryInfo]) {
                    & icacls $target /grant "${env:USERNAME}:(OI)(CI)(M)" | Out-Null
                } else {
                    & icacls $target /grant "${env:USERNAME}:(M)" | Out-Null
                }
            } catch {
                Write-Warn2 "$target 파일 권한 강화에 실패했습니다(관리자 권한으로 다시 실행하면 적용됩니다; 기능에는 영향 없음): $_"
            }
        }
    }
}

# ---------------------------------------------------- 진행 로그 + 진단 수집 --
# 사용자 요청("새로운 환경에 셋업 및 패치 시 문제 발생하면 파일이나 로그 같은 거
# 만들어서 그걸로 확인해서 문제를 해결하는 방법은 없어?"): 이 실행의 화면 출력을
# 전부 %TEMP%\InfraSight-setup-*.log에 남기고, 실패하면 ops\collect-diagnostics.ps1
# 로 환경 정보 + 이 로그 + InfraSight 로그를 바탕화면 zip 하나로 묶는다 -- 그 zip만
# 가져오면 현장 PC에 원격 접속하지 않고 원인을 볼 수 있다. 빌드된 exe에는
# collect-diagnostics.ps1이 base64로 들어 있어서(아래 $EMBEDDED_DIAG_B64, build-
# release.ps1이 치환) 설치 폴더가 아직 없거나 망가져 있어도 동작한다.
# Start-Transcript가 안 되는 호스트(ps2exe 등)면 Write-Step/Ok/Warn2와 오류만이라도
# 같은 파일에 직접 적는다.
$EMBEDDED_DIAG_B64 = '__EMBEDDED_DIAG_B64__'
$script:SetupLog = Join-Path $env:TEMP "InfraSight-setup-devpatch-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
$script:SetupLogManual = $false
try { Start-Transcript -Path $script:SetupLog -Force | Out-Null } catch { $script:SetupLogManual = $true }
function Write-SetupLog([string]$line) {
    if ($script:SetupLogManual) { try { Add-Content -Path $script:SetupLog -Value "$(Get-Date -Format 'HH:mm:ss') $line" -Encoding utf8 } catch {} }
}
function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan; Write-SetupLog "==> $msg" }
function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green; Write-SetupLog "    $msg" }
function Write-Warn2($msg){ Write-Host "    $msg" -ForegroundColor Yellow; Write-SetupLog "    [경고] $msg" }

# 성공/실패 어느 쪽이든 끝날 때 로그를 설치 폴더 logs\로도 복사(다음 진단 때 지난 기록으로 들어감).
function Save-SetupLog([string]$dir) {
    try { Stop-Transcript | Out-Null } catch {}
    try {
        if ($dir -and (Test-Path $dir)) {
            $logs = Join-Path $dir 'logs'
            New-Item -ItemType Directory -Force -Path $logs | Out-Null
            Copy-Item $script:SetupLog (Join-Path $logs (Split-Path $script:SetupLog -Leaf)) -Force -ErrorAction SilentlyContinue
        }
    } catch {}
}

function Invoke-Diagnostics([string]$Reason, [string]$Dir) {
    # powershell.exe에 인자로 넘길 때 큰따옴표/줄바꿈이 있으면 PowerShell 5.1이
    # 인자를 쪼개 버려 진단 스크립트가 아예 시작되지 않는다(실측: 실패 위치 코드에
    # 들어 있던 "..." 때문에 zip이 안 만들어졌음). 끝의 \도 닫는 따옴표를 먹는다.
    $Reason = ($Reason -replace '"', "'") -replace '[\r\n]+', ' '
    if ($Dir) { $Dir = $Dir.TrimEnd('\') }
    Write-SetupLog "실패: $Reason"
    Save-SetupLog $Dir
    $diag = $null
    if ($EMBEDDED_DIAG_B64 -and $EMBEDDED_DIAG_B64 -notlike '__*') {
        try {
            $diag = Join-Path $env:TEMP "InfraSight-collect-diagnostics-$([guid]::NewGuid().ToString('N')).ps1"
            [System.IO.File]::WriteAllBytes($diag, [Convert]::FromBase64String($EMBEDDED_DIAG_B64))
        } catch { $diag = $null }
    }
    if (-not $diag) {
        $here = $PSScriptRoot
        foreach ($cand in @((Join-Path "$Dir" 'ops\collect-diagnostics.ps1'), (Join-Path "$here" 'ops\collect-diagnostics.ps1'), (Join-Path "$here" 'collect-diagnostics.ps1'))) {
            if ($cand -and (Test-Path $cand)) { $diag = $cand; break }
        }
    }
    if (-not $diag) {
        Write-Host "진단 수집 스크립트를 찾지 못했습니다. 진행 로그만 남았습니다: $($script:SetupLog)" -ForegroundColor Yellow
        return
    }
    Write-Host "`n문제 확인용 진단 파일을 만드는 중입니다..." -ForegroundColor Cyan
    try {
        # 빈 문자열 인자는 PowerShell 5.1이 네이티브 실행 시 통째로 빼 버려 인자가
        # 밀리므로, 설치 폴더를 아직 모르면 -InstallDir 자체를 안 넘긴다(자동 탐색).
        $diagArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $diag, '-Reason', $Reason, '-TranscriptPath', $script:SetupLog, '-NoPause')
        if ($Dir) { $diagArgs += @('-InstallDir', $Dir) }
        & powershell @diagArgs
    } catch {
        Write-Host "진단 파일 생성에 실패했습니다: $_ -- 진행 로그: $($script:SetupLog)" -ForegroundColor Yellow
    }
}


Write-Host '============================================================' -ForegroundColor Cyan
Write-Host ' InfraSight 패치 적용' -ForegroundColor Cyan
Write-Host " 설치 위치: $InstallDir"
Write-Host '============================================================' -ForegroundColor Cyan

# 아래 전체를 try/finally로 감싸는 이유: 중간에 오류가 나면
# $ErrorActionPreference='Stop' 때문에 즉시 종료되는데, 끝의 "아무 키나
# 누르면 창이 닫힙니다" 일시정지는 성공 경로에만 있어서 실패 시엔 거치지도
# 못하고 오류 메시지를 읽을 틈도 없이 창이 사라졌다 (install.ps1에서
# 실제로 겪은 것과 같은 문제). finally에 일시정지를 두면 성공/실패 어느
# 쪽이든 창이 남는다.
try {

if (-not (Test-Path (Join-Path $InstallDir '.git'))) {
    throw "'$InstallDir' 에 설치된 InfraSight(git 저장소)를 찾을 수 없습니다. 처음 설치라면 install.ps1(Setup.exe)을 사용해주세요."
}

# install.ps1의 [1/8]과 동일한 패턴: 이미 설치돼 있다는 전제이므로 git만
# PATH에서 찾으면 된다 (python/caddy는 아래 단계에서야 필요하고, 이미 설치
# 당시 PATH에 등록됐을 것이므로 보통은 Get-Command만으로 충분하다).
function Resolve-ExeAndAddToPath([string]$cmd, [string[]]$searchGlobs) {
    $existing = Get-Command $cmd -ErrorAction SilentlyContinue
    if ($existing -and $existing.Source -notmatch '\\WindowsApps\\') { return $existing.Source }
    foreach ($glob in $searchGlobs) {
        $found = Get-ChildItem $glob -ErrorAction SilentlyContinue -File | Select-Object -First 1
        if ($found) {
            $dir = Split-Path $found.FullName -Parent
            $env:Path = "$dir;$env:Path"
            return $found.FullName
        }
    }
    throw "$cmd 를 찾을 수 없습니다. InfraSight가 정상 설치된 상태인지 확인해주세요."
}

$gitExe    = Resolve-ExeAndAddToPath 'git'    @("$env:ProgramFiles\Git\cmd\git.exe")
$pythonExe = Resolve-ExeAndAddToPath 'python' @("$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe")
# supervisor.ps1의 Get-PrivatePython과 같다(그쪽 주석 참고): 운영 전용 Python(<설치 폴더>\python)이
# 있고 필요한 패키지가 import되면 그 경로, 아니면 $null.
function Get-PrivatePython([string]$root) {
    $exe = Join-Path $root 'python\python.exe'
    if (-not (Test-Path $exe)) { return $null }
    $env:PYTHONNOUSERSITE = '1'
    try {
        $p = Start-Process -FilePath $exe -ArgumentList '-c "import flask, waitress, pysnmp, cryptography, apscheduler"' -WindowStyle Hidden -PassThru
        $null = $p.Handle
        if ($p.WaitForExit(60000) -and $p.ExitCode -eq 0) { return $exe }
        if (-not $p.HasExited) { try { $p.Kill() } catch {} }
    } catch {}
    Remove-Item Env:PYTHONNOUSERSITE -ErrorAction SilentlyContinue
    return $null
}
# 운영 전용 Python이 있으면 백업/패키지 설치/복원 모두 그쪽으로만 한다 -- 공용 Python(개발/ERP와
# 함께 쓰는 것)에는 더 이상 아무것도 설치하지 않는다.
$basePythonExe = $pythonExe
$privatePy = Get-PrivatePython $InstallDir
if ($privatePy) { $pythonExe = $privatePy }

# 기존 설치의 자동 시작 작업이 "로그인했을 때만 실행"(Interactive)이면
# "로그인하지 않아도 실행"(S4U)으로 바꾼다 -- 재부팅 후 아무도 로그인하지
# 않으면 InfraSight가 안 켜지던 문제(register-task.ps1 주석 참고). 작업 등록
# 변경은 관리자 권한이 필요해서 이 단계만 UAC로 한 번 승격한다(패치 자체는
# 계속 관리자 권한 없이 돈다). 아니오를 눌러도 패치는 그대로 성공 처리.
# 이미 S4U면 아무것도 묻지 않는다.
function Update-StartupTaskToS4U {
    try {
        $task = Get-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction SilentlyContinue
        if (-not $task -or "$($task.Principal.LogonType)" -eq 'S4U') { return }
        $regScript = Join-Path $InstallDir 'ops\register-task.ps1'
        # 작업에 원래 등록된 사용자 그대로(다른 관리자 계정으로 승격돼도 바뀌지 않게).
        $taskUser = if ($task.Principal.UserId) { $task.Principal.UserId } else { $env:USERNAME }
        Write-Warn2 '자동 시작을 "로그인하지 않아도 실행"으로 바꾸기 위해 관리자 권한을 한 번 요청합니다 (UAC 창에서 "예"; "아니오"여도 패치는 완료됩니다).'
        Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$regScript`"", '-UserName', "`"$taskUser`"")
        $after = Get-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction SilentlyContinue
        if ($after -and "$($after.Principal.LogonType)" -eq 'S4U') {
            Write-Ok '자동 시작 변경 완료: 재부팅 후 로그인하지 않아도 InfraSight가 시작됩니다'
        } else {
            Write-Warn2 '자동 시작 방식은 그대로입니다 (재부팅 후 로그인해야 시작). 다음 패치 때 다시 시도합니다.'
        }
    } catch {
        Write-Warn2 "자동 시작 방식 변경을 건너뜁니다 (관리자 권한 승인 취소 등): $_"
    }
}

# 재사용 헬퍼: 패치 적용 후와 실패 시 롤백 후 둘 다 똑같이 "기존 프로세스
# 종료 -> supervisor 재시작"을 해야 해서 분리.
function Restart-InfraSightProcesses {
    # 1) stop.ps1로 먼저 정상 종료 요청(run\stop.marker 파일)을 보내고 supervisor가
    #    스스로 Backend/Caddy를 정리할 때까지 기다린다 -- 로그인 없이 실행(S4U,
    #    세션 0)되는 supervisor는 이 일반 세션에서 PID로는 종료 권한이 없어서
    #    (2026-11-16 실측: 안 죽은 채로 새 supervisor가 하나 더 떠 8443을 두고
    #    충돌), 세션과 무관하게 통하는 파일 신호가 먼저여야 한다.
    $stopScript = Join-Path $InstallDir 'ops\stop.ps1'
    if (Test-Path $stopScript) {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $stopScript | Out-Null
    }
    # 2) 그래도 남은 같은 세션 프로세스는 예전처럼 status.json PID로 정리.
    $statusFile = Join-Path $InstallDir 'run\status.json'
    if (Test-Path $statusFile) {
        try {
            $prevStatus = Get-Content $statusFile -Raw | ConvertFrom-Json
            foreach ($p in @($prevStatus.supervisorPid, $prevStatus.backend.pid, $prevStatus.caddy.pid)) {
                if ($p) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue }
            }
            Remove-Item (Join-Path $InstallDir 'run\supervisor.lock') -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        } catch {
            Write-Warn2 "기존 프로세스 종료 중 문제가 있었습니다 (무시하고 계속합니다): $_"
        }
    }
    # `Start-Process powershell -WindowStyle Hidden` looks right but isn't
    # reliable -- confirmed live: a blank "Windows PowerShell" window popped up
    # and just sat there after patching, because -WindowStyle Hidden only ever
    # *asks* for a hidden window and Windows doesn't always honor it this soon
    # after the parent process itself was elevated/launched (same root cause
    # register-task.ps1's own long comment already documents). WScript.Shell's
    # .Run(cmd, 0, False) -- windowStyle 0 -- is the same reliable mechanism
    # register-task.ps1 uses via a .vbs file; done here directly through the
    # COM object instead, since there's no reason to drop a .vbs file to disk
    # just for this one relaunch.
    #
    # 자동 시작 작업이 있으면 그 작업으로 띄운다 -- S4U로 등록돼 있으면 로그아웃해도
    # 안 꺼지는 세션 0에서 돈다(여기서 직접 띄우면 이 사용자 세션에 묶여 로그아웃
    # 때 같이 꺼짐). 작업 실행 권한이 없거나 작업이 없으면 예전처럼 직접 띄운다.
    $lockFile = Join-Path $InstallDir 'run\supervisor.lock'
    $startedViaTask = $false
    if (Get-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction SilentlyContinue) {
        try {
            Start-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction Stop
            $deadline = (Get-Date).AddSeconds(15)
            while (-not (Test-Path $lockFile) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            $startedViaTask = Test-Path $lockFile
        } catch {}
    }
    if (-not $startedViaTask) {
        $supervisorCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $InstallDir 'ops\supervisor.ps1')`""
        (New-Object -ComObject WScript.Shell).Run($supervisorCmd, 0, $false) | Out-Null
    }
    Start-Sleep -Seconds 4
    # 서버가 떠 있는 동안 pip가 부품을 올리면, 쓰는 중이던 옛 파일(.pyd)은 지우지 못하고
    # site-packages\~xxx 폴더로 옮겨만 둔다(2026-12-22 Pillow 13 때 실측). 옛 서버가 내려간 지금 정리한다.
    try {
        Get-ChildItem (Join-Path $InstallDir 'python\Lib\site-packages') -Directory -Filter '~*' -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    } catch {}
}

# 신규(2026-10-17, "패치 후 핵심 기능 헬스체크를 수행한다"): supervisor.ps1
# 의 먹통 감지가 이미 쓰는 것과 같은 /api/system/health-public을 재시작
# 직후 몇 번 폴링한다 -- 그 즉시가 아니라 여유를 두는 이유: 막 재시작된
# 백엔드는 DB 연결/스케줄러 초기화에 몇 초 걸릴 수 있어서, 1회만 확인하면
# "아직 뜨는 중"을 "패치 실패"로 오판할 수 있다.
function Test-PatchedHealthy {
    param([int]$MaxAttempts = 10, [int]$DelaySeconds = 3)
    for ($i = 1; $i -le $MaxAttempts; $i++) {
        try {
            $resp = Invoke-RestMethod -Uri $HealthCheckUrl -TimeoutSec 5 -ErrorAction Stop
            if ($resp.web -eq 'up' -and $resp.database -eq 'up' -and $resp.collector -eq 'up' `
                -and $resp.scheduler -eq 'up' -and $resp.alerts -eq 'up') {
                return $true
            }
        } catch {}
        Start-Sleep -Seconds $DelaySeconds
    }
    return $false
}

Write-Step '[1/5] 패치 전 버전 확인 + 백업'
Push-Location $InstallDir
$prevCommit = (& $gitExe rev-parse HEAD).Trim()
Invoke-Native { & $gitExe fetch origin main }
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "git fetch 실패 (종료 코드 $LASTEXITCODE). 네트워크 연결을 확인해주세요." }
$remoteCommit = (& $gitExe rev-parse origin/main).Trim()
Pop-Location
# 버전 검증: 이미 최신이면 코드 교체/서비스 재시작 없이 바로 끝낸다 --
# 불필요한 다운타임을 피하기 위함(재시작 자체가 몇 초간의 서비스 공백).
if ($prevCommit -eq $remoteCommit) {
    Write-Ok "이미 최신 버전입니다 (커밋 $($prevCommit.Substring(0,7))) -- 패치할 내용이 없어 종료합니다."
    # 코드가 안 바뀌어도 ACL 강화는 멱등하니 그냥 같이 적용해둔다(이
    # 패치 자체가 처음으로 그 강화를 들고 온 경우라도 놓치지 않도록).
    Protect-SensitiveFiles -InstallDir $InstallDir
    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host ' 패치 확인 완료 (변경 사항 없음)' -ForegroundColor Green
    Write-Host '============================================================' -ForegroundColor Green
    exit 0
}
Write-Ok "현재 커밋 $($prevCommit.Substring(0,7)) -> 새 커밋 $($remoteCommit.Substring(0,7))"
# 패치 전 DB 백업 -- 패치가 실패해서 롤백해야 할 경우 코드만 되돌리는 것과
# DB까지 그 시점으로 되돌리는 것 둘 다 필요할 수 있다(새 코드가 스키마를
# 바꿨다면 구 코드는 그 바뀐 스키마를 모를 수 있으므로). storage.
# backup_database()를 그대로 호출(제자리 integrity_check 포함, 이미
# storage.py에 있는 로직 재사용 -- 별도로 다시 구현 안 함).
$prePatchBackupPath = (Invoke-Native { & $pythonExe -c "import sys; sys.path.insert(0, r'$InstallDir'); import storage, os; print(storage.backup_database(os.path.join(storage.BASE_DIR, 'backups'), keep_days=storage.BACKUP_RETENTION_DAYS))" } | Select-Object -Last 1).Trim()
if ($LASTEXITCODE -ne 0 -or -not $prePatchBackupPath -or -not (Test-Path $prePatchBackupPath)) {
    throw "패치 전 DB 백업에 실패했습니다 -- 안전을 위해 패치를 중단합니다. (디스크 공간/권한을 확인해주세요)"
}
Write-Ok "패치 전 DB 백업 완료: $prePatchBackupPath"

Write-Step '[2/5] 최신 코드 받기 (git reset --hard)'
Push-Location $InstallDir
Invoke-Native { & $gitExe reset --hard origin/main }
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "git reset --hard 실패 (종료 코드 $LASTEXITCODE)." }
$headNow = (& $gitExe rev-parse --short HEAD).Trim()
Pop-Location
Write-Ok "최신 커밋으로 갱신됨: $headNow"

# 서버(예약 작업)는 로컬 인증 기관 파일이 있는 %LOCALAPPDATA%\mkcert를 못 볼 수 있다(앱 안에서 설치한
# 경우 그 앱에서만 보임). 공개 인증서(rootCA.pem)만 certs에 둔다 -- 에이전트 통신 암호화에 쓴다.
$caPem = Join-Path $(if ($env:CAROOT) { $env:CAROOT } else { Join-Path $env:LOCALAPPDATA 'mkcert' }) 'rootCA.pem'
$caDst = Join-Path $InstallDir 'certs\rootCA.pem'
if ((Test-Path (Split-Path $caDst)) -and -not (Test-Path $caDst) -and (Test-Path $caPem)) {
    try { Copy-Item $caPem $caDst -ErrorAction Stop } catch { Write-Host "    로컬 인증 기관 파일 복사 실패: $_" }
}

Write-Step '[3/5] 파이썬 패키지 확인 (requirements.txt)'
if ($privatePy) {
    Write-Ok "운영 전용 Python 사용: $privatePy"
} elseif (Test-Path (Join-Path $InstallDir 'python')) {
    Write-Warn2 '운영 전용 Python(python 폴더)이 검사에 실패해 공용 Python을 그대로 씁니다 (python 폴더를 지우고 다시 패치하면 새로 만듭니다)'
} else {
    # 처음 한 번: 공용 Python에 지금 필요한 패키지를 맞춘 뒤(예전과 같은 동작), 그 버전 그대로
    # 설치 폴더 안에 복사해 운영 전용 Python을 만든다(인터넷에서 받지 않음, 1~2분).
    Invoke-Native { & $basePythonExe -m pip install --quiet --disable-pip-version-check -r (Join-Path $InstallDir 'requirements.txt') }
    Write-Ok '운영 전용 Python을 만드는 중입니다 (처음 한 번, 1~2분)...'
    Invoke-Native { & $basePythonExe (Join-Path $InstallDir 'ops\private_python.py') build --install-dir $InstallDir }
    $privatePy = Get-PrivatePython $InstallDir
    if ($privatePy) { $pythonExe = $privatePy; Write-Ok "운영 전용 Python 준비 완료: $privatePy" }
    else { Write-Warn2 '운영 전용 Python을 만들지 못해 공용 Python을 그대로 씁니다 (다음 패치 때 다시 시도)' }
}
Invoke-Native { & $pythonExe -m pip install --quiet --disable-pip-version-check -r (Join-Path $InstallDir 'requirements.txt') }
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir 'backups') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir 'config-backups') | Out-Null
Protect-SensitiveFiles -InstallDir $InstallDir
Write-Ok '확인 완료'

Write-Step '[4/5] 실행 중인 프로세스 재시작'
# install.ps1의 "지금 바로 시작" 단계와 동일한 이유: 방금 받은 새 코드는
# 이미 떠 있는 python.exe/caddy.exe에 저절로 반영되지 않는다. 이 설치
# 폴더가 직접 기록한 run\status.json만 사용하므로(다른 PC나 무관한
# 프로세스는 절대 건드리지 않음) 안전하다.
Restart-InfraSightProcesses
Write-Ok 'InfraSight를 새 코드로 다시 시작했습니다'

Write-Step '[5/5] 패치 후 헬스체크'
if (Test-PatchedHealthy) {
    Write-Ok '헬스체크 통과 (web/database/collector/scheduler/alerts 전부 정상)'
    Update-StartupTaskToS4U
    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host " 패치 완료 (커밋 $headNow)" -ForegroundColor Green
    Write-Host '============================================================' -ForegroundColor Green
} else {
    # 신규(2026-10-17, "패치 실패 시 코드와 DB 호환성을 고려한 복구 절차를
    # 마련한다"): 새 코드로 재시작했는데 핵심 기능이 정상으로 안 올라오면,
    # 코드를 패치 전 커밋으로 되돌리고 DB도 패치 전 백업으로 복원한 뒤
    # 다시 재시작한다 -- 코드만 되돌리고 DB는 그대로 두면, 새 코드가 이미
    # 적용한 스키마 변경과 구 코드가 안 맞을 수 있어서 둘 다 같이 되돌려야
    # 진짜 안전하다. storage.restore_database()가 복원 직전 또 한 번
    # 안전 백업을 만들어주므로(이미 있는 로직 재사용) 이 롤백 자체도
    # 되돌릴 수 없는 손실은 아니다.
    Write-Warn2 "헬스체크 실패 -- 패치 전 상태(커밋 $($prevCommit.Substring(0,7)))로 자동 롤백합니다."
    Push-Location $InstallDir
    Invoke-Native { & $gitExe reset --hard $prevCommit }
    $gitRollbackOk = ($LASTEXITCODE -eq 0)
    Pop-Location
    if (-not $gitRollbackOk) {
        throw "코드 롤백(git reset --hard)에 실패했습니다 -- 설치 폴더가 불안정한 상태일 수 있습니다. 수동으로 확인해주세요: cd $InstallDir; git reset --hard $prevCommit"
    }
    Invoke-Native { & $pythonExe -m pip install --quiet --disable-pip-version-check -r (Join-Path $InstallDir 'requirements.txt') }
    $backupDirForRestore = Split-Path $prePatchBackupPath -Parent
    $backupFileForRestore = Split-Path $prePatchBackupPath -Leaf
    $restoreOutput = Invoke-Native { & $pythonExe -c "import sys; sys.path.insert(0, r'$InstallDir'); import storage; r=storage.restore_database(r'$backupDirForRestore', r'$backupFileForRestore'); print('OK')" }
    $dbRollbackOk = ($LASTEXITCODE -eq 0) -and ($restoreOutput -match 'OK')
    if (-not $dbRollbackOk) {
        Write-Warn2 "DB 롤백에 실패했습니다: $restoreOutput -- 코드는 되돌렸지만 DB는 새 코드가 만든 상태 그대로입니다. 수동 확인이 필요합니다."
    } else {
        Write-Ok "DB를 패치 전 백업으로 복원했습니다: $prePatchBackupPath"
    }
    Restart-InfraSightProcesses
    $rollbackHealthy = Test-PatchedHealthy
    Write-Host "`n============================================================" -ForegroundColor Red
    Write-Host ' 패치 실패 -- 패치 전 상태로 롤백되었습니다' -ForegroundColor Red
    Write-Host " 되돌린 커밋: $($prevCommit.Substring(0,7))" -ForegroundColor Red
    Write-Host " DB 복원: $(if($dbRollbackOk){'성공'}else{'실패 (수동 확인 필요)'})" -ForegroundColor Red
    Write-Host " 롤백 후 헬스체크: $(if($rollbackHealthy){'정상'}else{'여전히 비정상 -- 수동 확인 필요'})" -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
    if ($rollbackHealthy) {
        # 롤백으로 서비스는 살렸지만 새 코드가 왜 안 떴는지는 남겨야 한다(아래
        # throw로 가는 경우는 catch에서 따로 수집).
        Invoke-Diagnostics "패치 후 헬스체크 실패 -> 커밋 $($prevCommit.Substring(0,7))로 롤백됨" $InstallDir
    }
    if (-not $rollbackHealthy) {
        throw "롤백 후에도 헬스체크가 통과하지 않습니다. InfraSight 상태를 직접 확인해주세요 (ops\status.ps1)."
    }
}

} catch {
    # 성공 경로엔 일부러 일시정지를 안 둔다 -- 다 끝나고 더 읽을 내용이
    # 없으면 그냥 창이 알아서 닫히는 게 맞다. 실패했을 때만, 메시지를 읽을
    # 틈도 없이 창이 사라지지 않도록 여기서 멈춘다.
    Write-Host "`n============================================================" -ForegroundColor Red
    Write-Host ' 패치 적용 중 오류가 발생했습니다' -ForegroundColor Red
    Write-Host " $_" -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
    $failReason = "패치 실패: $_"
    if ($_.InvocationInfo) { $failReason += " | 위치: $($_.InvocationInfo.ScriptLineNumber)번째 줄 $($_.InvocationInfo.Line.Trim())" }
    Invoke-Diagnostics $failReason $InstallDir
    Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
    try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }
}
Save-SetupLog $InstallDir
