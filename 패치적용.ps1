<#
InfraSight 패치 적용 스크립트
=============================
main 브랜치의 git bundle을 이 PC에 설치된 InfraSight 저장소에 fast-forward
병합합니다. (오프라인 PC용 - git pull이 안 되는 환경에서 패치를 옮겨와
적용할 때 사용) 대상 PC가 지금 어느 커밋에 있든(한참 예전 버전이어도)
히스토리상 조상이기만 하면 항상 최신으로 올라간다 -- 특정 기준 커밋과의
diff가 아니라 번들이라서 "설치된 버전이 기준과 달라 패치가 안 먹는" 문제가
구조적으로 없다.

빌드(ps2exe 컴파일) 시 아래 $EMBEDDED_PATCH_B64에 실제 bundle 내용이 base64로
치환되어 들어가므로, 컴파일된 exe 하나만 있으면 되고 옆에 별도 .bundle 파일을
같이 둘 필요가 없다. (치환 전 플레이스홀더 상태로 .ps1을 직접 돌리는 경우에는
같은 폴더의 .bundle 파일을 대신 찾는 예전 방식으로 동작한다 -- 개발 중 테스트용.)

사용법: 패치적용.bat을 더블클릭하거나, 직접 실행:
    powershell -ExecutionPolicy Bypass -File 패치적용.ps1
    powershell -ExecutionPolicy Bypass -File 패치적용.ps1 -InstallDir "D:\InfraSight"
#>

param(
    [string]$InstallDir
)

$EMBEDDED_PATCH_B64 = '__EMBEDDED_PATCH_B64__'
# dist\InfraSightAgent.exe는 .gitignore 대상(용량 때문)이라 위 git bundle에는
# 안 담기므로, 에이전트 다운로드 기능이 계속 최신으로 유지되도록 별도로
# base64 내장해 배치한다 (install.ps1과 동일한 패턴).
$EMBEDDED_AGENT_EXE_B64 = '__EMBEDDED_AGENT_EXE_B64__'
$EMBEDDED_AGENT_SIG_B64 = '__EMBEDDED_AGENT_SIG_B64__'   # 자동 업데이트 서명 (InfraSightAgent.exe.sig)

# 'Stop'으로 두면 ps2exe로 컴파일된 실행 파일 안에서는 git(네이티브 exe)이
# stderr에 한 줄만 써도(리다이렉션 여부와 무관하게) 스크립트 전체가 죽어버린다
# -- 특히 "이미 적용됐는지" 확인 단계처럼 실패가 정상적으로 예상되는 곳에서
# 치명적이다. 그래서 기본값(Continue)으로 두고, 진짜 실패는 $LASTEXITCODE
# 확인과 명시적 throw로만 처리한다.
$ErrorActionPreference = 'Continue'

function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg){ Write-Host "    $msg" -ForegroundColor Yellow }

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
$script:SetupLog = Join-Path $env:TEMP "InfraSight-setup-patch-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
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


# 어디서든 throw로 멈추면(이 스크립트엔 전체를 감싼 try가 없음) 여기로 와서 오류를
# 보여주고 진단 zip을 만든 뒤 종료 코드 1로 끝낸다 -- 예전엔 창이 바로 닫히거나
# GUI 마법사가 그대로 "완료"로 보이는 경우가 있었다.
trap {
    Write-Host "`n============================================================" -ForegroundColor Red
    Write-Host ' 패치 중 오류가 발생했습니다' -ForegroundColor Red
    Write-Host " $_" -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
    $failReason = "패치 실패: $_"
    if ($_.InvocationInfo) { $failReason += " | 위치: $($_.InvocationInfo.ScriptLineNumber)번째 줄 $($_.InvocationInfo.Line.Trim())" }
    Invoke-Diagnostics $failReason $InstallDir
    Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
    try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }
    exit 1
}

Write-Host '============================================================' -ForegroundColor Cyan
Write-Host ' InfraSight 패치 적용' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan

# ------------------------------------------------------------- [1] git --
# install.ps1과 동일한 이유로 WindowsApps 스텁은 걸러낸다 (진짜 git이 아님).
function Resolve-Git {
    $existing = Get-Command git -ErrorAction SilentlyContinue
    if ($existing -and $existing.Source -notmatch '\\WindowsApps\\') { return $existing.Source }
    $fallback = "$env:ProgramFiles\Git\cmd\git.exe"
    if (Test-Path $fallback) { return $fallback }
    throw 'git을 찾을 수 없습니다. InfraSight 설치 시 함께 설치되었어야 합니다.'
}
$gitExe = Resolve-Git
Write-Ok "git: $gitExe"

# ------------------------------------------------------ [2] 설치 폴더 --
# InstallDir을 안 넘겼고, 기본 추정 경로(%LOCALAPPDATA%\InfraSight)에도 없으면
# -- 요즘은 D:\InfraSight 같은 커스텀 경로를 고르는 경우가 흔해서 이 추정이
# 거의 항상 틀린다 -- 사용자에게 직접 물어보기 전에, 로그온 시 자동 시작용
# "InfraSight Supervisor" 예약 작업(register-task.ps1이 등록, 설치 과정에
# 항상 자동으로 생긴다)의 WorkingDirectory에서 실제 설치 경로를 먼저
# 찾아본다 -- 실측 확인: `(Get-ScheduledTask 'InfraSight Supervisor').Actions`가
# 정확히 install.ps1이 clone한 그 경로를 그대로 들고 있음. 이 덕분에 사용자가
# 설치 경로를 몰라도(대부분의 경우) 직접 입력할 필요가 아예 없어진다.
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
if (-not (Test-Path (Join-Path $InstallDir '.git'))) {
    $fromTask = Find-InstallDirFromTask
    if ($fromTask -and (Test-Path (Join-Path $fromTask '.git'))) {
        $InstallDir = $fromTask
        Write-Ok "예약 작업에서 설치 경로를 자동으로 찾았습니다: $InstallDir"
    }
}
while (-not (Test-Path (Join-Path $InstallDir '.git'))) {
    Write-Warn2 "InfraSight 설치 폴더를 찾을 수 없습니다: $InstallDir"
    Write-Warn2 '(모르시면: 작업 스케줄러(taskschd.msc) 실행 -> "InfraSight Supervisor" 찾기 -> 속성 -> 동작 탭의 "시작 위치"가 설치 경로입니다)'
    $InstallDir = Read-Host 'InfraSight가 설치된 폴더 경로를 입력해주세요'
}
Write-Ok "설치 폴더: $InstallDir"

# ------------------------------------------------------ [3] 패치 파일 --
$tempPatchPath = $null
## 주의: 아래 조건에 플레이스홀더 문자열( __ 로 시작하는 그 이름)을 다시
## 그대로 적어 넣지 말 것 -- build-release.ps1의 치환은 파일 전체에서
## 똑같은 문자열을 전부 바꿔버리는 단순 .Replace()라서, 여기 그 리터럴을
## 또 쓰면 "치환됐는지 비교하는 기준값" 자체도 같이 치환되어 늘 거짓이 되는
## 버그가 생긴다(실측: 빌드된 exe가 매번 내장 패치를 무시하고 사이드카
## .bundle 파일을 찾는 예전 경로로 빠졌음). 그래서 패턴 비교(선행 밑줄
## 두 개는 base64에 나올 수 없음)로만 판단한다.
if ($EMBEDDED_PATCH_B64 -and $EMBEDDED_PATCH_B64 -notlike '__*') {
    # base64로 담아두는 이유: bundle은 바이너리 파일이라 여기-문자열에
    # 그대로 박아넣을 방법이 없다 -- base64는 그런 걱정이 전혀 없다.
    $tempPatchPath = Join-Path $env:TEMP "infrasight-embedded-$([guid]::NewGuid().ToString('N')).bundle"
    [System.IO.File]::WriteAllBytes($tempPatchPath, [Convert]::FromBase64String($EMBEDDED_PATCH_B64))
    $patchFile = Get-Item $tempPatchPath
    Write-Ok '내장된 패치 내용을 사용합니다 (별도 .bundle 파일 불필요)'
} else {
    # 플레이스홀더가 안 바뀐 채로 돌아간 경우(치환 전 .ps1을 직접 실행하는
    # 개발/테스트 상황) -- 예전처럼 같은 폴더의 .bundle 파일을 찾는다.
    # ps2exe로 컴파일된 실행 파일은 $PSScriptRoot가 exe 자신의 실제 폴더를
    # 가리키지 못할 수 있다(비어있거나 작업 디렉터리에 따라 달라짐) -- 실측
    # 확인: 바탕화면에서 더블클릭하면 우연히 맞았지만, 다른 폴더(예:
    # PowerShell 창의 현재 위치가 System32)에서 전체 경로로 실행하면
    # $PSScriptRoot가 빈 값이 되어 Get-ChildItem이 그 현재 위치에서 찾다가
    # 못 찾는 걸로 실측됨. 컴파일된 실행 파일 자신의 실제 경로(어디서
    # 실행하든 변하지 않음)를 대신 사용한다.
    $scriptDir = $PSScriptRoot
    if (-not $scriptDir) {
        try { $scriptDir = Split-Path -Parent ([System.Reflection.Assembly]::GetEntryAssembly().Location) } catch {}
    }
    if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
    $patchFile = Get-ChildItem $scriptDir -Filter '*.bundle' | Select-Object -First 1
    if (-not $patchFile) { throw "$scriptDir 폴더에 .bundle 파일이 없습니다." }
}
Write-Ok "패치 파일: $($patchFile.Name)"

# ------------------------------------------------------ [4] 패치 적용 --
# git fetch로 번들에서 main의 최신 커밋을 받아온 뒤 --ff-only로 병합한다.
# diff/am 방식과 달리 "대상 PC가 지금 어느 커밋에 있는지"를 전혀 몰라도
# 되고(히스토리상 조상이기만 하면 항상 성공), 새 커밋을 만드는 게 아니라
# 포인터만 전진시키는 fast-forward라서 git am이 요구하던 committer
# 이름/이메일 설정도 필요 없다. 이미 최신 상태면 git이 그대로 "Already
# up to date."만 출력하고 끝난다 -- 별도의 "이미 적용됐는지" 사전 확인이
# 필요 없다.
#
# git 명령의 stderr를 PowerShell에서 리다이렉트하면 5.1에서
# NativeCommandError로 감싸져 $ErrorActionPreference='Stop'과 만나 스크립트가
# 죽어버리므로, 리다이렉트하지 않고 그대로 출력되게 둔 뒤 $LASTEXITCODE로만
# 분기한다.
Push-Location $InstallDir
try {
    & $gitExe fetch $patchFile.FullName main
    if ($LASTEXITCODE -ne 0) { throw '패치 파일(번들)을 읽는 데 실패했습니다.' }

    & $gitExe merge --ff-only FETCH_HEAD
    if ($LASTEXITCODE -ne 0) {
        throw '패치 적용에 실패했습니다 (fast-forward 불가). InfraSight 폴더가 로컬에서 직접 수정되었을 수 있습니다 -- git status로 확인해주세요.'
    }
    Write-Ok '패치 적용 완료 (이미 최신 상태였다면 변경 없음)'
} finally {
    Pop-Location
    if ($tempPatchPath) { Remove-Item $tempPatchPath -Force -ErrorAction SilentlyContinue }
}

# --------------------------------------------------- [5] 원격 접속 구성 --
# install.ps1으로 이미 설치된 PC에는 보통 python도 이미 있다 -- 못 찾으면
# (설치가 아주 오래돼 PATH가 갱신되기 전이거나 특이 케이스) 이 단계만
# 건너뛰고 나머지 패치 적용 결과는 그대로 둔다.
try {
    $pythonExe = (Get-Command python -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notmatch '\\WindowsApps\\' } | Select-Object -First 1).Source
    if (-not $pythonExe) {
        $pythonExe = (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue -File | Select-Object -First 1).FullName
    }
    if ($pythonExe) {
        # powershell.exe -ExecutionPolicy Bypass로 직접 불러야 한다 -- 실측으로
        # 확인됨: `& 경로\*.ps1` 식으로 바로 부르면 그 PC의 PowerShell 실행
        # 정책(기본값이 흔히 Restricted인 평범한 사용자 PC)에 걸려 "이
        # 시스템에서 스크립트를 실행할 수 없으므로..." 오류로 조용히 건너뜀
        # (install.ps1에도 같은 문제가 있었고 같은 이유로 고침).
        & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $InstallDir 'ops\setup-remote-access.ps1') -InstallDir $InstallDir -PythonExe $pythonExe
        if ($LASTEXITCODE -ne 0) { throw "setup-remote-access.ps1 실행 실패 (종료 코드 $LASTEXITCODE)" }
    } else {
        Write-Warn2 'python을 찾을 수 없어 원격 접속(SSH/Telnet) 구성을 건너뜁니다.'
    }
} catch {
    Write-Warn2 "원격 접속 구성 중 문제가 있었습니다 (무시하고 계속합니다): $_"
}

# --------------------------------------------- [에이전트] 설치 파일 갱신 --
try {
    if ($EMBEDDED_AGENT_EXE_B64 -and $EMBEDDED_AGENT_EXE_B64 -notlike '__*') {
        $distDir = Join-Path $InstallDir 'dist'
        New-Item -ItemType Directory -Force -Path $distDir | Out-Null
        [System.IO.File]::WriteAllBytes((Join-Path $distDir 'InfraSightAgent.exe'), [Convert]::FromBase64String($EMBEDDED_AGENT_EXE_B64))
        $sigPath = Join-Path $distDir 'InfraSightAgent.exe.sig'
        Remove-Item $sigPath -Force -ErrorAction SilentlyContinue
        if ($EMBEDDED_AGENT_SIG_B64 -and $EMBEDDED_AGENT_SIG_B64 -notlike '__*') {
            [System.IO.File]::WriteAllBytes($sigPath, [Convert]::FromBase64String($EMBEDDED_AGENT_SIG_B64))
        }
        Write-Ok '에이전트 설치 파일(InfraSightAgent.exe)을 최신으로 갱신했습니다.'
    }
} catch {
    Write-Warn2 "에이전트 설치 파일 갱신 중 문제가 있었습니다 (무시하고 계속합니다): $_"
}

# --------------------------------------------------- [6] 백엔드 재시작 --
# 패치는 코드 파일만 바꾸고 떠 있는 python/caddy 프로세스는 그대로 두므로,
# 서버를 직접 내렸다 올려야 실제로 새 코드가 반영된다 (index.html은
# no-cache라 새로고침만으로 바로 보이지만, server.py 변경은 그렇지 않다 --
# 실측으로 확인됨). stop.ps1으로 깨끗이 내린 뒤, 로그인 시 등록해둔
# "InfraSight Supervisor" 예약 작업을 즉시 한 번 더 실행시켜 새로 띄운다
# -- 이 작업은 어차피 1분마다 자동으로도 똑같이 하지만, 사용자가 지금 바로
# 확인하고 싶을 거라서 기다리지 않고 바로 트리거한다. 예약 작업이 없는 경우
# (한 번도 register-task.ps1이 돌지 않은 드문 상황)에는 register-task.ps1과
# 똑같은 vbs-wrapper 방식(WScript.Shell.Run, 창 숨김)으로 직접 띄운다 --
# powershell.exe -WindowStyle Hidden을 바로 쓰면 무한 루프인 supervisor.ps1
# 창이 간혹 안 숨겨진 채로 남는 걸 register-task.ps1 작성 당시 실측으로
# 확인했던 것과 같은 이유.
try {
    Write-Host "`n[재시작] 백엔드를 재시작하는 중..." -ForegroundColor Cyan
    # powershell.exe -ExecutionPolicy Bypass로 직접 불러야 한다 (위
    # setup-remote-access.ps1 호출과 같은 이유 -- 실행 정책에 걸리는 문제).
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $InstallDir 'ops\stop.ps1')
    if ($LASTEXITCODE -ne 0) { throw "stop.ps1 실행 실패 (종료 코드 $LASTEXITCODE)" }

    $task = Get-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction SilentlyContinue
    if ($task) {
        Start-ScheduledTask -TaskName 'InfraSight Supervisor'
    } else {
        $supervisorPath = Join-Path $InstallDir 'ops\supervisor.ps1'
        $vbsPath = Join-Path $env:TEMP "infrasight-restart-$([guid]::NewGuid().ToString('N')).vbs"
        $vbsContent = "CreateObject(`"WScript.Shell`").Run ""powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File """"$supervisorPath"""""", 0, False"
        [System.IO.File]::WriteAllText($vbsPath, $vbsContent, (New-Object System.Text.UTF8Encoding $false))
        Start-Process -FilePath 'wscript.exe' -ArgumentList "`"$vbsPath`""
    }
    Start-Sleep -Seconds 2
    Write-Ok '백엔드를 재시작했습니다.'
} catch {
    Write-Warn2 "백엔드 자동 재시작에 실패했습니다 -- ops\stop.ps1 실행 후 잠시(최대 1분) 기다리거나 PC를 재부팅해주세요: $_"
}

# --------------------------------------- [7] 자동 시작 방식 갱신 (S4U) --
# ops\patch.ps1의 Update-StartupTaskToS4U와 같음(그쪽 주석 참고): 예전 설치는
# 자동 시작 작업이 "로그인했을 때만 실행"이라 재부팅 후 아무도 로그인하지
# 않으면 InfraSight가 안 켜졌다. 이 단계만 UAC로 한 번 승격해 "로그인하지
# 않아도 실행"으로 다시 등록한다. 이미 바뀌어 있으면 아무것도 묻지 않는다.
try {
    $task = Get-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction SilentlyContinue
    if ($task -and "$($task.Principal.LogonType)" -ne 'S4U') {
        $regScript = Join-Path $InstallDir 'ops\register-task.ps1'
        $taskUser = if ($task.Principal.UserId) { $task.Principal.UserId } else { $env:USERNAME }
        Write-Host "`n[자동 시작] 재부팅 후 로그인하지 않아도 InfraSight가 시작되도록 바꿉니다." -ForegroundColor Cyan
        Write-Warn2 '관리자 권한 확인 창(UAC)이 뜨면 "예"를 눌러주세요 ("아니오"여도 패치는 완료됩니다).'
        Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$regScript`"", '-UserName', "`"$taskUser`"")
        $after = Get-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction SilentlyContinue
        if ($after -and "$($after.Principal.LogonType)" -eq 'S4U') {
            Write-Ok '자동 시작 변경 완료: 재부팅 후 로그인하지 않아도 시작됩니다.'
        } else {
            Write-Warn2 '자동 시작 방식은 그대로입니다 (재부팅 후 로그인해야 시작). 다음 패치 때 다시 시도합니다.'
        }
    }
} catch {
    Write-Warn2 "자동 시작 방식 변경을 건너뜁니다 (관리자 권한 승인 취소 등): $_"
}

# ------------------------------------------------ [8] 재시작 후 정상 동작 확인 --
# 예전엔 재시작만 하고 실제로 서버가 다시 떴는지는 확인하지 않아서, 새 환경에서
# 패치 후 접속이 안 돼도 "완료되었습니다"로 끝났다. 백엔드(5057)에 직접 최대 90초
# 물어보고, 안 뜨면 진단 zip을 만든다(패치 자체는 이미 적용된 상태라 종료 코드는 0).
Write-Host "`n[확인] InfraSight가 정상적으로 다시 떴는지 확인하는 중..." -ForegroundColor Cyan
$healthy = $false
$deadline = (Get-Date).AddSeconds(90)
while ((Get-Date) -lt $deadline) {
    try {
        $h = Invoke-RestMethod 'http://127.0.0.1:5057/api/system/health-public' -TimeoutSec 5 -ErrorAction Stop
        if ($h.web -eq 'up' -and $h.database -eq 'up' -and $h.collector -eq 'up') { $healthy = $true; break }
    } catch {}
    Start-Sleep -Seconds 3
}
if ($healthy) {
    Write-Ok 'InfraSight가 정상 동작 중입니다.'
    Save-SetupLog $InstallDir
} else {
    Write-Host "`n============================================================" -ForegroundColor Red
    Write-Host ' 패치는 적용됐지만 InfraSight가 90초 안에 정상 응답하지 않습니다.' -ForegroundColor Red
    Write-Host '============================================================' -ForegroundColor Red
    Invoke-Diagnostics '패치 적용 후 90초 안에 InfraSight가 정상 응답하지 않음' $InstallDir
}

if ($healthy) {
    Write-Host "`n============================================================" -ForegroundColor Green
    Write-Host ' 완료되었습니다!' -ForegroundColor Green
    Write-Host ' 백엔드까지 재시작했습니다. 브라우저에서 강력 새로고침(Ctrl+F5)만 해주세요.' -ForegroundColor Yellow
    Write-Host '============================================================' -ForegroundColor Green
} else {
    Write-Host "`n바탕화면에 만들어진 InfraSight-진단-*.zip 파일을 개발 담당 PC로 가져가 주세요." -ForegroundColor Yellow
}

Write-Host "`n아무 키나 누르면 창이 닫힙니다..." -ForegroundColor DarkGray
try { [void][System.Console]::ReadKey($true) } catch { Start-Sleep -Seconds 3 }
