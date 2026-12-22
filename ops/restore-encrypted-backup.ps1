<#
암호화 백업(.isbak)으로 InfraSight를 되살린다 (2026-12-20).

새 PC에 InfraSight를 먼저 설치한 뒤 실행한다. 같은 서버에서 만든 백업이면 복구 코드를 묻지 않는다.

  powershell -ExecutionPolicy Bypass -File ops\restore-encrypted-backup.ps1 -File "E:\InfraSight-Backup\InfraSight_....isbak"

순서: 백업을 임시 폴더에 풀고 확인 -> "복원" 입력 -> 서버 정지 -> 지금 DB/키/인증서를
backups\before-restore-<시각>으로 옮김 -> 백업 내용 배치 -> 서버 시작. 중간에 실패하면 원래 파일로 되돌린다.

  -CheckOnly   풀어서 확인만 하고 끝낸다 (아무것도 바꾸지 않음)
  -NoService   서버 정지/시작을 하지 않는다 (시험용)
  -Yes         "복원" 입력을 묻지 않는다
#>
param(
    [string]$File = '',
    [string]$InstallDir = (Split-Path $PSScriptRoot -Parent),
    [switch]$CheckOnly,
    [switch]$NoService,
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'
$InstallDir = (Resolve-Path -LiteralPath $InstallDir).Path.TrimEnd('\')
if (-not (Test-Path (Join-Path $InstallDir 'backup_vault.py'))) { Write-Host "InfraSight 설치 폴더가 아니거나 예전 버전입니다: $InstallDir" -ForegroundColor Red; exit 1 }
if (-not $File) { $File = (Read-Host '백업 파일(.isbak) 경로').Trim('"', ' ') }
if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { Write-Host "파일을 찾을 수 없습니다: $File" -ForegroundColor Red; exit 1 }

$python = (Get-Command python -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*WindowsApps*' } | Select-Object -First 1).Source
if (-not $python) { $python = (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1).FullName }
$privatePython = Join-Path $InstallDir 'python\python.exe'     # 운영 전용 Python이 있으면 그것(서버와 같은 패키지)
if (Test-Path $privatePython) { $python = $privatePython; $env:PYTHONNOUSERSITE = '1' }
if (-not $python) { Write-Host 'Python을 찾을 수 없습니다. InfraSight를 먼저 설치해주세요.' -ForegroundColor Red; exit 1 }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$work = Join-Path $InstallDir "backups\.restore_manual_$stamp"
$before = Join-Path $InstallDir "backups\before-restore-$stamp"
$moved = New-Object Collections.ArrayList      # 되돌릴 때 쓰는 (보관한 곳, 원래 곳)
$placed = New-Object Collections.ArrayList

function Move-Aside([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $to = Join-Path $before ($Path.Substring($InstallDir.Length).TrimStart('\'))
    New-Item -ItemType Directory -Force -Path (Split-Path $to) | Out-Null
    # 서버가 막 멈춘 직후에는 파일이 잠깐 잡혀 있을 수 있다
    for ($i = 0; ; $i++) { try { Move-Item -LiteralPath $Path $to; break } catch { if ($i -ge 10) { throw }; Start-Sleep -Seconds 1 } }
    [void]$moved.Add(@($to, $Path))
}
function Add-File([string]$From, [string]$To) {
    New-Item -ItemType Directory -Force -Path (Split-Path $To) | Out-Null
    [void]$placed.Add($To)
    Copy-Item -LiteralPath $From $To -Force       # 이동이 아니라 복사: 설치 폴더의 권한을 물려받는다
}
function Start-InfraSight {
    if ($NoService) { return }
    try { Start-ScheduledTask -TaskName 'InfraSight Supervisor' -ErrorAction Stop; return } catch {}
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $InstallDir 'ops\supervisor.ps1')`""
    (New-Object -ComObject WScript.Shell).Run($cmd, 0, $false) | Out-Null
}

$stopped = $false; $ok = $false
try {
    Write-Host "`n[1/4] 백업 파일 확인" -ForegroundColor Cyan
    & $python -B (Join-Path $InstallDir 'backup_vault.py') restore $File --to $work --key (Join-Path $InstallDir '.infrasight_credentials_key')
    if ($LASTEXITCODE -ne 0) { Write-Host '복원하지 않았습니다. 바뀐 것은 없습니다.' -ForegroundColor Yellow; exit 1 }
    if ($CheckOnly) { $ok = $true; Write-Host '확인만 했습니다. 바뀐 것은 없습니다.' -ForegroundColor Green; exit 0 }

    if (-not $Yes) {
        Write-Host "`n지금 InfraSight의 자료를 위 백업 시점으로 되돌립니다. 지금 자료는 $before 에 보관합니다."
        if ((Read-Host '계속하려면 "복원"을 입력하세요') -ne '복원') { Write-Host '취소했습니다. 바뀐 것은 없습니다.' -ForegroundColor Yellow; exit 1 }
    }
    Write-Host "`n[2/4] 서버 정지" -ForegroundColor Cyan
    if (-not $NoService) { $stopped = $true; & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $InstallDir 'ops\stop.ps1') }

    Write-Host "`n[3/4] 파일 바꾸기" -ForegroundColor Cyan
    foreach ($n in 'infrasight.db', 'infrasight.db-wal', 'infrasight.db-shm', '.infrasight_credentials_key', '.infrasight_secret_key') { Move-Aside (Join-Path $InstallDir $n) }
    Add-File (Join-Path $work 'infrasight.db') (Join-Path $InstallDir 'infrasight.db')
    Get-ChildItem (Join-Path $work 'keys') -Force -File | ForEach-Object { Add-File $_.FullName (Join-Path $InstallDir $_.Name) }

    # 인증서: 같은 로컬 인증 기관을 쓰면 다른 PC와 에이전트가 새 서버를 그대로 믿는다.
    # 주소가 바뀌었으면 supervisor가 이 기관으로 1분 안에 새 인증서를 만든다.
    $caSrc = Join-Path $work 'mkcert'
    $caDir = if ($env:CAROOT) { $env:CAROOT } else { Join-Path $env:LOCALAPPDATA 'mkcert' }
    if ((Test-Path (Join-Path $work 'certs\infrasight.crt')) -and (Test-Path (Join-Path $caSrc 'rootCA-key.pem'))) {
        $mine = Join-Path $caDir 'rootCA.pem'
        $same = (Test-Path $mine) -and ((Get-FileHash $mine).Hash -eq (Get-FileHash (Join-Path $caSrc 'rootCA.pem')).Hash)
        if (-not $same) {
            if (Test-Path $caDir) { $old = "${caDir}_before-restore-$stamp"; Rename-Item -LiteralPath $caDir $old; [void]$moved.Add(@($old, $caDir)) }
            Get-ChildItem $caSrc -File | ForEach-Object { Add-File $_.FullName (Join-Path $caDir $_.Name) }
        }
        Get-ChildItem (Join-Path $work 'certs') -File | ForEach-Object {
            $to = Join-Path $InstallDir "certs\$($_.Name)"; Move-Aside $to; Add-File $_.FullName $to
        }
    }
    # 예전 버전에서 만든 백업이면 그 뒤에 생긴 표/열을 채우고, 실제로 열리는지 확인한다
    Push-Location $InstallDir
    try { & $python -B -c "import storage, secrets_crypto; storage.init_db(); print('  DB 열기 확인: 장비 %d대' % len(storage.load_devices()))" } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw '복원한 DB를 열 수 없습니다' }

    Write-Host "`n[4/4] 서버 시작" -ForegroundColor Cyan
    Start-InfraSight
    $ok = $true
    Write-Host "복원했습니다. 이전 자료: $before" -ForegroundColor Green
    if (-not $NoService) { Write-Host '1분쯤 뒤 화면에 접속해 확인해주세요. 새 PC라면 브라우저 경고를 없애기 위해 mkcert -install을 한 번 실행하세요.' }
} catch {
    Write-Host "실패: $_" -ForegroundColor Red
    foreach ($p in $placed) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    for ($i = $moved.Count - 1; $i -ge 0; $i--) {
        $to = $moved[$i][1]
        if ((Test-Path -LiteralPath $to -PathType Container) -and -not (Get-ChildItem -LiteralPath $to -Force)) { Remove-Item -LiteralPath $to -Force }
        Move-Item -LiteralPath $moved[$i][0] $to -Force -ErrorAction Continue
    }
    Write-Host '원래 파일로 되돌렸습니다.' -ForegroundColor Yellow
    if ($stopped) { Start-InfraSight }
    exit 1
} finally {
    # 풀어 둔 사본은 암호화되지 않았으므로 반드시 지운다
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
