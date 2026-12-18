# InfraSight 서버 상태 아이콘(dist\InfraSightServerTray.exe) 빌드.
# 운영 서버가 쓰는 Python(같은 PC의 Python312)에 패키지를 설치하지 않도록 전용 가상환경(.venv-tray)에서만 빌드한다.
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$venv = Join-Path $repo '.venv-tray'
if (-not (Test-Path (Join-Path $venv 'Scripts\python.exe'))) {
    & python -m venv $venv
    & (Join-Path $venv 'Scripts\python.exe') -m pip install -q pystray pillow pyinstaller
}
& (Join-Path $venv 'Scripts\pyinstaller.exe') --noconfirm --onefile --noconsole --name InfraSightServerTray `
    --distpath (Join-Path $repo 'dist') --workpath (Join-Path $repo 'build\tray') --specpath (Join-Path $repo 'build\tray') `
    (Join-Path $repo 'tray\server_tray.py')
if ($LASTEXITCODE -ne 0) { throw "빌드 실패 ($LASTEXITCODE)" }
Write-Host "완료: $(Join-Path $repo 'dist\InfraSightServerTray.exe')"
