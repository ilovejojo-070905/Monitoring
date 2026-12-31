"""
InfraSight agent — run this on any other Windows/Linux/Mac PC you want to
monitor for real. It reports this machine's real CPU/memory/disk/network
metrics back to your InfraSight server every few seconds.

First run (any of these):
    InfraSightAgent.exe --server http://<InfraSight PC IP>:5057 --token <token>
    (or just double-click it and type the server/token when asked)
    (or drop a small InfraSightAgent.cfg -- {"server":...,"token":...} --
     downloaded from the dashboard into the same folder as the exe, then
     just double-click it: no typing, and the exe itself never needs
     re-downloading for the next device, only that small file does)

The server + token are saved locally after the first run, so every run after
that needs no arguments at all — just double-click the exe.

Auto-start at Windows login (no admin rights needed):
    InfraSightAgent.exe --install-startup
Remove auto-start only (keeps the agent installed):
    InfraSightAgent.exe --uninstall-startup
Remove the agent completely (auto-start + running process + installed files):
    InfraSightAgent.exe --uninstall
    (Linux: python3 ~/.config/InfraSightAgent/InfraSightAgent.py --uninstall)

Requirements when run as a .py script (not needed for the packaged .exe):
    pip install psutil pywin32
    (Linux: psutil이 없으면 설치 파일이 스스로 설치한다 -- _ensure_psutil)
"""
import argparse
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

try:
    import psutil
except ImportError:   # Linux 첫 설치 -- main()의 _ensure_psutil()이 설치한다
    psutil = None

IS_WINDOWS = os.name == 'nt'

if IS_WINDOWS:
    import winreg
    try:
        import win32evtlog
        WIN32EVTLOG_AVAILABLE = True
    except Exception:
        WIN32EVTLOG_AVAILABLE = False
else:
    WIN32EVTLOG_AVAILABLE = False

# Agent management pass: bump this on every change to agent.py, then rebuild
# dist/InfraSightAgent.exe -- keep server.py's AGENT_VERSION (near the top of
# api_agent_info) in sync so the dashboard can tell a device "this agent is
# older than what the server has available". This version is the whole
# foundation an eventual auto-update feature would compare against; nothing
# here downloads or applies updates yet, by design (see the directive this
# was built from).
AGENT_VERSION = '1.12.0'

_START_TIME = time.time()
SILENT = False
_LAST_ERROR = None  # most recent local exception message, if any (sample() or the report request itself)

# Marker + JSON payload the server appends after the compiled exe's own bytes
# when it hands out a per-device "InfraSight-Install.exe" from the dashboard's
# device-registration screen (see server.py's /download/installer route).
# Appending data past a PE file's real image doesn't corrupt it -- the OS
# loader only reads up to where the executable's own sections end -- so the
# exe still runs completely normally; this file just also knows how to look
# for its own trailing config when frozen.
EMBEDDED_CONFIG_MARKER = b'\n===INFRASIGHT_CONFIG===\n'

# Linux has no compiled binary at all (PyInstaller can't cross-compile a
# Windows-built exe into a Linux ELF, and this install only ever runs on
# Windows) -- the one-click download there is this .py file itself with the
# config appended. Unlike a PE image, Python PARSES the entire file before
# running any of it, so raw bytes after the real source would be an instant
# SyntaxError on the very first line of garbage -- appending them as a
# Python comment instead keeps the file perfectly valid (the parser just
# discards comments) while still being findable by re-reading our own
# source text below.
SCRIPT_CONFIG_MARKER = '# ===INFRASIGHT_CONFIG==='


def read_embedded_config():
    try:
        if getattr(sys, 'frozen', False):
            with open(sys.executable, 'rb') as f:
                data = f.read()
            idx = data.rfind(EMBEDDED_CONFIG_MARKER)
            if idx == -1:
                return None
            return json.loads(data[idx + len(EMBEDDED_CONFIG_MARKER):].decode('utf-8'))
        with open(os.path.abspath(__file__), 'r', encoding='utf-8') as f:
            text = f.read()
        idx = text.rfind(SCRIPT_CONFIG_MARKER)
        if idx == -1:
            return None
        for line in text[idx + len(SCRIPT_CONFIG_MARKER):].splitlines():
            line = line.strip()
            if not line:
                continue
            return json.loads(line[1:].strip() if line.startswith('#') else line)
        return None
    except Exception:
        return None


# A tiny per-device {server, token} file placed next to this exe (not baked
# into its own bytes, unlike EMBEDDED_CONFIG_MARKER above) -- lets the SAME
# already-downloaded, reusable InfraSightAgent.exe configure itself for a
# NEW device with zero typing and zero command line: download just this
# small file (server.py's /download/config/<token>) into the same folder as
# the exe and double-click the exe, nothing else. Without this, a user who
# grabbed the plain reusable exe (rather than the per-device one-click
# installer) hits the interactive "서버 주소 / 토큰" prompt every single time,
# exactly the friction reusability was supposed to remove.
SIDECAR_CONFIG_FILENAME = 'InfraSightAgent.cfg'


def read_sidecar_config():
    try:
        base_dir = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, 'frozen', False) else __file__))
        path = os.path.join(base_dir, SIDECAR_CONFIG_FILENAME)
        if not os.path.exists(path):
            return None
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None


def _is_agent_script_cmdline(cmdline):
    """Linux: "python3 [옵션] .../InfraSightAgent.py ..." 로 실행 중인 프로세스인지.
    명령줄 어디든 파일 이름이 있으면 맞다고 보면 설치 명령을 실행한 셸(bash -c "curl ... -o
    InfraSightAgent.py && ..."), sudo, 그 파일을 연 편집기까지 에이전트로 잘못 알고 종료시킨다."""
    if not cmdline or 'python' not in os.path.basename(cmdline[0]).lower():
        return False
    for a in cmdline[1:]:
        if not a.startswith('-'):
            return os.path.basename(a) == 'InfraSightAgent.py'
    return False


def _other_user_agents():
    """Linux: 다른 계정으로 실행 중인 에이전트의 [(계정, pid)]. 그 에이전트의 자동 시작(crontab)과
    설치 폴더는 그 계정 것이라 여기서 바꿀 수 없다."""
    out = []
    for p in _find_agent_processes():
        try:
            if p.uids().real != os.getuid():
                out.append((p.username(), p.pid))
        except Exception:
            pass
    return out


def _psutil_install_steps(externally_managed, system_python, sudo, has):
    """Linux에서 psutil을 설치할 명령을 시도할 순서대로 돌려준다.
    externally_managed: 배포판이 pip 설치를 막아 둔 파이썬(PEP 668, Ubuntu 23.04+/Debian 12+)
    system_python: 배포판 기본 파이썬(/usr) -- 아니면 배포판 패키지를 깔아도 이 파이썬에는 안 보인다
    sudo: root면 [], sudo가 있으면 ['sudo'...], 둘 다 아니면 None.  has(name): 명령이 있는지"""
    pip = [[sys.executable, '-m', 'pip', 'install', '--disable-pip-version-check', 'psutil']]
    pkg = []
    if system_python and sudo is not None:
        if has('apt-get'):
            # NEEDRESTART_MODE=l: 설치 뒤 다른 서비스를 재시작하거나 묻지 않고 목록만 보여주게 한다
            apt = sudo + ['env', 'DEBIAN_FRONTEND=noninteractive', 'NEEDRESTART_MODE=l', 'apt-get']
            pkg = [apt + ['install', '-y', 'python3-psutil'], apt + ['update'], apt + ['install', '-y', 'python3-psutil']]
        elif has('dnf'):
            pkg = [sudo + ['dnf', 'install', '-y', 'python3-psutil']]
        elif has('yum'):
            pkg = [sudo + ['yum', 'install', '-y', 'python3-psutil']]
        elif has('zypper'):
            pkg = [sudo + ['zypper', '--non-interactive', 'install', 'python3-psutil']]
        elif has('apk'):
            pkg = [sudo + ['apk', 'add', 'py3-psutil']]
    return pkg if externally_managed else pip + pkg


def _ensure_psutil():
    """psutil이 없으면(Linux 첫 설치) 설치하고 자신을 다시 실행한다. 예전에는 설치 명령에
    "python3 -m pip install psutil"을 넣었는데, 최신 Ubuntu/Debian은 이 명령을 막아 설치가 실패했다."""
    if psutil is not None:
        return
    import sysconfig
    tty = sys.stdin is not None and sys.stdin.isatty()
    installed_copy = os.path.realpath(__file__) == os.path.realpath(_linux_installed_script())
    # 부팅 때 자동 실행된 설치본은 패키지를 깔지 않는다 -- 사람이 실행했을 때만
    if not IS_WINDOWS and (tty or not installed_copy) and not os.environ.get('INFRASIGHT_PSUTIL_TRIED'):
        if os.getuid() == 0:
            sudo = []
        elif shutil.which('sudo'):
            sudo = ['sudo'] if tty else ['sudo', '-n']
        else:
            sudo = None
        managed = os.path.exists(os.path.join(sysconfig.get_path('stdlib'), 'EXTERNALLY-MANAGED')) and sys.prefix == sys.base_prefix
        print('[agent] 필요한 구성 요소(psutil)가 없어 설치합니다.', flush=True)
        for cmd in _psutil_install_steps(managed, sys.prefix == '/usr', sudo, shutil.which):
            print('[agent] 실행:', ' '.join(cmd), flush=True)
            try:
                subprocess.run(cmd)
            except Exception as e:
                print('[agent] 실행 실패:', e)
            # 새로 깔린 위치(사용자 폴더 등)는 새 파이썬에서만 보이므로 따로 확인하고 다시 실행한다
            if subprocess.run([sys.executable, '-c', 'import psutil'], stderr=subprocess.DEVNULL).returncode == 0:
                os.environ['INFRASIGHT_PSUTIL_TRIED'] = '1'
                sys.stdout.flush()
                os.execv(sys.executable, [sys.executable] + sys.argv)
    print('[agent] psutil이 없어 실행할 수 없습니다. 아래 중 맞는 명령으로 설치한 뒤 다시 실행해주세요.\n'
          '  Ubuntu/Debian : sudo apt-get install -y python3-psutil\n'
          '  Rocky/RHEL    : sudo dnf install -y python3-psutil\n'
          '  그 외         : python3 -m pip install psutil')
    sys.exit(1)


def _linux_installed_script():
    return os.path.join(os.path.expanduser('~/.config'), 'InfraSightAgent', 'InfraSightAgent.py')


def _find_agent_processes():
    """이미 실행 중인 다른 에이전트 프로세스 전부 -- 이 프로세스 자신은
    제외. Windows는 exe 이름(InfraSightAgent.exe)으로 찾지만, Linux는
    스크립트라 프로세스 이름 자체가 보통 python/python3이라 cmdline에
    InfraSightAgent.py를 실행 중인지로 찾는다(_is_agent_script_cmdline)."""
    my_pid = os.getpid()
    found = []
    for p in psutil.process_iter(['pid', 'name', 'cmdline']):
        try:
            if p.info['pid'] == my_pid:
                continue
            if IS_WINDOWS:
                if (p.info['name'] or '').lower() == 'infrasightagent.exe':
                    found.append(p)
            else:
                if _is_agent_script_cmdline(p.info['cmdline']):
                    found.append(p)
        except Exception:
            pass
    return found


def another_agent_running():
    """나보다 먼저 시작한(또는 시작 시각을 알 수 없는 -- 다른 로그온 세션)
    다른 에이전트 프로세스가 있으면 True. 나를 띄운 부모 프로세스는 제외."""
    try:
        me = psutil.Process()
        my_start = me.create_time()
        parent = os.getppid()
    except Exception:
        return False
    for p in _find_agent_processes():
        if p.pid == parent:
            continue
        try:
            if p.create_time() <= my_start:
                return True
        except Exception:
            return True
    return False


def _stop_other_running_instances():
    """A stale copy already running from a previous install (old token)
    holds the target exe file locked on Windows, which silently breaks the
    copy below -- this process then falls back to running from wherever it
    was downloaded instead of the stable path, and the *old* process just
    keeps running on its *old* (by now revoked) token forever. This used to
    require manually ending InfraSightAgent.exe in Task Manager before
    reinstalling; now a fresh install (a genuinely different embedded
    token -- see is_fresh_embedded in main()) does it automatically.
    Best-effort: any failure here just means the copy below may fail too,
    same as before this existed."""
    for p in _find_agent_processes():
        try:
            p.terminate()
            p.wait(timeout=3)
        except Exception:
            pass


def relocate_and_relaunch_if_needed(server, token):
    """A one-click installer exe downloaded straight from the dashboard often
    sits in Downloads/Desktop -- fine to run once, but install_startup()
    below points the Windows auto-start entry at *this exact file path*, so
    if the user later deletes or moves it, monitoring silently stops. Copy
    ourselves into the same stable per-user folder the old install script
    used, and hand off to that copy, so auto-start keeps working regardless
    of what happens to the originally-downloaded file. Best-effort: any
    failure here just falls back to running in place.

    server/token used to be passed explicitly as --server/--token on the
    relaunched copy's command line, rather than relying on it to rediscover
    them on its own: that rediscovery works for embedded config (the bytes
    travel with the file copy below) but NOT for a sidecar InfraSightAgent.cfg
    sitting next to the *original* exe -- that file never gets copied
    alongside, so the relaunched copy at the new location would otherwise
    find no config at all and fall back to the interactive prompt, silently
    defeating the whole point of the sidecar file.

    Bug fixed 2026-10-16: a device token on the command line is visible to
    any other local account on the same PC (Task Manager's Command line
    column, `wmic process get commandline`, Process Explorer) for as long as
    this process runs -- a real exposure on a shared/multi-user PC, even
    though it needs local access to begin with. config_path() resolves to
    this SAME target_dir regardless of which copy of the exe is running
    (it's keyed off %LOCALAPPDATA%, not the exe's own path), so writing
    server/token there with save_config() before spawning the copy gets it
    the exact same result (the relaunched copy's own load_config() picks it
    straight up, no args needed) without ever putting the token on a command
    line anyone else on the box can read.

    Linux mirror (2026-10-18, "터미널을 계속 띄워두지 않아도 되게"): the
    one-click InfraSightAgent.py run straight from wherever it was
    downloaded stays attached to whatever terminal/SSH session launched
    it -- closing that session kills the monitoring loop, and until now
    the only way around that was asking the user to remember
    `nohup ... &` by hand, which defeats the point of a one-click
    installer. Same idea as the Windows side: copy to the same stable
    per-user folder config_path() already uses, then launch that copy in
    a brand new OS session with stdio discarded -- `start_new_session=True`
    is Python's cross-platform name for what's really setsid() here, which
    detaches the child from the controlling terminal entirely (the same
    detachment a cron @reboot job already gets for free, just available
    immediately instead of only after the next reboot)."""
    if getattr(sys, 'frozen', False):
        if not IS_WINDOWS:
            return False  # this project never produces a non-Windows frozen build
        target_dir = os.path.join(os.environ.get('LOCALAPPDATA') or os.path.expanduser('~'), 'InfraSightAgent')
        target = os.path.join(target_dir, 'InfraSightAgent.exe')
        current = os.path.abspath(sys.executable)
        if os.path.normcase(current) == os.path.normcase(target):
            return False
        _stop_other_running_instances()
        try:
            os.makedirs(target_dir, exist_ok=True)
            shutil.copy2(current, target)
            if server and token:
                save_config({'server': server, 'token': token})
            subprocess.Popen([target], creationflags=subprocess.CREATE_NO_WINDOW)
            return True
        except Exception as e:
            print('[agent] 파일을 표준 위치로 복사하지 못해 현재 위치에서 계속 실행합니다:', e)
            return False
    if IS_WINDOWS:
        return False  # a non-frozen .py run on Windows (dev/testing) has nothing to relocate
    target = _linux_installed_script()
    target_dir = os.path.dirname(target)
    current = os.path.realpath(__file__)
    if current == os.path.realpath(target):
        return False
    try:
        os.makedirs(target_dir, exist_ok=True)
        # 임시 파일에 다 쓴 뒤 바꿔치기 -- 중간에 실패해도 기존 설치본이 깨지지 않는다
        shutil.copy2(current, target + '.new')
        os.replace(target + '.new', target)
        if server and token:
            save_config({'server': server, 'token': token})
        # 버그 수정(2026-12-20): 기존 에이전트를 멈추지 않아서, 다시 설치해도 새로 띄운 쪽이
        # "이미 실행 중"으로 물러나고 예전 토큰/예전 버전이 계속 돌았다.
        _stop_other_running_instances()
        child = subprocess.Popen([sys.executable, target], start_new_session=True,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            child.wait(timeout=3)
            raise RuntimeError(f'백그라운드 실행이 바로 끝났습니다 (종료 코드 {child.returncode})')
        except subprocess.TimeoutExpired:
            pass   # 3초 뒤에도 살아 있음 = 정상
        print(f'[agent] 백그라운드로 전환했습니다 (이 터미널을 닫아도 계속 실행됩니다): {target}')
        return True
    except Exception as e:
        print('[agent] 파일을 표준 위치로 복사하지 못해 현재 위치(포그라운드)에서 계속 실행합니다:', e)
        return False


def hide_console_window():
    """Hides this process's own console window immediately -- a direct,
    unconditional fallback for any non-interactive run (one-click installer
    with embedded config, or a plain re-run off an already-saved config)
    regardless of whether relocate_and_relaunch_if_needed() above already
    handed off to a separately-hidden copy or fell back to running in place
    (e.g. antivirus blocking the copy, a read-only Desktop/Downloads
    folder, ...). Without this, that fallback path is exactly the visible
    "InfraSight agent reporting to..." window a user hit after double-
    clicking a freshly-downloaded InfraSight-Install.exe -- relocation
    failing silently left the *original* process (the one Explorer already
    gave a console to just by launching it) running the reporting loop
    in full view instead of handing off to a hidden copy.
    GetConsoleWindow() returns NULL if this process has no console at all
    (already detached/hidden, or non-Windows) -- ShowWindow on a NULL
    handle is a documented no-op, not an error."""
    if not IS_WINDOWS:
        return
    try:
        import ctypes
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 0)  # SW_HIDE
    except Exception:
        pass


def _agent_install_dir():
    """config.json이 사는 바로 그 폴더(복사본 exe/py도 relocate_and_
    relaunch_if_needed이 같은 폴더에 둠) -- 디렉터리를 만들지 않고 경로만
    계산한다. config_path()는 "쓰기 전에 폴더가 있는지" 보장해야 해서
    os.makedirs를 호출하지만, uninstall_agent()처럼 "이미 있는지"만 보고
    지우려는 쪽에서 그 side effect를 그대로 쓰면 방금 지운 빈 폴더를
    매번 다시 만들어버려 "이미 제거됨"과 "방금 제거함"을 구분할 수 없게
    된다."""
    base = (os.environ.get('LOCALAPPDATA') or os.path.expanduser('~')) if IS_WINDOWS else os.path.expanduser('~/.config')
    return os.path.join(base, 'InfraSightAgent')


def config_path():
    d = _agent_install_dir()
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, 'config.json')


def load_config():
    try:
        with open(config_path(), 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def save_config(cfg):
    # PC 모드(2단계): 모드와 등록 키를 같이 남겨, 재시작/재배치된 복사본도 PC 모드로
    # 돌고 같은 키로 다시 등록하지 않게 한다.
    if AGENT_MODE:
        cfg = dict(cfg, mode=AGENT_MODE)
        emb = read_embedded_config() or {}
        if emb.get('enroll'):
            cfg['enroll'] = emb['enroll']
    try:
        with open(config_path(), 'w', encoding='utf-8') as f:
            json.dump(cfg, f)
        print(f"[agent] 설정 저장됨: {config_path()}")
    except Exception as e:
        print('[agent] 설정 저장 실패:', e)


def this_executable_command():
    """Command to relaunch this program, whether running as a script or a frozen exe."""
    if getattr(sys, 'frozen', False):
        return [sys.executable]
    return [sys.executable, os.path.abspath(__file__)]


def startup_folder():
    appdata = os.environ.get('APPDATA') or os.path.expanduser('~')
    return os.path.join(appdata, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')


def startup_bat_path():
    # Superseded by startup_vbs_path() below -- kept only so uninstall_startup()
    # can still find and remove a .bat left behind by an older agent version.
    return os.path.join(startup_folder(), 'InfraSightAgent.bat')


def startup_vbs_path():
    return os.path.join(startup_folder(), 'InfraSightAgent.vbs')


# ---------------------------------------------------------------------------
# Windows: 로그인 없이 부팅 시 자동 시작 (예약 작업, S4U)
# 사용자 요청(2026-12-03, "모니터링 사이트 설치 후 재부팅/몇 달 뒤에도 되는지"
# 확인 중 발견): 시작프로그램 폴더 방식은 "그 사용자가 로그인할 때"만 실행돼서,
# 모니터링 대상 서버가 Windows 업데이트 등으로 재부팅된 뒤 아무도 로그인하지
# 않으면 에이전트가 안 떠 그 서버가 "응답 없음"으로 보였다. 모니터링 서버 쪽
# (ops\register-task.ps1)과 같은 방식으로, 예약 작업을 S4U("사용자의 로그온
# 여부에 관계없이 실행", 암호 저장 안 함) + 부팅 시/로그온 시/1분마다 재확인으로
# 등록한다. 등록에는 관리자 권한이 필요해서 설치(원클릭 설치 파일 실행) 때만
# UAC로 한 번 묻고, 거절하면 예전 시작프로그램 방식으로 그대로 동작한다.
# 작업 동작이 에이전트 exe 자체라 MultipleInstances=IgnoreNew로 같은 작업이 두
# 번 뜨지 않고, 이미 다른 경로로 떠 있으면 main()의 중복 실행 방지가 막는다.
STARTUP_TASK_NAME = 'InfraSight Agent'

_REGISTER_TASK_PS1 = r'''
param([string]$Exe, [string]$User, [string]$Name)
$ErrorActionPreference = 'Stop'
try { Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue } catch {}
# 예전 설치본(같은 경로의 exe)이 다른 로그온 세션에서 돌고 있으면 일반 권한으로는
# 못 끄고 파일도 잠겨 있어 새 exe로 교체가 안 된다 -- 관리자 권한인 여기서 정리.
Get-Process InfraSightAgent -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and ($_.Path -eq $Exe) } |
    Stop-Process -Force -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute $Exe -WorkingDirectory (Split-Path $Exe)
# 1분마다 재확인은 2분 뒤부터 -- 지금 바로 돌면 설치 직후(새 exe로 교체하기 전)에
# 예전 exe가 먼저 떠서 파일이 잠겨 교체가 실패할 수 있다.
$triggers = @(
    New-ScheduledTaskTrigger -AtStartup
    New-ScheduledTaskTrigger -AtLogOn -User $User
    New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650)
)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Hidden
$principal = New-ScheduledTaskPrincipal -UserId $User -LogonType S4U -RunLevel Limited
Register-ScheduledTask -TaskName $Name -Action $action -Trigger $triggers -Settings $settings -Principal $principal -Force | Out-Null
exit 0
'''

_UNREGISTER_TASK_PS1 = r'''
param([string]$Name, [string]$Exe)
try { Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue } catch {}
Get-Process InfraSightAgent -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and ($_.Path -eq $Exe) } |
    Stop-Process -Force -ErrorAction SilentlyContinue
try { Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction Stop } catch { exit 1 }
exit 0
'''


def installed_exe_path():
    """원클릭 설치가 자신을 복사해 두는 고정 위치(relocate_and_relaunch_if_needed와 같음)."""
    return os.path.join(_agent_install_dir(), 'InfraSightAgent.exe')


def _decode_task_xml(raw):
    """schtasks /XML 출력 -> 문자열. 파이프로 받으면 UTF-16이 아니라 시스템 코드페이지(한국어 Windows는 CP949)로
    나온다 -- 예전처럼 UTF-8로만 읽으면 사용자 폴더 이름이 한글인 PC에서 경로 비교가 늘 실패해 "등록 안 됨"으로
    보고 시작할 때마다 다시 등록했다(1.9.2에서 확인)."""
    if raw[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return raw.decode('utf-16', 'replace')
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return raw.decode('mbcs' if IS_WINDOWS else 'latin-1', 'replace')


def startup_task_is_s4u(expected_exe=None):
    """'InfraSight Agent' 예약 작업이 로그인 없이 실행(S4U)으로 등록돼 있고, (주면)
    그 exe를 실행하는지. 조회만 하므로 관리자 권한 불필요. 실패하면 False."""
    if not IS_WINDOWS:
        return False
    try:
        r = subprocess.run(['schtasks', '/Query', '/TN', STARTUP_TASK_NAME, '/XML'],
                           capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode != 0:
            return False
        raw = r.stdout
        xml = _decode_task_xml(raw)
        if '<LogonType>S4U</LogonType>' not in xml:
            return False
        if expected_exe and os.path.normcase(expected_exe) not in os.path.normcase(xml):
            return False
        return True
    except Exception:
        return False


# 관리자 권한 없이 등록하는 "이 사용자 전용" 예약 작업 (1.6.0, 2026-12-18 -- 조용한 설치/GPO 배포).
# 로그인한 동안만 돌지만(Interactive) 1분마다 "안 돌고 있으면 실행"이 있어 자동 업데이트 뒤
# 재시작과 비정상 종료 복구가 된다. 예전에는 관리자 권한이 없으면 시작프로그램 폴더(.vbs)뿐이라
# 업데이트로 한 번 종료되면 다음 로그인까지 꺼져 있었다. 실패하면(정책으로 막힘 등) 예전 방식.
#
# 1.9.2 (2026-12-29, 새 현장 "사용자 PC에 중간중간 도스창이 떴다 사라진다"): 이 작업은 로그인한 화면(Interactive)에서
# 돌기 때문에, 콘솔 프로그램인 InfraSightAgent.exe를 직접 실행하면 1분마다 검은 창이 생겼다가 -- 이미 실행 중이라
# 곧바로 종료하면서 -- 사라졌다(설치 직후·자동 업데이트 뒤처럼 에이전트가 이 작업 밖에서 떠 있으면 IgnoreNew가
# 막지 못한다). 상태 아이콘과 같은 방식으로 wscript + .vbs(Run ..., 0)로 실행해 창이 아예 보이지 않게 한다.
# (로그인 없이 실행되는 S4U 작업은 사용자 화면이 아닌 곳에서 돌아 창이 보이지 않으므로 그대로 exe를 실행한다.)
_REGISTER_USER_TASK_PS = (
    "$ErrorActionPreference='Stop'; "
    "$a=New-ScheduledTaskAction -Execute 'wscript.exe' -Argument {arg} -WorkingDirectory {dir}; "
    "$t1=New-ScheduledTaskTrigger -AtLogOn -User {user}; "
    "$t2=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 1) "
    "-RepetitionDuration (New-TimeSpan -Days 3650); "
    "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable "
    "-ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Hidden; "
    "$p=New-ScheduledTaskPrincipal -UserId {user} -LogonType Interactive -RunLevel Limited; "
    "Register-ScheduledTask -TaskName {name} -Action $a -Trigger @($t1,$t2) -Settings $s -Principal $p -Force | Out-Null")


def _ps_literal(v):
    return "'" + str(v).replace("'", "''") + "'"


def startup_task_registered(expected_exe=None):
    """'InfraSight Agent' 예약 작업이 (S4U든 사용자 전용이든) 있고, (주면) 그 exe를 실행하는지."""
    if not IS_WINDOWS:
        return False
    try:
        r = subprocess.run(['schtasks', '/Query', '/TN', STARTUP_TASK_NAME, '/XML'],
                           capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode != 0:
            return False
        raw = r.stdout
        xml = _decode_task_xml(raw)
        return not expected_exe or os.path.normcase(expected_exe) in os.path.normcase(xml)
    except Exception:
        return False


# .vbs는 UTF-16(BOM 포함)으로 쓴다(1.9.2): wscript는 BOM 없는 파일을 ANSI(CP949)로 읽어서, UTF-8로 쓰면
# 사용자 폴더 이름이 한글인 PC(C:\Users\홍길동\...)에서 경로가 깨져 실행되지 않았다.
VBS_ENCODING = 'utf-16'


def _read_vbs(path):
    """지금 방식(UTF-16)으로 읽은 내용, 없거나 예전 방식(UTF-8)이면 None -> 다시 쓰게 된다."""
    try:
        with open(path, 'rb') as f:
            raw = f.read()
        return raw.decode('utf-16') if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else None
    except (OSError, ValueError):
        return None


def agent_run_vbs_path():
    return os.path.join(_agent_install_dir(), 'InfraSightAgent-run.vbs')


def agent_run_vbs_text(exe):
    return f'CreateObject("WScript.Shell").Run """{exe}""", 0, False\r\n'


def write_agent_run_vbs(exe):
    """사용자 전용 예약 작업이 부르는 창 없는 실행 스크립트. 내용이 같으면 그대로 둔다."""
    path, text = agent_run_vbs_path(), agent_run_vbs_text(exe)
    if _read_vbs(path) == text:
        return path
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding=VBS_ENCODING, newline='') as f:
        f.write(text)
    return path


def startup_task_ok(exe):
    """자동 시작 예약 작업이 지금 방식으로 등록돼 있는지: 로그인 없이 실행(S4U, exe 직접) 또는
    사용자 전용(창 없는 .vbs). 1.9.1까지의 사용자 전용 작업(exe 직접 -> 1분마다 창이 깜빡임)은 False."""
    if startup_task_is_s4u(exe):
        return True
    if _read_vbs(agent_run_vbs_path()) != agent_run_vbs_text(exe):
        return False
    return startup_task_registered(agent_run_vbs_path())


def register_user_task(exe):
    """관리자 권한 없이 이 사용자 전용 예약 작업 등록. 성공하면 True."""
    user = os.environ.get('USERDOMAIN', '') + '\\' + os.environ.get('USERNAME', '') if os.environ.get('USERDOMAIN') else os.environ.get('USERNAME', '')
    try:
        vbs = write_agent_run_vbs(exe)
        cmd = _REGISTER_USER_TASK_PS.format(arg=_ps_literal(f'"{vbs}"'), dir=_ps_literal(os.path.dirname(exe)),
                                            user=_ps_literal(user), name=_ps_literal(STARTUP_TASK_NAME))
        r = subprocess.run(['powershell', '-NoProfile', '-Command', cmd], capture_output=True, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        return r.returncode == 0 and startup_task_ok(exe)
    except Exception:
        return False


def _run_elevated_ps1(script_text, args):
    """script_text를 임시 .ps1로 써서 관리자 권한(UAC)으로 실행하고 끝날 때까지
    기다린다. UAC를 거절하거나 실패하면 False. 창은 숨김."""
    import tempfile
    path = os.path.join(tempfile.gettempdir(), f'infrasight-agent-task-{os.getpid()}.ps1')
    try:
        with open(path, 'w', encoding='utf-8-sig') as f:
            f.write(script_text)
        inner = ' '.join(['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', f'"{path}"'] +
                         [f'-{k} "{v}"' for k, v in args.items()])
        outer = (f"$p = Start-Process powershell -Verb RunAs -Wait -PassThru -WindowStyle Hidden "
                 f"-ArgumentList '{inner.replace(chr(39), chr(39) * 2)}'; exit $p.ExitCode")
        r = subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', outer],
                           capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        return r.returncode == 0
    except Exception:
        return False
    finally:
        try:
            os.remove(path)
        except Exception:
            pass


def _remove_startup_folder_entries():
    for p in (startup_vbs_path(), startup_bat_path()):
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception:
            pass


def install_startup(allow_elevate=False):
    _install_startup_core(allow_elevate)
    if IS_WINDOWS:
        install_tray()   # 서버 모드 상태 아이콘 (실패해도 자동 시작/모니터링에는 영향 없음)


def _install_startup_core(allow_elevate=False):
    if not IS_WINDOWS:
        install_startup_linux()
        return
    # 예약 작업(S4U) 방식 -- 설치된 exe(frozen)일 때만. allow_elevate는 사람이
    # 설치 파일을 직접 실행한 경우에만 True: 평소 시작(부팅/로그인)마다 UAC를
    # 띄우면 안 되고, 로그인 없이 실행된 세션에서는 UAC 창을 띄울 화면도 없다.
    if getattr(sys, 'frozen', False):
        exe = installed_exe_path()
        if allow_elevate:
            print('[agent] 재부팅 후 로그인하지 않아도 에이전트가 시작되도록 관리자 권한을 요청합니다 '
                  '(UAC 창에서 "예" -- "아니오"면 로그인 시 시작으로 설치됩니다)...')
            if _run_elevated_ps1(_REGISTER_TASK_PS1, {'Exe': exe, 'User': os.environ.get('USERNAME', ''),
                                                      'Name': STARTUP_TASK_NAME}) and startup_task_is_s4u(exe):
                _remove_startup_folder_entries()
                print(f"[agent] 자동 시작 등록 완료: PC가 켜지면 로그인하지 않아도 시작됩니다 (예약 작업 '{STARTUP_TASK_NAME}')")
                return
            print('[agent] 관리자 권한을 받지 못해 로그인 시 자동 시작으로 등록합니다.')
        elif startup_task_ok(exe):
            # 이미 예약 작업(로그인 없이 실행 S4U 또는 사용자 전용)이 있으면 시작프로그램 항목은 중복.
            # 1.9.1까지의 사용자 전용 작업(exe 직접 실행)은 아래에서 창 없는 방식으로 다시 등록한다.
            _remove_startup_folder_entries()
            return
        if register_user_task(exe):
            _remove_startup_folder_entries()
            print(f"[agent] 자동 시작 등록 완료: 로그인하면 시작되고, 꺼지면 1분 안에 다시 켜집니다 (사용자 예약 작업 '{STARTUP_TASK_NAME}')")
            return
    # 예약 작업을 못 쓰는 경우의 예전 방식 -- 시작프로그램 폴더(관리자 권한 불필요).
    # Uses the per-user Startup folder rather than Task Scheduler: it needs no
    # admin rights and works under locked-down / managed Windows accounts too.
    #
    # A .vbs launcher via WScript.Shell.Run(..., 0, False), not a .bat with
    # `start /min` (the old approach): `/min` only ever asks the shell to
    # *minimize* the newly-created window after the fact -- the console
    # window still gets allocated and can flash or stay visible depending on
    # the exe's build (console- vs GUI-subsystem) and Windows version/timing,
    # exactly the black "InfraSight agent reporting to..." window a user hit
    # after a reboot. WScript.Shell.Run's windowStyle=0 tells Windows never
    # to create the window visible in the first place, which is reliable
    # regardless of how the target exe was built.
    cmd = this_executable_command()
    cmd_str = ' '.join(f'"{c}"' for c in cmd)
    vbs_cmd = cmd_str.replace('"', '""')  # escape for embedding inside a VBScript string literal
    try:
        os.makedirs(startup_folder(), exist_ok=True)
        with open(startup_vbs_path(), 'w', encoding=VBS_ENCODING, newline='') as f:
            f.write(f'CreateObject("WScript.Shell").Run "{vbs_cmd}", 0, False\r\n')
        # Migration cleanup: remove a leftover .bat from an older agent
        # version registered on this same machine, so there's only ever one
        # active Startup entry (and the old visible-window one stops firing).
        if os.path.exists(startup_bat_path()):
            try:
                os.remove(startup_bat_path())
            except Exception:
                pass
        print(f"[agent] Windows 로그인 시 자동 시작 등록 완료 (창 없이 백그라운드 실행): {startup_vbs_path()}")
    except Exception as e:
        print('[agent] 자동 시작 등록 실패:', e)


# ---------------------------------------------------------------------------
# 상태 아이콘 (작업 표시줄 알림 영역, 1.7.0 -- 2026-12-18, 서버 모드)
# 에이전트는 status.json에 자기 상태(InfraSight 연결, CPU/메모리/디스크)를 몇 초마다 남기기만 하고,
# 아이콘은 같은 exe의 복사본(InfraSightTray.exe --tray, agent_tray.py)이 로그인한 화면에서 따로 띄운다.
# 이름이 다른 별도 파일이라 에이전트의 중복 실행 검사/자동 업데이트 교체/종료 대상에 걸리지 않고,
# 아이콘 쪽 실패는 전부 삼켜서 에이전트 보고에는 절대 영향을 주지 않는다.
TRAY_TASK_NAME = 'InfraSight Agent Tray'
TRAY_EXE_NAME = 'InfraSightTray.exe'
_STATUS_LAST_WRITE = 0.0
_REGISTER_TRAY_TASK_PS = (
    "$ErrorActionPreference='Stop'; "
    "$a=New-ScheduledTaskAction -Execute 'wscript.exe' -Argument {arg} -WorkingDirectory {dir}; "
    "$t=New-ScheduledTaskTrigger -AtLogOn -User {user}; "
    "$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
    "-ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew; "
    "$p=New-ScheduledTaskPrincipal -UserId {user} -LogonType Interactive -RunLevel Limited; "
    "Register-ScheduledTask -TaskName {name} -Action $a -Trigger $t -Settings $s -Principal $p -Force | Out-Null")


def local_status_path():
    return os.path.join(_agent_install_dir(), 'status.json')


def tray_exe_path():
    return os.path.join(_agent_install_dir(), TRAY_EXE_NAME)


def tray_vbs_path():
    return os.path.join(_agent_install_dir(), 'InfraSightTray.vbs')


def write_local_status(data, min_interval=5.0, now=None):
    """아이콘이 읽을 status.json을 남긴다 (min_interval초에 한 번). 실패해도 조용히 넘어간다."""
    global _STATUS_LAST_WRITE
    now = time.time() if now is None else now
    if now - _STATUS_LAST_WRITE < min_interval:
        return False
    try:
        path = local_status_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(dict(data, updatedAt=now), f, ensure_ascii=False)
        os.replace(tmp, path)
        _STATUS_LAST_WRITE = now
        return True
    except Exception:
        return False


def status_from_payload(status, payload):
    """보고 내용에서 아이콘에 보일 값만 추린다."""
    if not isinstance(payload, dict):
        return status
    disks = []
    for d in (payload.get('disks') or [])[:6]:
        try:
            disks.append({'mount': d.get('mount'), 'usedPct': d.get('pct'),
                          'freeGB': round((d.get('total') or 0) - (d.get('used') or 0), 1)})
        except Exception:
            pass
    status.update(cpu=payload.get('cpu'), mem=payload.get('mem'), disk=payload.get('disk'), disks=disks)
    return status


def _tray_processes():
    found = []
    for p in psutil.process_iter(['pid', 'name']):
        try:
            if (p.info['name'] or '').lower() == TRAY_EXE_NAME.lower():
                found.append(p)
        except Exception:
            pass
    return found


def _stop_tray():
    for p in _tray_processes():
        try:
            p.kill()
            p.wait(5)
        except Exception:
            pass


def install_tray(allow_pc=False):
    """Windows 설치본: 아이콘 복사본/실행 스크립트/로그인 시 실행 작업을 맞춰 두고, 안 떠 있으면 띄운다.
    매 시작마다 불려도 이미 맞으면 아무것도 바꾸지 않는다. 어떤 실패도 에이전트 동작에 영향 없음.
    PC 모드는 서버가 보고 응답으로 "아이콘 켬"(그룹별 설정)을 줄 때만 allow_pc=True로 부른다."""
    if not IS_WINDOWS or not getattr(sys, 'frozen', False) or (AGENT_MODE == 'pc' and not allow_pc):
        return False
    try:
        src = os.path.abspath(sys.executable)
        dst = tray_exe_path()
        if os.path.normcase(src) == os.path.normcase(dst):
            return False
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        same = os.path.exists(dst) and exe_file_version(dst) == _ver_tuple(AGENT_VERSION) \
            and os.path.getsize(dst) == os.path.getsize(src)
        if not same:
            _stop_tray()
            shutil.copy2(src, dst)
        vbs = f'CreateObject("WScript.Shell").Run """{dst}"" --tray", 0, False\r\n'
        if _read_vbs(tray_vbs_path()) != vbs:
            with open(tray_vbs_path(), 'w', encoding=VBS_ENCODING, newline='') as f:
                f.write(vbs)
        r = subprocess.run(['schtasks', '/Query', '/TN', TRAY_TASK_NAME, '/XML'], capture_output=True,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        raw = r.stdout or b''
        xml = _decode_task_xml(raw)
        if r.returncode != 0 or os.path.normcase(tray_vbs_path()) not in os.path.normcase(xml):
            user = (os.environ.get('USERDOMAIN', '') + '\\' + os.environ.get('USERNAME', '')) if os.environ.get('USERDOMAIN') \
                else os.environ.get('USERNAME', '')
            cmd = _REGISTER_TRAY_TASK_PS.format(arg=_ps_literal(f'"{tray_vbs_path()}"'), dir=_ps_literal(os.path.dirname(dst)),
                                                user=_ps_literal(user), name=_ps_literal(TRAY_TASK_NAME))
            subprocess.run(['powershell', '-NoProfile', '-Command', cmd], capture_output=True, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        if not _tray_processes():
            # 로그인해 있으면 그 화면에 바로 뜬다 (로그인 안 했으면 아무 일 없음 -- 다음 로그인 때 뜸)
            subprocess.run(['schtasks', '/Run', '/TN', TRAY_TASK_NAME], capture_output=True, timeout=30,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        return True
    except Exception as e:
        print('[agent] 상태 아이콘 설정 실패 (모니터링에는 영향 없음):', e)
        return False


def pc_status_from_report(status, rep):
    """PC 모드 1분 보고 -> 아이콘에 보일 값."""
    if not isinstance(rep, dict):
        return status
    disk = rep.get('disk') or {}
    net = rep.get('net') or {}
    lat = rep.get('lat') or {}
    free_pct = disk.get('sysFreePct')
    status.update(
        cpu=(rep.get('cpu') or {}).get('avg'), mem=(rep.get('mem') or {}).get('pct'),
        disk=round(100 - free_pct, 1) if isinstance(free_pct, (int, float)) else None,
        disks=[{'mount': (os.environ.get('SystemDrive') or 'C:') + '\\', 'usedPct': round(100 - free_pct, 1),
                'freeGB': disk.get('sysFreeGB')}] if isinstance(free_pct, (int, float)) else [],
        net={'adapter': net.get('adapter'), 'linkMbps': net.get('linkMbps'),
             'wifiSignal': (net.get('wifi') or {}).get('signalPct') if isinstance(net.get('wifi'), dict) else None,
             'gwMs': lat.get('gwMs'), 'gwLoss': lat.get('gwLoss'), 'inetMs': lat.get('inetMs'), 'inetOk': lat.get('inetOk')})
    return status


def apply_tray_setting(want, applied):
    """서버가 준 아이콘 켬/끔을 반영 (바뀔 때만). 끄면 아이콘도 status.json을 보고 스스로 닫힌다."""
    if want is None or want == applied:
        return applied
    if want:
        install_tray(allow_pc=True)
    elif os.path.exists(tray_exe_path()) or _tray_processes():
        uninstall_tray()
    return want


def uninstall_tray():
    if not IS_WINDOWS:
        return
    _stop_tray()
    try:
        subprocess.run(['schtasks', '/Delete', '/TN', TRAY_TASK_NAME, '/F'], capture_output=True, timeout=30,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    except Exception:
        pass
    for p in (tray_vbs_path(), tray_exe_path()):
        try:
            if os.path.exists(p):
                os.remove(p)
        except Exception:
            pass


def uninstall_startup():
    if not IS_WINDOWS:
        uninstall_startup_linux()
        return
    uninstall_tray()
    # 로그인 없이 실행되는 예약 작업이 있으면 그것도 지운다(관리자 권한 필요 -- UAC).
    # 이 작업으로 떠 있는 에이전트는 다른 로그온 세션이라 일반 권한으로는 못 끄므로
    # 같은 관리자 단계에서 같이 종료한다.
    try:
        exists = subprocess.run(['schtasks', '/Query', '/TN', STARTUP_TASK_NAME], capture_output=True,
                                creationflags=subprocess.CREATE_NO_WINDOW).returncode == 0
    except Exception:
        exists = False
    if exists:
        print(f"[agent] 예약 작업 '{STARTUP_TASK_NAME}'을 지우기 위해 관리자 권한을 요청합니다 (UAC 창에서 \"예\")...")
        if _run_elevated_ps1(_UNREGISTER_TASK_PS1, {'Name': STARTUP_TASK_NAME, 'Exe': installed_exe_path()}):
            print('[agent] 예약 작업 삭제 완료')
        else:
            print(f"[agent] 예약 작업을 지우지 못했습니다 -- 작업 스케줄러에서 '{STARTUP_TASK_NAME}'을 직접 삭제해주세요.")
    try:
        removed = False
        for p in (startup_vbs_path(), startup_bat_path()):
            if os.path.exists(p):
                os.remove(p)
                removed = True
        if os.path.exists(agent_run_vbs_path()):
            os.remove(agent_run_vbs_path())
        if removed:
            print('[agent] 자동 시작 등록 해제 완료')
        else:
            print('[agent] 등록된 자동 시작이 없습니다.')
    except Exception as e:
        print('[agent] 자동 시작 해제 실패:', e)


# Linux had no auto-start at all before this (install_startup() used to just
# print "Windows에서만 지원됩니다" and return) -- after a reboot, monitoring
# silently stopped until someone noticed and re-ran the agent by hand. A
# per-*user* crontab @reboot entry mirrors the Windows Startup-folder
# approach in every way that matters here: no root/sudo needed (crontab -e
# only ever touches the calling user's own table, confirmed -- it cannot
# see or modify root's or any other user's crontab), nothing system-wide
# changes, and it only ever runs this exact command as this same user would
# have run it by hand. The one real limitation -- cron itself must already
# be installed and running, which this never installs or starts -- matches
# the Windows side equally only ever using what's already there (the
# Startup folder mechanism), never touching services.
_CRON_MARKER = '# InfraSightAgent (auto-added -- do not edit this line by hand)'


def _read_user_crontab():
    """Returns the current user's crontab as a list of lines, or [] if there
    is none yet (a nonzero exit from `crontab -l` almost always just means
    "no crontab for this user", not a real error -- there's nothing to
    distinguish further and nothing destructive about treating it as empty)."""
    try:
        result = subprocess.run(['crontab', '-l'], capture_output=True, text=True)
    except FileNotFoundError:
        return None  # cron isn't installed on this system at all
    if result.returncode != 0:
        return []
    return result.stdout.splitlines()


def install_startup_linux():
    cmd_str = ' '.join(shlex.quote(c) for c in this_executable_command())
    cron_line = f'@reboot {cmd_str} >/dev/null 2>&1 {_CRON_MARKER}'
    lines = _read_user_crontab()
    if lines is None:
        print('[agent] crontab 명령을 찾을 수 없습니다 (cron이 설치되어 있지 않은 것 같습니다). '
              '재부팅 시 자동 시작을 쓰려면 cron을 설치해주세요 (예: apt install cron).')
        return
    try:
        lines = [l for l in lines if _CRON_MARKER not in l]  # replace, don't duplicate, on re-run
        lines.append(cron_line)
        new_crontab = '\n'.join(lines) + '\n'
        subprocess.run(['crontab', '-'], input=new_crontab, text=True, check=True)
        print('[agent] 리눅스 재부팅 시 자동 시작 등록 완료 (현재 사용자의 crontab @reboot)')
    except Exception as e:
        print('[agent] 자동 시작 등록 실패:', e)


def uninstall_startup_linux():
    lines = _read_user_crontab()
    if not lines:
        print('[agent] 등록된 자동 시작이 없습니다.')
        return
    new_lines = [l for l in lines if _CRON_MARKER not in l]
    if len(new_lines) == len(lines):
        print('[agent] 등록된 자동 시작이 없습니다.')
        return
    try:
        new_crontab = ('\n'.join(new_lines) + '\n') if new_lines else ''
        subprocess.run(['crontab', '-'], input=new_crontab, text=True, check=True)
        print('[agent] 자동 시작 등록 해제 완료')
    except Exception as e:
        print('[agent] 자동 시작 해제 실패:', e)


def uninstall_agent():
    """요청("윈도우든 리눅스든 설치된 Agent를 깔끔하게 삭제")에 대한
    완전 제거 -- --uninstall-startup은 자동 시작 등록만 지우고 실행 중인
    프로세스나 설치 폴더(복사본 exe/py + config.json, config_path()가
    쓰는 바로 그 폴더)는 그대로 뒀는데, 이건 그 전부를 다룬다:
    1) 자동 시작 해제(uninstall_startup, 플랫폼별 분기는 그 안에서 처리)
    2) 실행 중인 다른 에이전트 프로세스 전부 종료(_stop_other_running_
       instances, 이 프로세스 자신은 제외)
    3) 설치 폴더 삭제

    Windows에서 실행 중인 exe 자신은 파일이 잠겨 있어 바로 못 지운다
    (지우려는 폴더 안의 그 exe로 지금 이 코드가 실행 중인 경우) -- 그
    경우만 짧게 기다렸다 지우는 분리된 cmd 한 줄을 띄워 놓고(그 cmd는
    이 프로세스가 끝난 뒤에 실행됨) 먼저 빠져나간다. 그 외의 모든
    경우(비-frozen 스크립트, 다른 경로의 exe, Linux)는 바로 지운다."""
    uninstall_startup()
    install_dir = _agent_install_dir()
    _stop_other_running_instances()
    remove_canaries()       # 1.11.0: 문서 폴더 등에 만든 미끼 파일
    if IS_WINDOWS and getattr(sys, 'frozen', False):
        my_path = os.path.abspath(sys.executable)
        target = os.path.join(install_dir, 'InfraSightAgent.exe')
        if os.path.normcase(my_path) == os.path.normcase(target):
            try:
                subprocess.Popen(
                    ['cmd', '/c', f'timeout /t 2 /nobreak >nul & rmdir /s /q "{install_dir}"'],
                    creationflags=subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS,
                )
                print(f'[agent] 제거 진행 중 -- 이 창이 닫히면 설치 폴더가 곧 삭제됩니다: {install_dir}')
            except Exception as e:
                print('[agent] 설치 폴더 삭제 예약 실패 -- 직접 지워주세요:', install_dir, e)
            return
    try:
        if os.path.isdir(install_dir):
            shutil.rmtree(install_dir)
            print(f'[agent] 제거 완료: {install_dir}')
        else:
            print('[agent] 설치 폴더가 이미 없습니다 (자동 시작 해제만 적용됨).')
    except Exception as e:
        print('[agent] 설치 폴더 삭제 실패 -- 직접 지워주세요:', install_dir, e)


def prompt_for_config():
    print('=' * 60)
    print(' InfraSight 에이전트 최초 설정')
    print(' (InfraSight 대시보드의 "장비 등록" 화면에서 안내된 값을 입력하세요)')
    print('=' * 60)
    server = input('서버 주소 (예: http://192.168.0.10:5057): ').strip()
    token = input('토큰: ').strip()
    return {'server': server, 'token': token}


def sample_disks():
    """Per-partition usage (more detail pass): disk_usage() can raise for
    unready removable drives (empty CD slot, disconnected network share), so
    each partition is sampled independently -- one bad drive shouldn't blank
    out the rest."""
    out = []
    try:
        parts = psutil.disk_partitions(all=False)
    except Exception:
        parts = []
    for p in parts:
        try:
            u = psutil.disk_usage(p.mountpoint)
        except Exception:
            continue
        out.append({
            'mount': p.mountpoint, 'total': round(u.total / 1_073_741_824, 1),
            'used': round(u.used / 1_073_741_824, 1), 'pct': round(u.percent, 1),
        })
    return out[:12]


def sample_nics(last_nics, dt):
    """Per-interface in/out (more detail pass): mirrors the existing
    aggregate net_in/net_out math, just keyed by interface name instead of
    summed across all of them. Interfaces that only just appeared (no prior
    sample) report 0 for this cycle rather than a misleading spike."""
    out = []
    try:
        current = psutil.net_io_counters(pernic=True)
    except Exception:
        current = {}
    for name, c in current.items():
        prev = last_nics.get(name)
        if prev is None:
            in_mbps = out_mbps = 0.0
        else:
            in_mbps = max((c.bytes_recv - prev.bytes_recv) * 8 / dt / 1_000_000, 0)
            out_mbps = max((c.bytes_sent - prev.bytes_sent) * 8 / dt / 1_000_000, 0)
        if c.bytes_recv or c.bytes_sent:
            out.append({'name': name, 'inMbps': round(in_mbps, 2), 'outMbps': round(out_mbps, 2)})
    out.sort(key=lambda x: x['inMbps'] + x['outMbps'], reverse=True)
    return out[:10], current


def sample_disk_io(last_disk_io, dt):
    """Same cumulative-counter-to-rate shape as sample_nics() above, just
    read_bytes/write_bytes (-> MB/s) and read_count/write_count (-> IOPS)
    instead of bytes_recv/bytes_sent. perdisk=True keys are physical-device
    names (e.g. 'PhysicalDrive0' on Windows), not mountpoints -- kept as a
    separate list from sample_disks()'s per-partition capacity breakdown
    rather than merged into it, since one physical disk can back multiple
    partitions (or vice versa with striping)."""
    out = []
    try:
        current = psutil.disk_io_counters(perdisk=True) or {}
    except Exception:
        current = {}
    for name, c in current.items():
        prev = last_disk_io.get(name)
        if prev is None:
            read_mbps = write_mbps = read_iops = write_iops = 0.0
        else:
            read_mbps = max((c.read_bytes - prev.read_bytes) / dt / 1_048_576, 0)
            write_mbps = max((c.write_bytes - prev.write_bytes) / dt / 1_048_576, 0)
            read_iops = max((c.read_count - prev.read_count) / dt, 0)
            write_iops = max((c.write_count - prev.write_count) / dt, 0)
        out.append({
            'name': name, 'readMBps': round(read_mbps, 2), 'writeMBps': round(write_mbps, 2),
            'readIOPS': round(read_iops, 1), 'writeIOPS': round(write_iops, 1),
        })
    out.sort(key=lambda x: x['readMBps'] + x['writeMBps'], reverse=True)
    return out[:12], current


def sample_users():
    out = []
    try:
        for u in psutil.users():
            out.append({'name': u.name, 'terminal': u.terminal or '-', 'host': u.host or '',
                        'startedAt': int(u.started * 1000)})
    except Exception:
        pass
    return out[:20]


def sample_mem_detail():
    """virtual_memory()'s cached/buffers fields are Linux-only (0/absent on
    Windows) -- reported as None there rather than a misleading 0. available
    and swap are cross-platform and the actually-useful numbers on Windows,
    which is every agent-mode machine in this deployment today."""
    try:
        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
    except Exception:
        return None
    return {
        'totalGB': round(vm.total / 1_073_741_824, 2),
        'availableGB': round(vm.available / 1_073_741_824, 2),
        'cachedGB': round(vm.cached / 1_073_741_824, 2) if hasattr(vm, 'cached') and not IS_WINDOWS else None,
        'buffersGB': round(vm.buffers / 1_073_741_824, 2) if hasattr(vm, 'buffers') and not IS_WINDOWS else None,
        'swapUsedGB': round(sw.used / 1_073_741_824, 2),
        'swapTotalGB': round(sw.total / 1_073_741_824, 2),
        'swapPct': round(sw.percent, 1),
    }


_UNINSTALL_KEYS = [
    (r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', False),
    (r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', False),
    (r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', True),
] if IS_WINDOWS else []
_last_programs_scan_t = 0.0
_cached_programs = []
PROGRAMS_SCAN_INTERVAL_SEC = 300  # installed-programs list barely changes tick to tick


def sample_installed_programs():
    """Cached wrapper around _scan_installed_programs() -- a ~100-300 key
    registry walk every report cycle for a list that changes maybe a few
    times a month is pure waste, so this only actually rescans every
    PROGRAMS_SCAN_INTERVAL_SEC and returns the cached list otherwise."""
    global _last_programs_scan_t, _cached_programs
    now = time.time()
    if now - _last_programs_scan_t >= PROGRAMS_SCAN_INTERVAL_SEC:
        _cached_programs = _scan_installed_programs()
        _last_programs_scan_t = now
    return _cached_programs


def _scan_installed_programs(limit=200):
    """Registry-based (stdlib winreg, no extra dependency): every installed-
    program's uninstall entry lives under one of these three keys --
    HKLM\\...\\Uninstall for 64-bit apps, the WOW6432Node mirror for 32-bit
    apps on a 64-bit OS (a separate physical key, not something registry
    redirection merges for a direct winreg.OpenKey call the way it would for
    a 32-bit *process*), and HKCU\\...\\Uninstall for per-user installs.
    SystemComponent=1 entries are hidden from Add/Remove Programs on
    purpose (runtime redistributables, update packages, etc.) and skipped
    here for the same reason. Sorted by InstallDate (registry's own
    YYYYMMDD string -- already chronologically sortable as plain text) so
    the most recently installed/updated things surface first."""
    if not IS_WINDOWS:
        return []
    out = []
    seen = set()
    for path, is_hkcu in _UNINSTALL_KEYS:
        hive = winreg.HKEY_CURRENT_USER if is_hkcu else winreg.HKEY_LOCAL_MACHINE
        try:
            key = winreg.OpenKey(hive, path)
        except Exception:
            continue
        try:
            i = 0
            while True:
                try:
                    subkey_name = winreg.EnumKey(key, i)
                except OSError:
                    break
                i += 1
                try:
                    sub = winreg.OpenKey(key, subkey_name)
                except Exception:
                    continue
                try:
                    try:
                        name = winreg.QueryValueEx(sub, 'DisplayName')[0]
                    except Exception:
                        continue
                    if not name or name in seen:
                        continue
                    try:
                        if winreg.QueryValueEx(sub, 'SystemComponent')[0]:
                            continue
                    except Exception:
                        pass
                    try:
                        version = winreg.QueryValueEx(sub, 'DisplayVersion')[0]
                    except Exception:
                        version = ''
                    try:
                        publisher = winreg.QueryValueEx(sub, 'Publisher')[0]
                    except Exception:
                        publisher = ''
                    try:
                        install_date = winreg.QueryValueEx(sub, 'InstallDate')[0]
                    except Exception:
                        install_date = ''
                    seen.add(name)
                    out.append({'name': name, 'version': version, 'publisher': publisher, 'installDate': install_date})
                finally:
                    sub.Close()
        finally:
            key.Close()
    out.sort(key=lambda x: x['installDate'] or '', reverse=True)
    return out[:limit]


# Windows-only, same reasoning as sample_services() below. The legacy
# OpenEventLog/ReadEventLog API (still fully supported, not deprecated) is
# simpler and more robust for "give me the last N error/warning records"
# than the newer XML-query EvtQuery API -- no formatted message lookup
# (FormatMessage DLL resolution is the slow, failure-prone part of event
# log reading) is attempted here on purpose; source+eventId+level+time is
# enough to tell someone "go look at this in Event Viewer" without the
# overhead.
_EVENT_LOGS = ('System', 'Application')
_MAX_RECORDS_SCANNED_PER_LOG = 300
_MAX_EVENT_ERRORS_RETURNED = 20
_last_eventlog_scan_t = 0.0
_cached_event_errors = []
EVENTLOG_SCAN_INTERVAL_SEC = 30


def sample_event_errors():
    """Cached wrapper around _scan_event_errors() -- same throttle shape as
    sample_installed_programs() above, just a shorter interval since event
    log errors are more time-sensitive than an installed-programs list."""
    global _last_eventlog_scan_t, _cached_event_errors
    now = time.time()
    if now - _last_eventlog_scan_t >= EVENTLOG_SCAN_INTERVAL_SEC:
        _cached_event_errors = _scan_event_errors()
        _last_eventlog_scan_t = now
    return _cached_event_errors


def _scan_event_errors():
    if not IS_WINDOWS or not WIN32EVTLOG_AVAILABLE:
        return []
    out = []
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    for log_name in _EVENT_LOGS:
        try:
            h = win32evtlog.OpenEventLog(None, log_name)
        except Exception:
            continue
        scanned = 0
        try:
            while scanned < _MAX_RECORDS_SCANNED_PER_LOG:
                events = win32evtlog.ReadEventLog(h, flags, 0)
                if not events:
                    break
                for ev in events:
                    scanned += 1
                    if ev.EventType not in (win32evtlog.EVENTLOG_ERROR_TYPE, win32evtlog.EVENTLOG_WARNING_TYPE):
                        continue
                    out.append({
                        'log': log_name,
                        'level': 'error' if ev.EventType == win32evtlog.EVENTLOG_ERROR_TYPE else 'warning',
                        'source': ev.SourceName,
                        'eventId': ev.EventID & 0xFFFF,
                        'time': int(ev.TimeGenerated.timestamp() * 1000),
                    })
                if scanned >= _MAX_RECORDS_SCANNED_PER_LOG:
                    break
        except Exception:
            pass
        finally:
            try:
                win32evtlog.CloseEventLog(h)
            except Exception:
                pass
    out.sort(key=lambda x: x['time'], reverse=True)
    return out[:_MAX_EVENT_ERRORS_RETURNED]


def sample_services():
    """Windows auto-start services that aren't running (service/daemon-status
    pass): reporting all ~200 services every cycle would be noise -- a
    service set to start automatically but not currently running is the
    actionable anomaly worth surfacing, so only that subset (plus a running/
    total count for context) goes in the payload. Windows-only: psutil has
    no win_service_iter() equivalent on Linux/Mac."""
    if not IS_WINDOWS:
        return {'running': 0, 'total': 0, 'stoppedAutoStart': []}
    running = 0
    total = 0
    anomalies = []
    try:
        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict()
            except Exception:
                continue
            total += 1
            if info.get('status') == 'running':
                running += 1
            elif info.get('start_type') == 'automatic':
                anomalies.append({'name': info.get('display_name') or info.get('name'), 'status': info.get('status')})
    except Exception:
        pass
    return {'running': running, 'total': total, 'stoppedAutoStart': anomalies[:30]}


def sample(last_net, last_net_t, last_nics, last_disk_io):
    cpu = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory().percent
    try:
        disk = psutil.disk_usage('C:\\' if IS_WINDOWS else '/').percent
    except Exception:
        disk = 0.0
    now = time.time()
    net = psutil.net_io_counters()
    dt = max(now - last_net_t, 0.5)
    net_in = max((net.bytes_recv - last_net.bytes_recv) * 8 / dt / 1_000_000, 0)
    net_out = max((net.bytes_sent - last_net.bytes_sent) * 8 / dt / 1_000_000, 0)
    nics, current_nics = sample_nics(last_nics, dt)
    disk_io, current_disk_io = sample_disk_io(last_disk_io, dt)
    try:
        load = os.getloadavg()[0]
    except Exception:
        load = round(cpu / 25, 2)
    uptime_days = round((time.time() - psutil.boot_time()) / 86400, 1)
    ncpu = psutil.cpu_count() or 1
    procs = []
    for p in psutil.process_iter(['name', 'cpu_percent', 'memory_percent']):
        try:
            info = p.info
            procs.append({
                'name': info.get('name') or '-',
                'pct': round((info.get('cpu_percent') or 0.0) / ncpu, 1),
                'memPct': round(info.get('memory_percent') or 0.0, 1),
            })
        except Exception:
            pass
    procs.sort(key=lambda x: x['pct'], reverse=True)
    payload = {
        'cpu': round(cpu, 1), 'mem': round(mem, 1), 'disk': round(disk, 1),
        'netIn': round(net_in, 2), 'netOut': round(net_out, 2),
        'load': round(load, 2), 'uptime': uptime_days, 'procs': procs[:12],
        'disks': sample_disks(), 'nics': nics, 'services': sample_services(),
        'diskIO': disk_io, 'users': sample_users(), 'memDetail': sample_mem_detail(),
        'installedPrograms': sample_installed_programs(), 'eventErrors': sample_event_errors(),
        # Agent management pass: version/OS/start time are static per-process
        # (constant every report -- the server only needs the latest one),
        # lastError carries forward whatever the most recent local exception
        # was until a newer one replaces it, so it's visible even on a report
        # cycle that itself succeeded.
        'version': AGENT_VERSION, 'os': platform.platform(), 'startedAt': int(_START_TIME * 1000),
        'lastError': _LAST_ERROR,
        # 신규(2026-10-17, "재전송 방지") -- 이 보고가 만들어진 시각(이
        # 에이전트 PC 기준). 서버가 이 값과 자기 시계를 비교해서, 가로챈
        # 토큰+페이로드를 나중에 그대로 다시 보내는 재전송 공격을 몇 분
        # 이상 지난 요청은 거부하는 식으로 막는다 -- 구버전 에이전트(이
        # 필드가 없음)는 그 검사를 그냥 건너뛰므로 하위 호환됨.
        'ts': int(time.time() * 1000),
    }
    return payload, net, now, current_nics, current_disk_io


# ---------------------------------------------------------------- 통신 암호화 --
# 1.9.0(2026-12-20): 서버와 https로 통신한다. 서버가 자기 인증 기관(CA) 인증서를 보고 응답이나 설치
# 파일로 알려주면 tls.json에 저장하고, 그 기관이 발급한 인증서만 믿는다(PC에 인증서를 설치할 필요 없음).
# https가 안 되면 http로 돌아가 보고를 이어가고 10분 뒤 다시 시도한다. 서버가 "암호화되지 않은 통신
# 거부"를 켜면(only) http로 돌아가지 않는다. https로 한 번이라도 성공한 뒤에는, http 응답으로 온
# tls 정보는 무시한다(중간에서 가짜 인증 기관으로 바꿔치기하는 것을 막음). 서버의 인증 기관이
# 바뀌었으면 서버에서 새로 받은 설치 파일을 다시 실행하면 된다.
TLS_RETRY_SEC = 600
_TLS = {'loaded': False, 'cfg': None, 'ctx': None, 'retryAt': 0.0, 'err': None, 'secure': None}


def _tls_path():
    return os.path.join(_agent_install_dir(), 'tls.json')


def _tls_fp(url, ca):
    import hashlib
    return hashlib.sha256((url + '\n' + ca).encode('utf-8')).hexdigest()[:16]


def _tls_make_context(ca):
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)     # 인증서 + 주소 확인이 기본으로 켜져 있다
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cadata=ca)
    return ctx


def _tls_valid(t):
    return (isinstance(t, dict) and isinstance(t.get('url'), str) and t['url'].startswith('https://')
            and isinstance(t.get('ca'), str) and 'BEGIN CERTIFICATE' in t['ca'] and len(t['ca']) < 20000)


def _tls_cfg():
    if not _TLS['loaded']:
        _TLS['loaded'] = True
        try:
            with open(_tls_path(), 'r', encoding='utf-8') as f:
                t = json.load(f)
            if _tls_valid(t):
                _TLS['cfg'] = t
        except (OSError, ValueError):
            pass
    return _TLS['cfg']


def _tls_store(cfg):
    _TLS.update(loaded=True, cfg=cfg, ctx=None, retryAt=0.0, err=None)
    try:
        os.makedirs(_agent_install_dir(), exist_ok=True)
        tmp = _tls_path() + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f)
        os.replace(tmp, _tls_path())
    except OSError as e:
        print('[agent] 암호화 통신 설정 저장 실패:', e)


def tls_offer(t, secure):
    """서버가 알려준 tls={url, ca, only} 반영. secure는 그 응답이 https로 왔는지."""
    cur = _tls_cfg()
    if not _tls_valid(t) or (cur and cur.get('ok') and not secure):
        return
    try:
        _tls_make_context(t['ca'])
    except Exception as e:
        _TLS['err'] = f'인증 기관 정보 오류: {e}'[:200]
        return
    same = bool(cur) and _tls_fp(cur['url'], cur['ca']) == _tls_fp(t['url'], t['ca'])
    only = bool(t.get('only')) and secure      # http로 온 "거부" 지시는 믿지 않는다
    if same and bool(cur.get('only')) == only:
        return
    _tls_store({'url': t['url'].rstrip('/'), 'ca': t['ca'], 'only': only, 'ok': bool(same and cur.get('ok'))})


def tls_from_installer(cfg):
    """설치 파일에 들어 있는 tls 정보. 이미 설치된 위치에서 다시 시작할 때는 그 뒤에 서버가 알려준 값을
    유지하고, 새 설치 파일을 실행했을 때(다시 설치)만 설치 파일의 값으로 바꾼다."""
    t = (cfg or {}).get('tls')
    if not _tls_valid(t):
        return
    me = sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(__file__)
    installed = (os.path.normcase(os.path.dirname(os.path.realpath(me)))
                 == os.path.normcase(os.path.realpath(_agent_install_dir())))
    if installed and _tls_cfg():
        return
    _tls_store({'url': t['url'].rstrip('/'), 'ca': t['ca'], 'only': bool(t.get('only')), 'ok': False})


def tls_report():
    """보고에 싣는 현재 상태 -- 서버가 새로 알려줄 것이 있는지 판단하고 화면에 보여준다."""
    c = _tls_cfg()
    return {'fp': _tls_fp(c['url'], c['ca']) if c else None, 'only': bool(c and c.get('only')), 'err': _TLS['err']}


def server_open(server, path, payload, timeout):
    """서버에 JSON POST -> (응답, https 여부). https 먼저, 안 되면(only가 아니면) http."""
    import urllib.error
    data, headers = json.dumps(payload).encode('utf-8'), {'Content-Type': 'application/json'}
    c = _tls_cfg()
    if c and (c.get('only') or time.time() >= _TLS['retryAt']):
        try:
            if _TLS['ctx'] is None:
                _TLS['ctx'] = _tls_make_context(c['ca'])
            resp = urllib.request.urlopen(urllib.request.Request(c['url'] + path, data=data, headers=headers, method='POST'),
                                          timeout=timeout, context=_TLS['ctx'])
            if not c.get('ok'):
                _tls_store(dict(c, ok=True))
            _TLS.update(err=None, secure=True)
            return resp, True
        except urllib.error.HTTPError:
            raise            # 서버까지는 암호화로 닿았다 -- 통신 방식 문제가 아님
        except Exception as e:
            _TLS['err'] = f'https 연결 실패: {e}'[:200]
            _TLS['retryAt'] = time.time() + TLS_RETRY_SEC
            if c.get('only'):
                raise
    _TLS['secure'] = False
    try:
        return urllib.request.urlopen(urllib.request.Request(server.rstrip('/') + path, data=data, headers=headers,
                                                             method='POST'), timeout=timeout), False
    except urllib.error.HTTPError as e:
        if e.code == 403:    # 서버가 암호화되지 않은 통신을 거부함 -- 함께 온 정보로 다음 보고부터 https
            try:
                r = json.loads(e.read().decode('utf-8'))
                tls_offer(r.get('tls'), False)
                if r.get('error') == 'tls_required':
                    _TLS['retryAt'] = 0.0      # 10분 대기 중이었어도 바로 https를 다시 시도
            except (ValueError, AttributeError, OSError):
                pass
        raise


def _http_post_json(server, path, payload, timeout=10):
    resp, secure = server_open(server, path, payload, timeout)
    with resp:
        body = resp.read()
    try:
        out = json.loads(body.decode('utf-8') or '{}')
    except Exception:
        return {}
    if isinstance(out, dict) and out.get('tls'):
        tls_offer(out['tls'], secure)
    return out


def run(server, token, interval):
    print(f"InfraSight agent reporting to {server} every {interval}s. 이 창을 닫으면 보고가 멈춥니다. (Ctrl+C 종료)")

    psutil.cpu_percent(interval=None)
    for p in psutil.process_iter(['name']):
        try:
            p.cpu_percent(None)
        except Exception:
            pass
    last_net = psutil.net_io_counters()
    last_net_t = time.time()
    try:
        last_nics = psutil.net_io_counters(pernic=True)
    except Exception:
        last_nics = {}
    try:
        last_disk_io = psutil.disk_io_counters(perdisk=True) or {}
    except Exception:
        last_disk_io = {}
    time.sleep(1)

    global _LAST_ERROR
    status = {'mode': 'server', 'server': server, 'version': AGENT_VERSION, 'hostname': platform.node(),
              'pid': os.getpid(), 'startedAt': time.time(), 'lastOkAt': None, 'lastError': None, 'lastErrorAt': None}
    while True:
        payload = None
        try:
            payload, last_net, last_net_t, last_nics, last_disk_io = sample(last_net, last_net_t, last_nics, last_disk_io)
            payload['token'] = token
            payload['tls'] = tls_report()
            _http_post_json(server, '/api/agent/report', payload, timeout=5)
            status['lastOkAt'] = time.time()
            status['secure'] = _TLS['secure']
        except Exception as e:
            print('[agent] report failed:', e)
            _LAST_ERROR = str(e)[:300]
            status['lastError'], status['lastErrorAt'] = str(e)[:200], time.time()
        try:
            write_local_status(status_from_payload(status, payload))   # 상태 아이콘용 (실패해도 무시)
        except Exception:
            pass
        time.sleep(interval)


# ===========================================================================
# PC 모드 (PC 찾기 2단계, 2026-12-10)
# 사용자 요청: "사용자 PC 상태 때문에 문제가 발생할 수 있잖아, 이것까지 확인".
# 같은 InfraSightAgent.exe가 설정의 mode='pc'면 서버용(3초마다 전체 지표) 대신
# 가벼운 PC 모드로 돈다 -- 500대 규모라:
#   - 5초마다 CPU/메모리/디스크만 로컬에서 재고, 1분마다 요약(평균/최대)을 한 번 보고
#   - 게이트웨이 ping / 서버 TCP 연결 / 인터넷 TCP 연결 시간, 무선 신호, 랜 속도도 1분마다
#   - "느려진 순간 자동 기록": CPU·메모리·디스크가 30초 넘게 90% 이상이거나 게이트웨이
#     응답이 연속으로 나쁘면 그 순간의 상위 프로세스를 이벤트로 남김(종류별 10분에 1번)
#   - 전체 점검: 사이트의 "지금 점검" 또는 바탕화면 "InfraSight 네트워크 점검" 바로가기
#     (DNS 조회 시간, ping 4회, 프록시, 최근 Windows 오류, 상위 프로세스 등)
# 수집하지 않는 것: 화면, 파일 내용, 방문 사이트, 창 제목 -- 프로세스는 이름만.
# 등록: 서버가 내려준 설치 파일에 공용 등록 키(enroll)가 들어 있어, 처음 실행 때
# /api/pc-agent/enroll로 스스로 등록하고 이 PC 전용 토큰을 받는다.
AGENT_MODE = None   # 'pc' 이면 PC 모드
PC_REPORT_INTERVAL = 60
PC_SAMPLE_SEC = 5
PC_SPIKE_SAMPLES = 6        # 6 x 5초 = 30초
PC_SPIKE_PCT = 90
PC_EVENT_COOLDOWN_SEC = 600
PC_GW_BAD_MS = 100
INTERNET_TEST = ('1.1.1.1', 443)
_OUT_ENC = 'oem' if IS_WINDOWS else 'utf-8'

# PC 보안 상태 점검 (제로 트러스트, 2026-12-18) -- 백신/방화벽/Windows 업데이트/BitLocker/
# OS 버전/설치 프로그램을 몇 시간에 한 번 읽어 1분 보고에 한 번 실어 보낸다. 값(사실)만 보내고
# 판정(기준 일수, OS 지원 종료일, 금지 프로그램)은 서버(collector/pc_security.py)가 한다.
# 전부 일반 사용자 권한으로 읽을 수 있는 것만 쓴다(관리자 권한 필요한 Get-BitLockerVolume 대신
# 탐색기 속성으로 BitLocker 상태를 읽는 식). 백신 오탐을 피하려고 -EncodedCommand/
# -ExecutionPolicy Bypass 없이 평문 -Command로 실행한다(그래서 스크립트에 큰따옴표를 쓰지 않음).
POSTURE_INTERVAL_SEC = 6 * 3600
POSTURE_FIRST_DELAY_SEC = 90
_POSTURE_PS = r'''
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$r = [ordered]@{}
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
if ($cv) {
  $b = 0; [void][int]::TryParse([string]$cv.CurrentBuild, [ref]$b)
  $prod = [string]$cv.ProductName
  if ($b -ge 22000 -and $prod -like 'Windows 10*') { $prod = $prod -replace '^Windows 10', 'Windows 11' }
  $r.os = [ordered]@{ product = $prod; edition = [string]$cv.EditionID; displayVersion = [string]$cv.DisplayVersion; build = $b; ubr = [int]$cv.UBR }
}
$av = @()
foreach ($p in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)) {
  if (-not $p) { continue }
  $s = [int]$p.productState
  $av += [ordered]@{ name = [string]$p.displayName; enabled = ((($s -shr 12) -band 0xF) -eq 1); upToDate = ((($s -shr 4) -band 0xF) -eq 0) }
}
$r.av = $av
$m = Get-MpComputerStatus
if ($m) { $r.defender = [ordered]@{ tamper = [bool]$m.IsTamperProtected; rtp = [bool]$m.RealTimeProtectionEnabled; enabled = [bool]$m.AntivirusEnabled; sigAgeDays = [int]$m.AntivirusSignatureAge } }
$mp = Get-MpPreference
if ($m -and $m.AntivirusEnabled -and $mp) { $r.protect = [ordered]@{ folder = [int]$mp.EnableControlledFolderAccess; pua = [int]$mp.PUAProtection; network = [int]$mp.EnableNetworkProtection } }
$fw = @()
try { foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) { $fw += [ordered]@{ name = [string]$p.Name; enabled = ([string]$p.Enabled -eq 'True') } } } catch {}
if ($fw.Count -eq 0) {
  foreach ($n in 'DomainProfile','StandardProfile','PublicProfile') {
    $k = Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\' + $n)
    if ($k -and $k.EnableFirewall -ne $null) { $fw += [ordered]@{ name = $n; enabled = ([int]$k.EnableFirewall -eq 1) } }
  }
}
$r.firewall = $fw
$f3 = @()
foreach ($p in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct)) {
  if (-not $p) { continue }
  $s = [int]$p.productState
  $f3 += [ordered]@{ name = [string]$p.displayName; enabled = ((($s -shr 12) -band 0xF) -eq 1) }
}
$r.firewall3rd = $f3
$last = $null
try {
  $se = New-Object -ComObject Microsoft.Update.Session
  $hs = $se.CreateUpdateSearcher()
  $cnt = $hs.GetTotalHistoryCount()
  if ($cnt -gt 0) {
    foreach ($e in @($hs.QueryHistory(0, [Math]::Min($cnt, 100)))) {
      if ($e.ResultCode -eq 2 -and $e.Operation -eq 1 -and $e.Title -notmatch 'Defender|Security Intelligence|Antimalware|Malicious Software Removal|보안 인텔리전스|정의 업데이트|악성 소프트웨어 제거') {
        if (-not $last -or $e.Date -gt $last) { $last = $e.Date }
      }
    }
  }
} catch {}
$hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
if ($hf.Count -gt 0) { $d = [datetime]$hf[0].InstalledOn; if (-not $last -or $d -gt $last) { $last = $d } }
if ($last) { $r.lastUpdate = $last.ToString('yyyy-MM-dd') }
try {
  $sh = New-Object -ComObject Shell.Application
  $v = $sh.NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
  if ($v -ne $null) { $r.bitlocker = [int]$v }
} catch {}
$r | ConvertTo-Json -Depth 5 -Compress
'''


def collect_posture():
    """PC 보안 상태(사실 값) -- Windows 전용. 실패한 항목은 빠진 채로 보낸다(서버가 '확인 불가'로 표시)."""
    if not IS_WINDOWS:
        return None
    res = {}
    try:
        r = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', _POSTURE_PS],
                           capture_output=True, timeout=180, creationflags=subprocess.CREATE_NO_WINDOW)
        out = r.stdout.decode('utf-8', errors='replace').strip().lstrip('\ufeff')
        start = out.find('{')
        if start >= 0:
            res = json.loads(out[start:])
        else:
            res = {'error': (r.stderr.decode('utf-8', errors='replace').strip() or 'no output')[:300]}
    except Exception as e:
        res = {'error': f'{type(e).__name__}: {e}'[:300]}
    try:
        res['programs'] = [p['name'] for p in _scan_installed_programs(limit=1500)]
    except Exception:
        pass
    res['collectedAt'] = int(time.time() * 1000)
    return res


def _run_text(args, timeout=10):
    try:
        r = subprocess.run(args, capture_output=True, text=True, encoding=_OUT_ENC, errors='replace', timeout=timeout,
                           creationflags=subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0)
        return r.stdout or ''
    except Exception:
        return ''


def machine_id():
    try:
        if IS_WINDOWS:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Cryptography', 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                return str(winreg.QueryValueEx(k, 'MachineGuid')[0])
        with open('/etc/machine-id') as f:
            return f.read().strip()
    except Exception:
        return None


def default_route():
    """(게이트웨이, 이 PC의 IP) -- 기본 경로 중 metric이 가장 낮은 것."""
    gw = local_ip = None
    if IS_WINDOWS:
        import re
        best = None
        for m in re.finditer(r'^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)',
                             _run_text(['route', 'print', '-4', '0.0.0.0']), re.M):
            if best is None or int(m.group(3)) < best[2]:
                best = (m.group(1), m.group(2), int(m.group(3)))
        if best:
            gw, local_ip = best[0], best[1]
    else:
        out = _run_text(['ip', 'route', 'show', 'default']).split()
        if 'via' in out:
            gw = out[out.index('via') + 1]
    if not local_ip:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('8.8.8.8', 80))
            local_ip = s.getsockname()[0]
        except Exception:
            pass
        finally:
            s.close()
    return gw, local_ip


def active_nic(local_ip):
    """이 IP를 가진 랜카드 -> {name, mac, linkMbps}."""
    import socket
    try:
        for name, addrs in psutil.net_if_addrs().items():
            if any(a.family == socket.AF_INET and a.address == local_ip for a in addrs):
                mac = next((a.address for a in addrs if a.family == psutil.AF_LINK), None)
                st = psutil.net_if_stats().get(name)
                return {'name': name, 'mac': (mac or '').replace('-', ':').lower() or None,
                        'linkMbps': (st.speed or None) if st else None}
    except Exception:
        pass
    return {'name': None, 'mac': None, 'linkMbps': None}


def wifi_info():
    """Windows 무선 연결 정보(netsh, 한글/영문 출력 모두). 무선이 아니면 None."""
    if not IS_WINDOWS:
        return None
    import re
    out = _run_text(['netsh', 'wlan', 'show', 'interfaces'], timeout=6)
    sig = re.search(r'(?:Signal|신호)\s*:\s*(\d+)\s*%', out)
    if not sig:
        return None
    ssid = re.search(r'^\s*SSID\s*:\s*(.*)$', out, re.M)
    rx = re.search(r'(?:Receive rate|수신 속도)\s*\(Mbps\)\s*:\s*([\d.]+)', out)
    tx = re.search(r'(?:Transmit rate|전송 속도)\s*\(Mbps\)\s*:\s*([\d.]+)', out)
    return {'ssid': ssid.group(1).strip() if ssid else None, 'signalPct': int(sig.group(1)),
            'rxRateMbps': float(rx.group(1)) if rx else None, 'txRateMbps': float(tx.group(1)) if tx else None}


def ping_stats(host, count=1, timeout_ms=1000):
    """-> (평균 ms 또는 None, 손실 %)."""
    import re
    if not host:
        return None, None
    args = ['ping', '-n', str(count), '-w', str(timeout_ms), host] if IS_WINDOWS else ['ping', '-c', str(count), '-W', str(max(1, timeout_ms // 1000)), host]
    out = _run_text(args, timeout=count * (timeout_ms / 1000 + 1) + 3)
    times = [float(x) for x in re.findall(r'(?:time|시간)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms', out, re.I)]
    ok = len(times)
    loss = round((count - ok) / count * 100) if count else None
    return (round(sum(times) / ok, 1) if ok else None), loss


def tcp_ms(host, port, timeout=2.0):
    import socket
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def top_processes(n=5):
    """1초 동안의 프로세스별 CPU(전체 대비 %)와 메모리(MB) 상위 n개 -- 이름만 수집."""
    procs = []
    for p in psutil.process_iter(['name', 'memory_info']):
        try:
            p.cpu_percent(None)
            procs.append(p)
        except Exception:
            pass
    time.sleep(1)
    ncpu = psutil.cpu_count() or 1
    rows = []
    for p in procs:
        try:
            name = p.info.get('name') or '?'
            if name in ('System Idle Process', 'Idle'):
                continue
            rows.append({'name': name, 'cpu': round(p.cpu_percent(None) / ncpu, 1),
                         'memMB': round((p.info['memory_info'].rss if p.info.get('memory_info') else 0) / 1048576)})
        except Exception:
            pass
    return {'topCpu': sorted(rows, key=lambda r: -r['cpu'])[:n], 'topMem': sorted(rows, key=lambda r: -r['memMB'])[:n],
            'processCount': len(rows)}


def _system_drive_free():
    try:
        root = (os.environ.get('SystemDrive', 'C:') + '\\') if IS_WINDOWS else '/'
        u = psutil.disk_usage(root)
        return round(100 - u.percent, 1), round(u.free / 1073741824, 1)
    except Exception:
        return None, None


def _logged_in_user():
    try:
        users = psutil.users()
        if users:
            return users[0].name
    except Exception:
        pass
    return os.environ.get('USERNAME') or os.environ.get('USER')


# ---------------------------------------------------------------- PC 위험 감시 (1.10.0, 2026-12-31)
# 사용자 요청: "에이전트로 PC에 악성코드나 악성 프로그램, 랜섬웨어 ... 감시" 1단계 = 보기만.
# 에이전트는 일반 사용자 권한이라 백신을 대신하지 않는다: 백신(Defender)이 남긴 기록, 백신이 켜져 있는지, 금지
# 프로그램 실행, 새로 등록된 자동 실행, 악성 IP와의 통신을 보고 "사실"만 보낸다. 위험한지는 서버(collector/pc_watch.py)가 정한다.
# 직원 PC라서 해당하는 것만 보낸다 -- 실행한 프로그램 전체나 접속한 주소 전체는 서버로 보내지 않는다.
# 서버가 보고 응답에 watch를 실어 줄 때만 동작한다(옛 서버에서는 아무것도 하지 않음).
WATCH_SEC = 20
WATCH_LOG_SEC = 60
WATCH_AUTORUN_SEC = 1800
WATCH_REPEAT_SEC = 3600
WATCH_MAX_QUEUE = 200
WATCH_DEFENDER_LOG = 'Microsoft-Windows-Windows Defender/Operational'
# 탐지 1006/1116, 치료 1007/1117, 치료 실패 1008/1118/1119, 의심 행동 1015, 실시간 보호 등 끔 5001/5010/5012,
# 설정 변경 5007(제외 항목 추가만 보냄), 랜섬웨어 보호(제어된 폴더 액세스)가 막음 1123
WATCH_DEFENDER_IDS = (1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119, 1123, 5001, 5007, 5010, 5012)
_WATCH_SIGN_PS = r'''
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$out = @()
foreach ($p in ($env:INFRASIGHT_WATCH_PATHS -split '\|')) {
  if (-not $p) { continue }
  $t = $p
  if ($p -like '*.lnk') { $t = [string](New-Object -ComObject WScript.Shell).CreateShortcut($p).TargetPath }
  $o = [ordered]@{ path = $p; target = $t; exists = [bool]($t -and (Test-Path -LiteralPath $t)) }
  if ($o.exists) { $s = Get-AuthenticodeSignature -LiteralPath $t; $o.sig = [string]$s.Status; if ($s.SignerCertificate) { $o.signer = $s.SignerCertificate.GetNameInfo('SimpleName', $false) } }
  $out += $o
}
ConvertTo-Json -InputObject @($out) -Compress
'''


def antivirus_health():
    """Windows 보안 센터가 보는 백신 상태 -> 'good' / 'poor'(꺼짐·오래됨) / 'snooze' / None(알 수 없음). 알약 같은 다른 백신도 포함."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        h = ctypes.c_int(-1)
        if ctypes.windll.wscapi.WscGetSecurityProviderHealth(4, ctypes.byref(h)) != 0:
            return None
        return {0: 'good', 2: 'poor', 3: 'snooze'}.get(h.value)
    except Exception:
        return None


def parse_defender_events(xml):
    """wevtutil XML(이벤트가 이어 붙은 것) -> [{'id','rec','ts','data'}], 오래된 것부터."""
    import re
    import xml.etree.ElementTree as ET
    from datetime import datetime, timezone
    out = []
    for block in re.findall(r'<Event [\s\S]*?</Event>', xml or ''):
        try:
            root = ET.fromstring(re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', block))
            ns = {'e': root.tag[1:].split('}')[0]}
            sysn = root.find('e:System', ns)
            when = sysn.find('e:TimeCreated', ns).get('SystemTime')
            ts = datetime.strptime(when[:19], '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
            data = {d.get('Name'): (d.text or '').strip()[:400] for d in root.findall('e:EventData/e:Data', ns) if d.get('Name')}
            out.append({'id': int(sysn.find('e:EventID', ns).text), 'rec': int(sysn.find('e:EventRecordID', ns).text), 'ts': int(ts * 1000), 'data': data})
        except Exception:
            continue
    return sorted(out, key=lambda e: e['rec'])


def defender_watch_event(ev):
    """Defender 기록 1건 -> 보낼 이벤트 또는 None(보낼 필요 없는 설정 변경)."""
    d, i = ev['data'], ev['id']
    if i in (5001, 5010, 5012):
        return {'kind': 'avoff', 'key': 'avoff:defender', 'ts': ev['ts'], 'data': {'eventId': i}}
    if i == 5007:
        new = d.get('New Value') or ''
        if '\\Exclusions\\' not in new:
            return None
        what = new.split('\\Exclusions\\', 1)[1].rsplit(' = ', 1)[0]
        return {'kind': 'exclusion', 'key': 'exclusion:' + what.lower(), 'ts': ev['ts'], 'data': {'what': what}}
    if i == 1123:
        return {'kind': 'ransom', 'key': 'ransom:' + (d.get('Process Name') or '?').lower(), 'ts': ev['ts'],
                'data': {'path': d.get('Path'), 'process': d.get('Process Name'), 'user': d.get('User')}}
    data = {'eventId': i, 'threat': d.get('Threat Name'), 'severity': d.get('Severity Name'), 'category': d.get('Category Name'), 'path': d.get('Path'),
            'process': d.get('Process Name'), 'user': d.get('Detection User') or d.get('User'), 'action': d.get('Action Name'), 'error': d.get('Error Code')}
    key = d.get('Detection ID') or f"{d.get('Threat Name')}|{d.get('Path')}"
    return {'kind': 'malware', 'key': 'malware:' + key, 'ts': ev['ts'], 'data': {k: v for k, v in data.items() if v}}


def autorun_key(where, name, command):
    """같은 항목인지 비교하는 이름표. 프로그램이 업데이트되며 바뀌는 버전·GUID·계정 번호는 지워서 매번 "새 항목"이 되지 않게 한다."""
    import re
    s = f'{where}|{name}|{command}'.lower()
    s = re.sub(r'\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?', '#', s)
    s = re.sub(r's-1-5-21(-\d+)+', '#', s)
    s = re.sub(r'\d+(\.\d+)+', '#', s)
    return re.sub(r'_[0-9a-f]{4,8}(?=\||$)', '_#', s)


def autorun_exe(command):
    """자동 실행 명령에서 파일 경로만."""
    import re
    c = os.path.expandvars(str(command or '').strip())
    if c.lower().startswith('\\systemroot\\'):
        c = os.path.expandvars('%SystemRoot%') + c[11:]
    elif c.lower().startswith('system32\\'):
        c = os.path.join(os.path.expandvars('%SystemRoot%'), c)
    if c.startswith('"'):
        return c[1:].split('"')[0]
    m = re.match(r'(.+?\.(?:exe|com|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|dll|lnk|msc))(?=[\s,"]|$)', c, re.I)
    return m.group(1) if m else c.split(' ')[0]


def autorun_items(tasks=True):
    """이 PC에서 자동으로 실행되게 등록된 것 -> [(where, name, command)]. 이 에이전트 자신은 뺀다. 읽지 못한 종류는 None 대신 빠진다."""
    if not IS_WINDOWS:
        return []
    out = []
    run = r'Software\Microsoft\Windows\CurrentVersion\Run'
    wow = r'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    for hive, base in ((winreg.HKEY_CURRENT_USER, run), (winreg.HKEY_LOCAL_MACHINE, run), (winreg.HKEY_LOCAL_MACHINE, wow)):
        for path in (base, base + 'Once'):
            try:
                with winreg.OpenKey(hive, path) as k:
                    for i in range(winreg.QueryInfoKey(k)[1]):
                        n, v, _ = winreg.EnumValue(k, i)
                        out.append(('run', n, str(v)))
            except OSError:
                pass
    for var in ('APPDATA', 'ProgramData'):
        d = os.path.join(os.environ.get(var) or '', r'Microsoft\Windows\Start Menu\Programs\Startup')
        try:
            out += [('startup', f, os.path.join(d, f)) for f in os.listdir(d) if f.lower() != 'desktop.ini']
        except OSError:
            pass
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Services') as root:
            for i in range(winreg.QueryInfoKey(root)[0]):
                try:
                    name = winreg.EnumKey(root, i)
                    with winreg.OpenKey(root, name) as k:
                        # 자동 시작(2)하는 프로그램 서비스만 -- 드라이버(1, 2)와 수동 시작은 제외
                        if winreg.QueryValueEx(k, 'Start')[0] == 2 and winreg.QueryValueEx(k, 'Type')[0] & 0x30:
                            out.append(('service', name, str(winreg.QueryValueEx(k, 'ImagePath')[0])))
                except OSError:
                    continue
    except OSError:
        pass
    if tasks:
        import csv
        for r in csv.reader(_run_text(['schtasks', '/query', '/fo', 'csv', '/v', '/nh'], timeout=60).splitlines()):
            if len(r) > 8 and r[1].startswith('\\') and '\\' in r[8]:
                out.append(('task', r[1], r[8]))
    mine = _agent_install_dir().lower()
    return [x for x in dict.fromkeys(out) if mine not in x[2].lower() and 'infrasight' not in x[1].lower()]


def file_signatures(paths):
    """파일 서명 확인 -> {경로: {'target','exists','sig','signer'}}. 새 항목이 생겼을 때만 부른다."""
    paths = [p for p in dict.fromkeys(paths) if p and '|' not in p][:30]
    if not paths:
        return {}
    try:
        r = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', _WATCH_SIGN_PS], capture_output=True, timeout=90,
                           env=dict(os.environ, INFRASIGHT_WATCH_PATHS='|'.join(paths)), creationflags=subprocess.CREATE_NO_WINDOW)
        return {x['path']: x for x in json.loads(r.stdout.decode('utf-8', 'replace').strip().lstrip('\ufeff') or '[]')}
    except Exception:
        return {}


def file_product_name(path):
    """exe 속성의 제품 이름과 설명 -- 파일 이름을 바꿔 실행해도 알아보려고. 없으면 ''."""
    try:
        import ctypes
        v = ctypes.windll.version
        n = v.GetFileVersionInfoSizeW(ctypes.c_wchar_p(path), None)
        if not n:
            return ''
        buf = ctypes.create_string_buffer(n)
        if not v.GetFileVersionInfoW(ctypes.c_wchar_p(path), 0, n, buf):
            return ''
        p, size = ctypes.c_void_p(), ctypes.c_uint()
        if not v.VerQueryValueW(buf, ctypes.c_wchar_p('\\VarFileInfo\\Translation'), ctypes.byref(p), ctypes.byref(size)) or size.value < 4:
            return ''
        lang, code = ctypes.cast(p, ctypes.POINTER(ctypes.c_ushort * 2)).contents
        out = []
        for f in ('ProductName', 'FileDescription'):
            if v.VerQueryValueW(buf, ctypes.c_wchar_p(f'\\StringFileInfo\\{lang:04x}{code:04x}\\{f}'), ctypes.byref(p), ctypes.byref(size)) and size.value:
                out.append(ctypes.wstring_at(p, size.value).rstrip('\0').strip())
        return ' / '.join(dict.fromkeys(x for x in out if x))
    except Exception:
        return ''


# ---------------------------------------------------------------- 랜섬웨어 의심 감지 (1.11.0, 2026-12-31, 2단계)
# 1) 미끼 파일: 문서·바탕 화면·사진·다운로드 폴더에 숨김 파일을 두고 5초마다 크기와 시각만 본다. 사람이 건드릴 일이 없는
#    파일이라 내용이나 확장자가 바뀌면 랜섬웨어를 의심한다. 2) 그 폴더들에서 문서 파일의 확장자가 짧은 시간에 여러 개
#    똑같이 바뀌는지 본다. 파일 이름과 내용은 서버로 보내지 않고 개수와 새 확장자만 보낸다. 여기서 막지는 않는다.
CANARY_SEC = 5
CANARY_FIRST, CANARY_LAST = '!InfraSight-보안확인.doc', 'zz-InfraSight-보안확인.doc'
RENAME_COUNT = 20
RENAME_WINDOW_SEC = 60
_KNOWN_FOLDERS = {'documents': '{FDD39AD0-238F-46AF-ADB4-6C85480369C7}', 'desktop': '{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}',
                  'pictures': '{33E28130-4E1E-4676-835A-98395C3BC3BB}', 'downloads': '{374DE290-123F-4565-9164-39C4925E467B}'}
_DOC_EXT = frozenset('doc docx docm xls xlsx xlsm ppt pptx hwp hwpx pdf txt rtf csv jpg jpeg png gif bmp heic tif tiff mp4 mov avi mp3 zip 7z rar dwg dxf psd ai eml msg pst mdb accdb sql odt ods'.split())
# 사람이나 정상 프로그램이 바꾸는 확장자(백업, 압축, 내려받는 중, 임시 파일)
_USUAL_EXT = _DOC_EXT | frozenset('bak old orig tmp temp part partial crdownload download gz bz2 xz tar zst webp avif svg jfif json xml html htm md log lnk url ini dat db'.split())


def canary_content():
    """모든 PC에서 똑같은 내용(OneDrive로 같은 폴더를 쓰는 PC끼리 서로 바뀐 것으로 보지 않게). 열면 Word에서 안내문이 보인다."""
    text = ('InfraSight 보안 확인용 파일입니다. 랜섬웨어가 파일을 바꾸는지 알아보려고 회사 PC 관리 프로그램이 만들었습니다. '
            '지우거나 고치지 말아 주세요. 개인 정보는 들어 있지 않습니다.')
    body = ''.join(c if ord(c) < 128 else '\\u%d?' % (ord(c) if ord(c) < 32768 else ord(c) - 65536) for c in text)
    head = ('{\\rtf1\\ansi\\ansicpg949\\deff0{\\fonttbl{\\f0 Malgun Gothic;}}\\f0\\fs22 ' + body + '\\par}').encode('ascii')
    return head + b'\r\n' * ((20480 - len(head)) // 2)     # 너무 작은 파일은 건너뛰는 랜섬웨어가 있어 20KB로


def known_folders():
    """이 사용자의 문서·바탕 화면·사진·다운로드 폴더(OneDrive로 옮겨졌으면 옮겨진 곳)."""
    if not IS_WINDOWS:
        return {}
    import ctypes
    import uuid
    out = {}
    for name, guid in _KNOWN_FOLDERS.items():
        p = ctypes.c_void_p()
        try:
            raw = (ctypes.c_ubyte * 16)(*uuid.UUID(guid).bytes_le)
            if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(raw), 0, None, ctypes.byref(p)) == 0 and p.value:
                path = ctypes.wstring_at(p.value)
                if os.path.isdir(path) and path not in out.values():
                    out[name] = path
        except Exception:
            pass
        finally:
            if p.value:
                ctypes.windll.ole32.CoTaskMemFree(p)
    return out


def canary_paths(folders):
    out = [os.path.join(d, CANARY_FIRST) for d in folders.values()]
    if folders.get('documents'):
        out.append(os.path.join(folders['documents'], CANARY_LAST))
    return out


def _is_canary(path):
    try:
        with open(path, 'rb') as f:
            return f.read(65536) == canary_content()
    except OSError:
        return False


def remove_canaries(folders=None):
    """우리가 만든 그대로인 미끼 파일만 지운다."""
    n = 0
    for p in canary_paths(known_folders() if folders is None else folders):
        if os.path.exists(p) and _is_canary(p):
            try:
                os.remove(p)
                n += 1
            except OSError:
                pass
    return n


def top_writers(seconds=1.0):
    """지금 디스크에 가장 많이 쓰고 있는 프로그램 3개(추정용). 권한이 없어 못 읽는 프로그램은 빠진다."""
    def snap():
        out = {}
        for p in psutil.process_iter(['pid', 'name']):
            try:
                out[p.pid] = (p.info['name'], p.io_counters().write_bytes, p)
            except Exception:
                continue
        return out
    a = snap()
    time.sleep(seconds)
    rows = []
    for pid, (name, n, p) in snap().items():
        d = n - a[pid][1] if pid in a else n
        if d > 0 and pid != os.getpid():
            rows.append((d, name, p))
    out = []
    for d, name, p in sorted(rows, key=lambda x: -x[0])[:3]:
        try:
            exe = p.exe()
        except Exception:
            exe = None
        out.append({'name': name, 'path': exe, 'kb': round(d / 1024)})
    return out


class RenameCounter:
    """문서 파일의 확장자가 똑같은 낯선 확장자로 바뀐 개수를 1분 창으로 센다."""

    def __init__(self):
        self.lock = threading.Lock()
        self.hits, self.added, self.removed = {}, {}, {}

    @staticmethod
    def _ext(path):
        return os.path.splitext(path)[1][1:].lower()

    def _hit(self, old, new, now):
        ext = self._ext(new)
        if ext and ext not in _USUAL_EXT and self._ext(old) in _DOC_EXT and len(ext) <= 40:
            q = self.hits.setdefault(ext, {})
            q[old.lower()] = now

    def feed(self, action, path, new=None, now=None):
        now = now or time.time()
        with self.lock:
            if action == 'renamed':
                self._hit(path, new, now)
            elif action == 'added':          # "보고서.docx.잠김"을 새로 쓰고 "보고서.docx"를 지우는 방식
                orig = os.path.splitext(path)[0].lower()
                if self._ext(orig) in _DOC_EXT:
                    if now - self.removed.get(orig, 0) < RENAME_WINDOW_SEC:
                        self._hit(orig, path, now)
                    else:
                        self.added[orig] = (path, now)
            elif action == 'removed':
                k = path.lower()
                if k in self.added and now - self.added[k][1] < RENAME_WINDOW_SEC:
                    self._hit(path, self.added.pop(k)[0], now)
                else:
                    self.removed[k] = now
            if len(self.added) > 5000 or len(self.removed) > 5000:
                self.added = {k: v for k, v in self.added.items() if now - v[1] < RENAME_WINDOW_SEC}
                self.removed = {k: v for k, v in self.removed.items() if now - v < RENAME_WINDOW_SEC}

    def triggered(self, now=None):
        """-> (확장자, 개수) 또는 None"""
        now = now or time.time()
        with self.lock:
            for ext, q in list(self.hits.items()):
                q = self.hits[ext] = {k: t for k, t in q.items() if now - t < RENAME_WINDOW_SEC}
                if not q:
                    del self.hits[ext]
                elif len(q) >= RENAME_COUNT:
                    n = len(q)
                    del self.hits[ext]
                    return ext, n
        return None


def watch_folder(path, feed, stop=None):
    """폴더(하위 포함)의 파일 이름 변화를 feed(action, path, new)로. 끝날 때까지 돌아오지 않는다(전용 스레드)."""
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.ReadDirectoryChangesW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, ctypes.c_void_p]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    h = k.CreateFileW(path, 1, 7, None, 3, 0x02000000, None)       # LIST_DIRECTORY, 공유 전부, OPEN_EXISTING, BACKUP_SEMANTICS
    if h in (None, wintypes.HANDLE(-1).value):
        raise OSError(ctypes.get_last_error(), path)
    buf, got = ctypes.create_string_buffer(65536), wintypes.DWORD()
    try:
        while not (stop and stop.is_set()):
            if not k.ReadDirectoryChangesW(h, buf, len(buf), True, 0x1, ctypes.byref(got), None, None):   # FILE_NAME
                raise OSError(ctypes.get_last_error(), path)
            pos, old = 0, None
            while got.value:
                nxt, act, size = (int.from_bytes(buf.raw[pos + i:pos + i + 4], 'little') for i in (0, 4, 8))
                name = os.path.join(path, buf.raw[pos + 12:pos + 12 + size].decode('utf-16-le', 'replace'))
                if act == 4:
                    old = name
                elif act == 5 and old:
                    feed('renamed', old, name)
                    old = None
                elif act in (1, 2):
                    feed('added' if act == 1 else 'removed', name)
                if not nxt:
                    break
                pos += nxt
    finally:
        k.CloseHandle(h)


class RansomGuard:
    """SecurityWatch가 갖고 있는다. state['canaries'] = {경로: [크기, 수정 시각]}, state['canaryRetry'] = {경로: 다시 만들 시각}"""

    def __init__(self, watch, folders=None):
        self.watch, self._folders = watch, folders
        self.renames = RenameCounter()
        self.watched = set()

    def folders(self):
        return known_folders() if self._folders is None else self._folders

    def place(self, folders, now):
        st = self.watch.state
        have, retry = st.setdefault('canaries', {}), st.setdefault('canaryRetry', {})
        first, blocked, changed = 'canaryPlaced' not in st, 0, False
        for p in canary_paths(folders):
            if p in have or now < retry.get(p, 0):
                continue
            try:
                if not _is_canary(p):
                    if os.path.exists(p):
                        if p not in retry:
                            continue             # 우리가 만든 적 없는 같은 이름의 파일은 건드리지 않는다
                        os.remove(p)
                    with open(p, 'xb') as f:
                        f.write(canary_content())
                    import ctypes
                    ctypes.windll.kernel32.SetFileAttributesW(ctypes.c_wchar_p(p), 0x2)      # 숨김
                s = os.stat(p)
                have[p] = [s.st_size, s.st_mtime_ns]
                retry.pop(p, None)
                changed = True
            except OSError:
                blocked += 1
                retry[p] = now + 3600
        if first or changed:
            if first:
                st['canaryPlaced'] = int(now)
                self.watch.add({'kind': 'decoy', 'key': 'decoy', 'ts': int(now * 1000), 'data': {'count': len(have), 'blocked': blocked}})
            self.watch.save()

    def check(self, now):
        """미끼 파일 확인 -> [(경로, 'changed'/'renamed'/'deleted', 새 확장자)]"""
        have, out = self.watch.state.get('canaries') or {}, []
        for p, (size, mtime) in list(have.items()):
            d, name = os.path.split(p)
            try:
                s = os.stat(p)
                if [s.st_size, s.st_mtime_ns] == [size, mtime]:
                    continue
                with open(p, 'rb') as f:
                    same = f.read(65536) == canary_content()
                if same:
                    have[p] = [s.st_size, s.st_mtime_ns]
                    continue
                out.append((p, 'changed', None))
            except FileNotFoundError:
                try:
                    near = [f for f in os.listdir(d) if f != name and f.lower().startswith(os.path.splitext(name)[0].lower())]
                except OSError:
                    continue                     # 폴더 자체가 안 보임(네트워크 폴더 끊김 등) -- 지워진 것이 아니다
                out.append((p, 'renamed', os.path.splitext(near[0])[1][:40]) if near else (p, 'deleted', None))
            except OSError:
                continue                         # 다른 프로그램이 잠깐 잡고 있음 -- 다음에 다시
            del have[p]
            self.watch.state.setdefault('canaryRetry', {})[p] = now + (3600 if out[-1][1] == 'deleted' else 86400)
        return out

    def alarm(self, key, data, now):
        try:
            data['writers'] = top_writers()
        except Exception:
            pass
        self.watch.add({'kind': 'ransomware', 'key': 'ransomware:' + key, 'ts': int(now * 1000), 'data': data})
        self.watch.urgent = True

    def step(self, now=None):
        now = now or time.time()
        st = self.watch.state
        if not (self.watch.cfg or {}).get('canary'):
            if self.watch.cfg is not None and st.get('canaries'):   # 관리자가 껐다: 만든 것을 치운다
                remove_canaries(self.folders())
                for k in ('canaries', 'canaryRetry', 'canaryPlaced'):
                    st.pop(k, None)
                self.watch.save()
            return
        hit = self.check(now)
        bad = [h for h in hit if h[1] != 'deleted']
        if bad:
            self.alarm('canary', {'count': len(bad), 'how': bad[0][1], 'ext': next((h[2] for h in bad if h[2]), None),
                                  'folders': sorted({os.path.basename(os.path.dirname(h[0])) for h in bad})}, now)
        elif hit:
            self.watch.add({'kind': 'decoygone', 'key': 'decoygone', 'ts': int(now * 1000), 'data': {'count': len(hit), 'folders': len({os.path.dirname(h[0]) for h in hit})}})
        if hit:
            self.watch.save()
        r = self.renames.triggered(now)
        if r and self.watch._once('ransom:' + r[0], now):
            self.alarm('rename', {'ext': '.' + r[0], 'count': r[1]}, now)
            self.watch.save()
        folders = self.folders()
        self.place(folders, now)
        for d in folders.values():
            if d not in self.watched:
                self.watched.add(d)
                threading.Thread(target=self._watch, args=(d,), name='watch-dir', daemon=True).start()

    def _watch(self, d):
        try:
            watch_folder(d, self._feed)
        except Exception:
            time.sleep(300)                      # 폴더가 없어졌거나 끊김 -- 5분 뒤 다시 시작할 수 있게
        self.watched.discard(d)

    def _feed(self, action, path, new=None):
        if (self.watch.cfg or {}).get('canary'):
            self.renames.feed(action, path, new)

    def loop(self):
        global _LAST_ERROR
        while True:
            try:
                self.step()
            except Exception as e:
                _LAST_ERROR = f'ransom guard: {e}'[:300]
            time.sleep(CANARY_SEC)


# ---------------------------------------------------------------- 금지 프로그램 자동 종료 (1.12.0, 2026-12-31, 3단계)
# 관리자가 켠 경우에만(cfg['block']). 먼저 창을 닫으라고 하고 10초 뒤에도 켜져 있으면 끝낸다. 일반 사용자 권한이라 관리자 권한으로
# 실행한 프로그램은 못 끄고 그 사실을 알린다. Windows·보안 프로그램·InfraSight는 이름이 맞아도 끄지 않는다.
BLOCK_SEC = 5
BLOCK_GRACE_SEC = 10
BLOCK_NOTICE_SEC = 60


def block_word_ok(word):
    """짧은 단어("a", "pc")는 엉뚱한 프로그램까지 맞으므로 종료에는 쓰지 않는다. 서버(collector/pc_watch.py)와 같은 기준."""
    return len(word) >= (3 if word.isascii() else 2)


def block_protected(name, exe):
    """끄면 안 되는 프로그램인지: Windows 폴더, Defender, InfraSight 자신."""
    p = os.path.normcase(os.path.realpath(exe)) + os.sep
    roots = [os.environ.get('SystemRoot') or r'C:\Windows', _agent_install_dir()]
    for base in (os.environ.get('ProgramFiles'), os.environ.get('ProgramFiles(x86)'), os.path.join(os.environ.get('ProgramData') or r'C:\ProgramData', 'Microsoft')):
        if base:
            roots += [os.path.join(base, 'Windows Defender'), os.path.join(base, 'Windows Defender Advanced Threat Protection')]
    return name.lower().startswith('infrasight') or os.sep + 'infrasight' + os.sep in p or any(p.startswith(os.path.normcase(os.path.realpath(r)) + os.sep) for r in roots)


def close_windows(pid):
    """그 프로그램의 보이는 창에 닫기를 보낸다 -> 보낸 창 수. 저장할지 묻는 창이 뜰 수 있다."""
    import ctypes
    from ctypes import wintypes
    u, n = ctypes.WinDLL('user32'), [0]
    u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def each(h, _):
        owner = wintypes.DWORD()
        u.GetWindowThreadProcessId(wintypes.HWND(h), ctypes.byref(owner))
        if owner.value == pid and u.IsWindowVisible(wintypes.HWND(h)) and u.PostMessageW(h, 0x10, 0, 0):   # WM_CLOSE
            n[0] += 1
        return True
    u.EnumWindows(each, 0)
    return n[0]


def show_block_notice(name):
    """사용자에게 왜 꺼지는지 알린다. 1분 뒤 저절로 닫힌다."""
    import ctypes
    ctypes.windll.user32.MessageBoxTimeoutW(None, f'{name}\n\n회사에서 사용을 금지한 프로그램이라 곧 종료됩니다.\n업무에 필요하면 전산 담당자에게 문의해 주세요.',
                                            'InfraSight 보안 안내', 0x30 | 0x10000 | 0x40000, 0, 60000)


class SecurityWatch:
    """백그라운드 스레드 하나로 돈다. 보낼 것은 서버가 받았다고 할 때까지 watch.json에 남겨 둔다(PC를 꺼도 잃지 않게)."""

    def __init__(self, server, token, on_av_change=None, path=None):
        self.server, self.token, self.on_av_change = server, token, on_av_change
        self.path = path or os.path.join(_agent_install_dir(), 'watch.json')
        self.lock = threading.Lock()
        self.cfg = None
        try:
            with open(self.path, encoding='utf-8') as f:
                self.state = json.load(f)
            if not isinstance(self.state, dict):
                raise ValueError
        except Exception:
            self.state = {}
        self.queue = [e for e in self.state.get('queue') or [] if isinstance(e, dict)]
        self.nets, self.nets_rev = {}, None
        self.av_last, self.av_seen = None, 0
        self.running, self.products, self.reported = set(), {}, {}
        self.blocking, self.words, self.closing, self.noticed = False, [], {}, {}     # closing: {(pid, 시작 시각): (Process, 끝낼 시각, 보낼 내용)}
        self.next_log = self.next_auto = self.next_tasks = 0
        self.urgent = False                 # 랜섬웨어 의심: 1분을 기다리지 않고 바로 보고
        self.guard = RansomGuard(self)

    # -- 서버와 주고받기
    def configure(self, cfg):
        self.cfg = cfg if isinstance(cfg, dict) else None

    def pending(self):
        with self.lock:
            return [dict(e) for e in self.queue[:50]]

    def sent(self, n):
        if n:
            with self.lock:
                del self.queue[:n]
            self.save()

    def add(self, ev):
        with self.lock:
            if len(self.queue) < WATCH_MAX_QUEUE:
                self.queue.append(ev)

    def save(self):
        try:
            with self.lock:                  # 감시 스레드가 둘이라 파일 쓰기까지 한 번에 하나씩
                text = json.dumps(dict(self.state, queue=self.queue), ensure_ascii=False)
                tmp = self.path + '.tmp'
                with open(tmp, 'w', encoding='utf-8') as f:
                    f.write(text)
                os.replace(tmp, self.path)
        except (OSError, RuntimeError):      # RuntimeError: 쓰는 순간 다른 스레드가 값을 바꿈 -- 다음 저장 때 남는다
            pass

    def _once(self, key, now):
        """같은 내용은 한 시간에 한 번만."""
        if now - self.reported.get(key, 0) < WATCH_REPEAT_SEC:
            return False
        if len(self.reported) > 2000:
            self.reported.clear()
        self.reported[key] = now
        return True

    # -- 확인하는 것들
    def _log(self, query, count):
        r = subprocess.run(['wevtutil', 'qe', WATCH_DEFENDER_LOG, f'/q:{query}', '/f:XML', '/uni:true', '/rd:true', f'/c:{count}'],
                           capture_output=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        return parse_defender_events(r.stdout.decode('utf-16', 'replace')) if r.returncode == 0 else []

    def check_defender(self):
        newest = self._log('*', 1)
        if not newest:
            return
        newest, last = newest[0]['rec'], self.state.get('defenderRec')
        if last == newest:
            return
        ids = ' or '.join(f'EventID={i}' for i in WATCH_DEFENDER_IDS)
        if last is None or newest < last:       # 처음이거나 로그가 새로 만들어짐: 최근 7일의 탐지만
            ids = ' or '.join(f'EventID={i}' for i in WATCH_DEFENDER_IDS if i < 1100 or 1116 <= i <= 1119)
            q = f'*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= 604800000]]]'
        else:
            q = f'*[System[({ids}) and (EventRecordID>{int(last)})]]'
        for ev in self._log(q, 100):
            out = defender_watch_event(ev)
            if out:
                self.add(out)
                if out['kind'] == 'avoff' and self.on_av_change:
                    self.on_av_change()
        self.state['defenderRec'] = newest
        self.save()

    def check_av(self, now):
        h = antivirus_health()
        if h is None:
            return
        self.av_seen = self.av_seen + 1 if h == self.av_last else 1
        self.av_last = h
        if self.av_seen == 3 and h != self.state.get('av'):     # 백신이 업데이트되며 잠깐 바뀌는 것은 넘긴다(20초 x 3)
            before, self.state['av'] = self.state.get('av'), h
            if before is not None or h != 'good':
                self.add({'kind': 'av', 'key': 'av:health', 'ts': int(now * 1000), 'data': {'health': h}})
                if self.on_av_change:
                    self.on_av_change()                          # 어떤 백신이 꺼졌는지는 보안 점검이 알려준다
            self.save()

    def check_forbidden(self, words, now, block=False):
        words = sorted((str(w).lower() for w in words or [] if w), key=lambda w: not block_word_ok(w))
        if (block, words) != (self.blocking, self.words):      # 켜거나 목록이 바뀌면 이미 실행 중이던 것도 다시 본다. 끄면 기다리던 종료도 취소
            self.blocking, self.words = block, words
            self.running.clear()
            self.closing.clear()
        if not words:
            return
        if self.closing:
            self._finish_closing(now)
        alive, found = set(), False
        for p in psutil.process_iter(['pid', 'name', 'create_time']):
            i = p.info
            ident = (i['pid'], i['create_time'])
            alive.add(ident)
            if ident in self.running or not i['name']:
                continue
            exe = product = ''
            try:
                exe = p.exe()
            except Exception:
                pass
            if exe:
                if len(self.products) > 3000:
                    self.products.clear()
                if exe not in self.products:
                    self.products[exe] = file_product_name(exe)
                product = self.products[exe]
            word = next((w for w in words if w in i['name'].lower() or w in product.lower()), None)
            if not word or (not block and not self._once('run:' + i['name'].lower(), now)):
                continue
            user = None
            try:
                user = p.username()
            except Exception:
                pass
            data = {'process': i['name'], 'product': product[:200], 'path': exe, 'user': user, 'word': word}
            if block:
                self._block(p, ident, data, now)
                continue
            self.add({'kind': 'forbidden', 'key': 'forbidden:' + i['name'].lower(), 'ts': int((i['create_time'] or now) * 1000), 'data': data})
            found = True
        self.running = alive
        if found:
            self.save()

    def _block(self, p, ident, data, now):
        name, exe = data['process'], data['path']
        if not block_word_ok(data['word']):
            return self._blocked(data, 'weak', now)
        if not exe:                              # 다른 사용자나 시스템이 실행한 것
            return self._blocked(data, 'denied', now)
        if p.pid == os.getpid() or block_protected(name, exe):
            return self._blocked(data, 'protected', now)
        try:
            close_windows(p.pid)
        except Exception:
            pass
        self.closing[ident] = (p, now + BLOCK_GRACE_SEC, data)      # 창이 없는 것도 기다린다: 여러 개로 나뉜 프로그램의 일부일 수 있음
        if now - self.noticed.get(name.lower(), 0) >= BLOCK_NOTICE_SEC:
            self.noticed[name.lower()] = now
            threading.Thread(target=show_block_notice, args=(name,), name='block-notice', daemon=True).start()

    def _finish_closing(self, now):
        for ident, (p, deadline, data) in list(self.closing.items()):
            result = None
            try:
                if not p.is_running():
                    result = 'closed'
                elif now >= deadline:
                    p.terminate()
                    p.wait(3)
                    result = 'killed'
            except psutil.NoSuchProcess:
                result = 'closed'
            except (psutil.Error, OSError):      # 권한 없음, 또는 끝내라고 했는데 3초 안에 안 끝남
                result = 'denied'
            if result:
                self.closing.pop(ident, None)
                self._blocked(data, result, now)

    def _blocked(self, data, result, now):
        if self._once(f"block:{result}:{data['process'].lower()}", now):
            self.add({'kind': 'forbidden', 'key': 'forbidden:' + data['process'].lower(), 'ts': int(now * 1000), 'data': dict(data, result=result)})
            self.save()

    def check_autoruns(self, now):
        tasks = now >= self.next_tasks
        if tasks:
            self.next_tasks = now + WATCH_AUTORUN_SEC
        items = autorun_items(tasks)
        known = self.state.get('autoruns')
        keys = {autorun_key(*x): x for x in items}
        if known is None:
            if tasks and any(x[0] == 'task' for x in items):     # 처음에는 지금 있는 것을 기준으로 삼는다
                self.state['autoruns'] = sorted(keys)
                self.add({'kind': 'baseline', 'key': 'baseline', 'ts': int(now * 1000), 'data': {'count': len(keys)}})
                self.save()
            return
        have = set(known)
        fresh = [(k, x) for k, x in keys.items() if k not in have][:30]
        if not fresh:
            return                                               # 없어진 항목은 그대로 기억한다(다시 생겨도 같은 항목)
        files = {k: autorun_exe(x[2]) for k, x in fresh}
        sigs = file_signatures(files.values())
        for k, (where, name, command) in fresh:
            s = sigs.get(files[k]) or {}
            self.add({'kind': 'autorun', 'key': 'autorun:' + k[:300], 'ts': int(now * 1000),
                      'data': {'where': where, 'name': name[:200], 'command': command[:400], 'file': s.get('target') or files[k],
                               'exists': s.get('exists'), 'sig': s.get('sig'), 'signer': s.get('signer')}})
        self.state['autoruns'] = sorted(have | {k for k, _ in fresh})
        self.save()

    def load_threats(self, rev):
        r = _http_post_json(self.server, '/api/pc-agent/threat-list', {'token': self.token}, timeout=20)
        nets = {}
        for n in r.get('nets') or []:
            addr, _, plen = str(n).partition('/')
            a, b, c, d = (int(x) for x in addr.split('.'))
            nets.setdefault(int(plen or 32), set()).add(a << 24 | b << 16 | c << 8 | d)
        self.nets, self.nets_rev = nets, r.get('rev') or rev

    def is_threat(self, ip):
        try:
            a, b, c, d = (int(x) for x in ip.split('.'))
        except ValueError:
            return False
        v = a << 24 | b << 16 | c << 8 | d
        return any(v >> (32 - p) << (32 - p) in nets for p, nets in self.nets.items())

    def check_threats(self, rev, now):
        if not rev:
            self.nets, self.nets_rev = {}, None
            return
        if rev != self.nets_rev:
            self.load_threats(rev)
        conns = psutil.net_connections('tcp4')
        listening = {c.laddr.port for c in conns if c.status == 'LISTEN'}
        for c in conns:
            if not c.raddr or c.status not in ('ESTABLISHED', 'SYN_SENT') or not self.is_threat(c.raddr.ip):
                continue
            try:
                name = psutil.Process(c.pid).name() if c.pid else None
            except psutil.Error:
                name = None
            if self._once(f'threat:{c.raddr.ip}:{name}', now):
                self.add({'kind': 'threat', 'key': f'threat:{c.raddr.ip}', 'ts': int(now * 1000),
                          'data': {'remote': c.raddr.ip, 'local': c.laddr.ip, 'process': name, 'inbound': c.laddr.port in listening}})

    def step(self, now=None):
        cfg = self.cfg
        if not cfg or not IS_WINDOWS:
            return
        now = now or time.time()

        def guard(fn, *a):
            global _LAST_ERROR
            try:
                fn(*a)
            except Exception as e:          # 하나가 실패해도 나머지는 계속
                _LAST_ERROR = f'watch {fn.__name__}: {e}'[:300]
        if cfg.get('av'):
            guard(self.check_av, now)
            if now >= self.next_log:
                self.next_log = now + WATCH_LOG_SEC
                guard(self.check_defender)
        guard(self.check_forbidden, cfg.get('forbidden'), now, cfg.get('block') is True)
        guard(self.check_threats, cfg.get('threatRev'), now)
        if cfg.get('autorun') and now >= self.next_auto:
            self.next_auto = now + 300
            guard(self.check_autoruns, now)

    def step_block(self, now=None):
        """자동 종료를 켰을 때만 20초를 기다리지 않고 5초마다 금지 프로그램을 본다."""
        global _LAST_ERROR
        cfg = self.cfg or {}
        if cfg.get('block') is True or self.blocking:
            try:
                self.check_forbidden(cfg.get('forbidden'), now or time.time(), cfg.get('block') is True)
            except Exception as e:
                _LAST_ERROR = f'watch block: {e}'[:300]

    def start(self):
        def loop():
            while True:
                self.step()
                for _ in range(WATCH_SEC // BLOCK_SEC):
                    time.sleep(BLOCK_SEC)
                    self.step_block()
        if IS_WINDOWS:
            threading.Thread(target=loop, name='watch', daemon=True).start()
            threading.Thread(target=self.guard.loop, name='ransom-guard', daemon=True).start()


class PcMonitor:
    def __init__(self, server, token):
        self.server = server.rstrip('/')
        self.token = token
        self.samples = []          # [(t, cpu, mem, disk_busy)]
        self.events = []
        self.last_event_at = {}
        self.gw = None
        self.local_ip = None
        self.route_at = 0
        self.gw_bad = 0
        self.last_disk = None
        self.last_net = None
        self.posture = None              # 보낼 보안 상태 (보고가 성공하면 비움)
        self.posture_running = False
        self.next_posture = time.time() + POSTURE_FIRST_DELAY_SEC
        try:
            self.srv_host = urllib.parse.urlparse(self.server).hostname
            self.srv_port = urllib.parse.urlparse(self.server).port or 80
        except Exception:
            self.srv_host, self.srv_port = None, None

    def _disk_busy(self):
        try:
            c = psutil.disk_io_counters()
            now = time.time()
            busy = None
            if c and self.last_disk and hasattr(c, 'read_time'):
                dt_ms = (now - self.last_disk[0]) * 1000
                d = (c.read_time + c.write_time) - (self.last_disk[1].read_time + self.last_disk[1].write_time)
                busy = max(0.0, min(100.0, d / dt_ms * 100)) if dt_ms > 0 else None
            self.last_disk = (now, c)
            return busy
        except Exception:
            return None

    def sample(self):
        cpu = psutil.cpu_percent(None)
        mem = psutil.virtual_memory().percent
        disk = self._disk_busy()
        now = time.time()
        self.samples.append((now, cpu, mem, disk))
        self.samples = [s for s in self.samples if now - s[0] <= 120]
        recent = self.samples[-PC_SPIKE_SAMPLES:]
        if len(recent) == PC_SPIKE_SAMPLES:
            for kind, idx, label in (('cpu', 1, 'CPU'), ('mem', 2, '메모리'), ('disk', 3, '디스크 사용 시간')):
                vals = [s[idx] for s in recent]
                if all(v is not None and v >= PC_SPIKE_PCT for v in vals):
                    self._event(kind, f'{label} {min(vals):.0f}% 이상이 30초 넘게 지속',
                                {'cpu': cpu, 'mem': mem, 'diskBusy': disk})

    def _event(self, kind, summary, extra):
        now = time.time()
        if now - self.last_event_at.get(kind, 0) < PC_EVENT_COOLDOWN_SEC:
            return
        self.last_event_at[kind] = now
        detail = dict(extra)
        try:
            detail.update(top_processes())
        except Exception:
            pass
        self.events.append({'type': kind, 'ts': int(now * 1000), 'summary': summary, 'detail': detail})

    def build_report(self):
        now = time.time()
        if now - self.route_at > 300 or not self.gw:
            self.gw, self.local_ip = default_route()
            self.route_at = now
        win = [s for s in self.samples if now - s[0] <= PC_REPORT_INTERVAL + 2]
        cpus = [s[1] for s in win]
        disks = [s[3] for s in win if s[3] is not None]
        vm = psutil.virtual_memory()
        nic = active_nic(self.local_ip)
        wifi = wifi_info()
        gw_ms, gw_loss = ping_stats(self.gw, count=1)
        srv_ms = tcp_ms(self.srv_host, self.srv_port) if self.srv_host else None
        inet_ms = tcp_ms(*INTERNET_TEST)
        if gw_loss or (gw_ms is not None and gw_ms > PC_GW_BAD_MS):
            self.gw_bad += 1
            if self.gw_bad >= 2:
                self._event('network', f'게이트웨이 응답 이상 (손실 {gw_loss}% / {gw_ms}ms) 2분 연속',
                            {'gateway': self.gw, 'gwMs': gw_ms, 'gwLoss': gw_loss, 'wifi': wifi})
        else:
            self.gw_bad = 0
        rx = tx = None
        try:
            c = psutil.net_io_counters()
            if self.last_net:
                dt = now - self.last_net[0]
                rx = round((c.bytes_recv - self.last_net[1].bytes_recv) * 8 / dt / 1e6, 2)
                tx = round((c.bytes_sent - self.last_net[1].bytes_sent) * 8 / dt / 1e6, 2)
            self.last_net = (now, c)
        except Exception:
            pass
        free_pct, free_gb = _system_drive_free()
        rep = {
            'ts': int(now * 1000), 'agentVersion': AGENT_VERSION, 'hostname': platform.node(),
            'user': _logged_in_user(), 'os': f'{platform.system()} {platform.release()}',
            'uptimeSec': int(now - psutil.boot_time()),
            'cpu': {'avg': round(sum(cpus) / len(cpus), 1) if cpus else psutil.cpu_percent(None),
                    'max': round(max(cpus), 1) if cpus else None},
            'mem': {'pct': vm.percent, 'usedMB': round(vm.used / 1048576), 'totalMB': round(vm.total / 1048576)},
            'disk': {'busyAvg': round(sum(disks) / len(disks), 1) if disks else None,
                     'busyMax': round(max(disks), 1) if disks else None, 'sysFreePct': free_pct, 'sysFreeGB': free_gb},
            'net': {'adapter': nic['name'], 'ip': self.local_ip, 'mac': nic['mac'], 'gateway': self.gw,
                    'linkMbps': nic['linkMbps'], 'rxMbps': rx, 'txMbps': tx, 'wifi': wifi},
            'lat': {'gwMs': gw_ms, 'gwLoss': gw_loss, 'srvMs': srv_ms, 'inetMs': inet_ms, 'inetOk': inet_ms is not None},
        }
        if self.events:
            rep['events'], self.events = self.events[:20], self.events[20:]
        if self.posture:
            rep['posture'] = self.posture
        return rep

    def maybe_start_posture(self, force=False):
        """보안 상태 점검을 백그라운드로 (PowerShell이 수십 초 걸릴 수 있어 1분 보고를 막지 않게)."""
        if not IS_WINDOWS or self.posture_running:
            return
        if not force and time.time() < self.next_posture:
            return
        self.posture_running = True
        self.next_posture = time.time() + POSTURE_INTERVAL_SEC

        def work():
            try:
                self.posture = collect_posture()
            except Exception:
                pass
            finally:
                self.posture_running = False
        threading.Thread(target=work, daemon=True).start()

    def send(self, rep):
        rep = dict(rep, token=self.token, tls=tls_report())
        return _http_post_json(self.server, '/api/pc-agent/report', rep, timeout=15)


def run_full_check(server, progress=None):
    """전체 점검 -- 1분 보고 항목 + DNS, ping 4회, 프록시, 최근 Windows 오류, 상위 프로세스.
    progress(퍼센트, 지금 하는 일)를 주면 단계마다 알려 준다 (1.9.1 점검 창의 진행 막대)."""
    import random
    import re
    import socket

    def step(pct, text):
        if progress:
            try:
                progress(pct, text)
            except Exception:
                pass
    t_start = time.time()
    step(5, '네트워크 연결 정보를 읽는 중...')
    gw, local_ip = default_route()
    res = {'ts': int(t_start * 1000), 'gateway': gw, 'ip': local_ip, 'nic': active_nic(local_ip), 'wifi': wifi_info()}
    step(15, '게이트웨이(공유기·스위치) 응답을 확인하는 중...')
    res['gwPing'] = dict(zip(('ms', 'loss'), ping_stats(gw, count=4)))
    step(35, '인터넷과 InfraSight 서버 연결을 확인하는 중...')
    res['internetPing'] = dict(zip(('ms', 'loss'), ping_stats('8.8.8.8', count=2)))
    try:
        host = urllib.parse.urlparse(server).hostname
        res['serverTcpMs'] = tcp_ms(host, urllib.parse.urlparse(server).port or 80)
    except Exception:
        res['serverTcpMs'] = None
    res['internetTcpMs'] = tcp_ms(*INTERNET_TEST)
    step(50, 'DNS(이름 찾기)를 확인하는 중...')
    servers = []
    if IS_WINDOWS:
        out = _run_text(['powershell', '-NoProfile', '-Command',
                         '(Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses) -join ","'], timeout=15)
        servers = [s for s in out.strip().split(',') if s]
    else:
        try:
            servers = [l.split()[1] for l in open('/etc/resolv.conf') if l.startswith('nameserver')]
        except Exception:
            pass
    dns = {'servers': list(dict.fromkeys(servers))[:4]}
    t0 = time.time()
    try:
        socket.getaddrinfo('www.google.com', 443)
        dns['ok'] = True
    except Exception:
        dns['ok'] = False
    dns['positiveMs'] = round((time.time() - t0) * 1000)
    t0 = time.time()
    try:  # 캐시에 없는 이름 -> DNS 서버까지 실제 왕복 시간
        socket.getaddrinfo(f'isx{random.randint(10 ** 7, 10 ** 8)}.example.com', 443)
    except Exception:
        pass
    dns['ms'] = round((time.time() - t0) * 1000)
    res['dns'] = dns
    step(65, '프록시 설정과 최근 Windows 오류 기록을 확인하는 중...')
    if IS_WINDOWS:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as k:
                def _v(name):
                    try:
                        return winreg.QueryValueEx(k, name)[0]
                    except Exception:
                        return None
                res['proxy'] = {'enabled': bool(_v('ProxyEnable')), 'server': _v('ProxyServer'), 'autoConfig': _v('AutoConfigURL')}
        except Exception:
            res['proxy'] = {}
        xml = _run_text(['wevtutil', 'qe', 'System', '/q:*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 86400000]]]',
                         '/f:xml', '/c:200', '/rd:true'], timeout=20)
        srcs = re.findall(r"<Provider Name='([^']+)'", xml) + re.findall(r'<Provider Name="([^"]+)"', xml)
        by = {}
        for s in srcs:
            by[s] = by.get(s, 0) + 1
        res['systemErrors'] = {'count': len(srcs), 'bySource': dict(sorted(by.items(), key=lambda kv: -kv[1])[:8])}
    step(80, '프로그램·디스크·CPU·메모리를 확인하는 중...')
    try:
        res['processes'] = top_processes(8)
    except Exception:
        res['processes'] = {}
    disks = []
    for part in psutil.disk_partitions(all=False):
        try:
            if 'cdrom' in (part.opts or '') or not part.fstype:
                continue
            u = psutil.disk_usage(part.mountpoint)
            disks.append({'mount': part.mountpoint, 'freePct': round(100 - u.percent, 1), 'freeGB': round(u.free / 1073741824, 1)})
        except Exception:
            pass
    res['disks'] = disks
    res['cpu'] = psutil.cpu_percent(interval=1)
    res['mem'] = psutil.virtual_memory().percent
    res['uptimeSec'] = int(time.time() - psutil.boot_time())
    res['user'] = _logged_in_user()
    res['durationSec'] = round(time.time() - t_start, 1)
    return res


def print_check_summary(c):
    def f(v, unit=''):
        return '-' if v is None else f'{v}{unit}'
    print('\n================ InfraSight 네트워크 점검 결과 ================')
    print(f" 이 PC IP       : {f(c.get('ip'))}   게이트웨이: {f(c.get('gateway'))}")
    w = c.get('wifi')
    nic = c.get('nic') or {}
    print(f" 연결           : {'무선 ' + str(w.get('ssid')) + ' 신호 ' + f(w.get('signalPct'), '%') if w else '유선 ' + f(nic.get('linkMbps'), 'Mbps')}")
    g = c.get('gwPing') or {}
    print(f" 게이트웨이 ping: {f(g.get('ms'), 'ms')} (손실 {f(g.get('loss'), '%')})")
    d = c.get('dns') or {}
    print(f" DNS            : {'정상' if d.get('ok') else '실패'} / 조회 {f(d.get('ms'), 'ms')} / 서버 {', '.join(d.get('servers') or []) or '-'}")
    print(f" 인터넷         : {'연결됨' if c.get('internetTcpMs') is not None else '연결 안 됨(또는 회사 정책으로 차단)'}")
    print(f" InfraSight 서버: {f(c.get('serverTcpMs'), 'ms')}")
    print(f" CPU / 메모리   : {f(c.get('cpu'), '%')} / {f(c.get('mem'), '%')}")
    top = (c.get('processes') or {}).get('topCpu') or []
    if top:
        print(' CPU 많이 쓰는 프로그램: ' + ', '.join(f"{p['name']}({p['cpu']}%)" for p in top[:3]))
    for dk in c.get('disks') or []:
        print(f" 디스크 {dk['mount']}: 남은 공간 {dk['freePct']}% ({dk['freeGB']}GB)")
    print('==============================================================')


# ---- 자동 업데이트 (1.5.0, 2026-12-18 -- PC 500대 규모) ----
# 서버가 1분 보고 응답에 update={version, sha256, size}를 주면 새 exe를 받아(같은 폴더의
# InfraSightAgent.new.exe) sha256을 확인한 뒤, 실행 중인 자기 exe의 이름을 .old.exe로 바꾸고
# 새 파일을 그 자리에 놓고 종료한다. 재시작은 예약 작업(1분마다 "안 돌고 있으면 실행")이
# 맡는다. 설치 폴더가 사용자 프로필(%LOCALAPPDATA%) 아래라 관리자 권한(UAC)이 필요 없다.
# 1.5.2(2026-12-18, 192.168.30.15 실측): 1.5.0/1.5.1은 "종료를 기다렸다가 바꿔치기하는
# PowerShell 도우미"를 띄웠는데, 예약 작업이 끝날 때 작업 스케줄러가 그 도우미까지 같이 죽여
# 새 파일(.new.exe)만 받아 두고 교체는 한 번도 안 됐다. 실행 중인 exe도 이름 바꾸기는 되므로
# (PyInstaller onefile 실측 확인) 도우미 없이 이 프로세스 안에서 바로 바꾼다.
UPDATE_NEW_NAME = 'InfraSightAgent.new.exe'
UPDATE_OLD_NAME = 'InfraSightAgent.old.exe'
UPDATE_MAX_BYTES = 200 * 1024 * 1024


def _ver_tuple(v):
    try:
        parts = [int(x) for x in str(v or '').strip().split('.')[:3]]
    except ValueError:
        return None
    return tuple(parts + [0] * (3 - len(parts))) if parts else None


def cleanup_update_leftovers():
    """지난 업데이트가 남긴 .old*.exe(교체 전 파일), 오래된 .new.exe(중간에 실패한 다운로드)를 지운다."""
    if not (IS_WINDOWS and getattr(sys, 'frozen', False)):
        return
    d = os.path.dirname(installed_exe_path())
    try:
        names = os.listdir(d)
    except OSError:
        return
    for name in names:
        low = name.lower()
        if low.startswith('infrasightagent.old') and low.endswith('.exe'):
            min_age = 0
        elif low == UPDATE_NEW_NAME.lower():
            min_age = 600
        else:
            continue
        p = os.path.join(d, name)
        try:
            if time.time() - os.path.getmtime(p) >= min_age:
                os.remove(p)
        except OSError:
            pass


def _download_update(server, token, dest, expect_size):
    import hashlib
    h = hashlib.sha256()
    total = 0
    resp, _ = server_open(server, '/api/pc-agent/update', {'token': token}, 60)
    with resp, open(dest, 'wb') as f:
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > UPDATE_MAX_BYTES or (expect_size and total > expect_size):
                raise RuntimeError('업데이트 파일 크기가 맞지 않습니다')
            h.update(chunk)
            f.write(chunk)
    return total, h.hexdigest()


def swap_in_new_exe(exe, new):
    """exe(실행 중이어도 됨)를 .old로 이름 바꾸고 new를 exe 자리에 놓는다. 실패하면 원래대로 되돌린다."""
    d = os.path.dirname(exe)
    old = os.path.join(d, UPDATE_OLD_NAME)
    try:
        if os.path.exists(old):
            os.remove(old)
    except OSError:   # 예전 .old가 아직 잡혀 있으면 다른 이름으로
        old = os.path.join(d, f'InfraSightAgent.old-{int(time.time())}.exe')
    os.rename(exe, old)
    try:
        os.rename(new, exe)
    except OSError:
        os.rename(old, exe)
        raise
    return old


# 업데이트 서명 확인(1.9.0): 빌드할 때 개인 키로 만든 서명이 맞는 파일만 설치한다(서버의 agent_signing.py).
# 별도 라이브러리 없이 확인하도록 RSA(PKCS#1 v1.5, SHA-256)를 직접 계산한다.
UPDATE_PUBLIC_E = 65537
UPDATE_PUBLIC_N = int(
    'a2ed8d0faeebae073ff85bef5bed70147d75d456bfc851ade811c6b3ccc9f5e19c37582f3453aa280c7567cddafca15f'
    '49c5a2dd824a366c8276f2d1d9d39ac3eb3489bccb4edc990c51150dc5b8cd3b27df881edc26818cfdf5b82e778b81c5'
    '2595343ddf35d15daa435acd29e5222e93e3563cb65c7bd7074bd9906687cc4d57c1ab0b96451efdac3fd0df9be56749'
    '6a88de972361de21c44778dd96d77dfb8aef45e9442c3b179e684e14278192a340b749083353f972151d6a6ddb12f221'
    'c0421d312824ded4639185528443a0b9f853c66053d5a4b8cde9178fd2407d750af907699086a30152840b37f37d415b'
    'e1729d18d5dbc7d70e23f8a7c81124ab18c4f4b32d99d0902b2d68a9053719097aca321c1335d1032369d0d0204659d8'
    '344f26c5cb60ceb6c537564ad51cc0c8f3da82cf317e658b39d5cc721154f9a99cd6bd28812f3eabe4255552dd5fbb4c'
    '92b811cafc43da3236ea46e79cee88cb0599ef11256578661ed01e794980af8de245c4e59e165609a7b13d5c13f13baf', 16)


def update_signature_ok(version, sha256, size, sig_b64, n=UPDATE_PUBLIC_N, e=UPDATE_PUBLIC_E):
    import base64
    import hashlib
    import hmac
    try:
        sig = base64.b64decode(str(sig_b64 or ''), validate=True)
        msg = f'InfraSightAgent-update\n{version}\n{str(sha256).lower()}\n{int(size)}'.encode('utf-8')
    except (ValueError, TypeError):
        return False
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(sig, 'big')
    if len(sig) != k or s >= n:
        return False
    digest_info = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(msg).digest()
    expected = b'\x00\x01' + b'\xff' * (k - 3 - len(digest_info)) + b'\x00' + digest_info
    return hmac.compare_digest(pow(s, e, n).to_bytes(k, 'big'), expected)


def try_self_update(server, token, info):
    """새 버전을 받아 exe를 바꿔 놓았으면 True(호출한 쪽은 바로 종료해야 함)."""
    if not (IS_WINDOWS and getattr(sys, 'frozen', False)) or not isinstance(info, dict):
        return False
    exe = installed_exe_path()
    if os.path.normcase(os.path.abspath(sys.executable)) != os.path.normcase(exe):
        return False   # 설치 위치가 아닌 곳에서 도는 사본은 건드리지 않는다
    want, mine = _ver_tuple(info.get('version')), _ver_tuple(AGENT_VERSION)
    sha = str(info.get('sha256') or '').lower()
    if not want or not mine or want <= mine or len(sha) != 64:
        return False
    new = os.path.join(os.path.dirname(exe), UPDATE_NEW_NAME)
    try:
        if not update_signature_ok(info.get('version'), sha, info.get('size') or 0, info.get('sig')):
            raise RuntimeError('업데이트 파일의 서명이 없거나 맞지 않아 설치하지 않았습니다')
        size, digest = _download_update(server, token, new, int(info['size']))
        if digest != sha or size != int(info['size']):
            raise RuntimeError('업데이트 파일 검증(sha256) 실패')
        swap_in_new_exe(exe, new)
    except Exception as e:
        print('[agent] 자동 업데이트 실패:', e)
        global _LAST_ERROR
        _LAST_ERROR = f'자동 업데이트 실패: {e}'[:300]
        try:
            os.remove(new)
        except OSError:
            pass
        return False
    print(f"[agent] {info.get('version')}(으)로 교체했습니다. 1분 안에 새 버전으로 다시 시작합니다.")
    return True


def exe_file_version(path):
    """설치된 exe의 버전 리소스(FileVersion) -> (1, 6, 0) 같은 튜플, 못 읽으면 None."""
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except OSError:
        return None
    key = 'FileVersion'.encode('utf-16-le') + b'\0\0'
    i = data.find(key)
    if i < 0:
        return None
    p = i + len(key)
    while data[p:p + 2] == b'\0\0' and p < i + len(key) + 8:
        p += 2
    j = p
    while j < p + 64 and data[j:j + 2] != b'\0\0':
        j += 2
    try:
        return _ver_tuple(data[p:j].decode('utf-16-le'))
    except UnicodeDecodeError:
        return None


def silent_should_skip(installed_exe, my_version, agent_running, installed_version):
    """조용한 설치(--silent, GPO 로그온 스크립트처럼 로그인마다 실행)에서 아무것도 하지 않을 경우:
    에이전트가 이미 돌고 있거나, 설치된 버전이 이 설치 파일보다 같거나 새것(자동 업데이트로
    올라감)일 때 -- 그때는 덮어쓰면 오히려 버전이 내려간다. -> (skip, 이유)"""
    if agent_running:
        return True, '이미 실행 중'
    if os.path.exists(installed_exe) and installed_version and my_version and installed_version >= my_version:
        return True, '같거나 새 버전이 이미 설치됨'
    return False, ''


def relaunch_after_update(exe):
    """예약 작업이 없는 PC(시작프로그램 폴더 방식)는 업데이트 뒤 다시 띄워 줄 주체가 없으니 직접 띄운다."""
    try:
        subprocess.Popen([exe, '--after-update'], creationflags=0x00000008 | 0x00000200, close_fds=True)
        return True
    except OSError:
        return False


def run_pc(server, token):
    print(f'InfraSight PC agent -> {server} (1분마다 요약 보고)')
    cleanup_update_leftovers()
    mon = PcMonitor(server, token)
    watch = SecurityWatch(server, token, on_av_change=lambda: mon.maybe_start_posture(force=True))
    watch.start()
    psutil.cpu_percent(None)
    mon._disk_busy()
    next_report = time.time() + 5   # 시작 직후 첫 보고(서버에 바로 나타나게)
    global _LAST_ERROR
    # 상태 아이콘(1.8.0): 서버가 이 PC에 아이콘을 켜 두면(그룹별 설정) 로그인 화면에 뜬다. 보고 주기가 1분이라
    # "연결 끊김" 판정은 3분. 아이콘 관련 실패는 전부 무시 -- 보고에는 영향 없음.
    status = {'mode': 'pc', 'server': server, 'version': AGENT_VERSION, 'hostname': platform.node(),
              'agentExe': installed_exe_path() if getattr(sys, 'frozen', False) else None,
              'failSec': 3 * PC_REPORT_INTERVAL, 'lastOkAt': None, 'lastError': None, 'lastErrorAt': None,
              'tray': None, 'security': None}
    tray_applied = None
    while True:
        try:
            mon.sample()
        except Exception as e:
            _LAST_ERROR = str(e)[:300]
        mon.maybe_start_posture()
        if time.time() >= next_report or watch.urgent:
            next_report = time.time() + PC_REPORT_INTERVAL
            watch.urgent = False
            try:
                rep = mon.build_report()
                wev = watch.pending()
                if wev:
                    rep['watchEvents'] = wev
                resp = mon.send(rep)
                if resp.get('ok'):
                    watch.sent(len(wev))
                    watch.configure(resp.get('watch'))
                try:
                    pc_status_from_report(status, rep)
                    status['lastOkAt'] = time.time()
                    status['secure'] = _TLS['secure']
                    if 'tray' in resp:
                        status['tray'] = bool(resp['tray'])
                        status['security'] = resp.get('security')
                        write_local_status(status, min_interval=0)
                        tray_applied = apply_tray_setting(status['tray'], tray_applied)
                except Exception:
                    pass
                if 'posture' in rep and resp.get('ok'):
                    mon.posture = None
                if resp.get('update') and try_self_update(server, token, resp['update']):
                    if not startup_task_ok(installed_exe_path()):
                        relaunch_after_update(installed_exe_path())
                    sys.stdout.flush()
                    os._exit(0)   # 예약 작업이 1분 안에 새 exe로 다시 띄운다(없으면 위에서 직접 띄움)
                if resp.get('runCheck'):
                    mon.maybe_start_posture(force=True)   # "지금 점검"이면 보안 상태도 새로
                    chk = run_full_check(server)
                    rep = mon.build_report()
                    rep['check'] = chk
                    mon.send(rep)
            except Exception as e:
                print('[agent] PC report failed:', e)
                _LAST_ERROR = str(e)[:300]
                status['lastError'], status['lastErrorAt'] = str(e)[:200], time.time()
        if tray_applied:
            write_local_status(status)   # 아이콘이 켜진 PC만 (5초에 한 번, 실패 무시)
        time.sleep(PC_SAMPLE_SEC)


def pc_enroll(server, key):
    """공용 등록 키로 이 PC를 등록하고 전용 토큰을 받는다."""
    gw, local_ip = default_route()
    nic = active_nic(local_ip)
    r = _http_post_json(server, '/api/pc-agent/enroll',
                        {'key': key, 'machineId': machine_id(), 'hostname': platform.node(), 'mac': nic['mac'],
                         'os': f'{platform.system()} {platform.release()}'}, timeout=15)
    if not r.get('token'):
        raise RuntimeError(r.get('error') or 'enroll failed')
    return r['token']


def create_check_shortcut():
    """바탕화면에 "InfraSight 네트워크 점검" 바로가기(설치된 exe --check)."""
    if not (IS_WINDOWS and getattr(sys, 'frozen', False)):
        return
    exe = installed_exe_path()
    ps = ("$d=[Environment]::GetFolderPath('Desktop'); $s=(New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $d 'InfraSight 네트워크 점검.lnk')); "
          f"$s.TargetPath='{exe}'; $s.Arguments='--check'; $s.WorkingDirectory='{os.path.dirname(exe)}'; $s.Description='느릴 때 눌러서 점검'; "
          "$s.WindowStyle=7; $s.Save()")   # 7 = 최소화 -- 1.9.1부터 점검은 창으로 보여 주므로 명령 창은 숨긴다
    _run_text(['powershell', '-NoProfile', '-Command', ps], timeout=20)


def remove_check_shortcut():
    if not IS_WINDOWS:
        return
    _run_text(['powershell', '-NoProfile', '-Command',
               "Remove-Item (Join-Path ([Environment]::GetFolderPath('Desktop')) 'InfraSight 네트워크 점검.lnk') -ErrorAction SilentlyContinue"], timeout=15)


def main():
    ap = argparse.ArgumentParser(description='InfraSight monitoring agent')
    ap.add_argument('--server', help='InfraSight server base URL, e.g. http://192.168.0.10:5057')
    ap.add_argument('--token', help='device token shown when you registered this device')
    ap.add_argument('--interval', type=float, default=3.0, help='report interval in seconds (default 3)')
    ap.add_argument('--install-startup', action='store_true', help='로그인/재부팅 시 자동 실행 등록 (Windows: 시작프로그램, Linux: crontab @reboot)')
    ap.add_argument('--uninstall-startup', action='store_true', help='자동 실행 등록 해제')
    ap.add_argument('--uninstall', action='store_true', help='에이전트 완전 제거 (자동 시작 해제 + 실행 중인 프로세스 종료 + 설치 폴더 삭제)')
    ap.add_argument('--setup-only', action='store_true', help='설정 저장(+자동시작 등록)만 하고 즉시 종료 (모니터링 루프 실행 안 함)')
    ap.add_argument('--check', action='store_true', help='(PC 모드) 지금 네트워크/PC 점검을 실행하고 결과를 보여준 뒤 서버에 보냄')
    ap.add_argument('--silent', action='store_true', help='(PC 설치 파일) 창·질문·관리자 권한 없이 조용히 설치 -- GPO 로그온 스크립트/일괄 배포용, 여러 번 실행해도 안전')
    ap.add_argument('--no-shortcut', action='store_true', help='바탕화면 "InfraSight 네트워크 점검" 바로가기를 만들지 않음')
    ap.add_argument('--after-update', action='store_true', help=argparse.SUPPRESS)
    ap.add_argument('--tray', action='store_true', help='(설치본이 로그인 때 자동으로 씀) 작업 표시줄 상태 아이콘만 띄움')
    args = ap.parse_args()
    if args.tray:
        if not IS_WINDOWS:
            print('[agent] 상태 아이콘은 Windows에서만 지원합니다.')
            return
        hide_console_window()
        import agent_tray
        agent_tray.run(local_status_path(), _agent_install_dir())
        return
    _ensure_psutil()
    global SILENT
    SILENT = args.silent
    if args.silent or args.after_update:
        hide_console_window()
    if args.after_update:
        # 자동 업데이트로 방금 교체된 exe -- 이전 프로세스가 완전히 끝날 때까지 잠깐 기다린다
        for _ in range(30):
            if not _find_agent_processes():
                break
            time.sleep(1)

    if args.uninstall:
        remove_check_shortcut()
        uninstall_agent()
        return

    if args.uninstall_startup:
        uninstall_startup()
        return

    existing_cfg = load_config()
    if args.silent and IS_WINDOWS and getattr(sys, 'frozen', False):
        others = [p for p in _find_agent_processes() if p.pid != os.getppid()]
        skip, why = silent_should_skip(installed_exe_path(), _ver_tuple(AGENT_VERSION), bool(others),
                                       exe_file_version(installed_exe_path()))
        if skip and existing_cfg.get('token'):
            print(f'[agent] 조용한 설치: 건너뜀 ({why})')
            if why != '이미 실행 중':   # 설치는 돼 있는데 꺼져 있으면 설치된 것을 켜 준다
                try:
                    subprocess.Popen([installed_exe_path()], creationflags=subprocess.CREATE_NO_WINDOW)
                except OSError:
                    pass
            return
    # Either config source counts equally: bytes appended to the exe itself
    # (the per-device one-click installer) or a small InfraSightAgent.cfg
    # sitting next to a reused, already-downloaded exe (see
    # read_sidecar_config's docstring). Embedded wins if somehow both are
    # present -- that only happens with the one-click installer, which is
    # already fully self-contained.
    embedded_cfg = read_embedded_config() or read_sidecar_config()

    # PC 모드(2단계): 설치 파일에 공용 등록 키(enroll)가 들어 있으면, 아직 이 키로
    # 등록하지 않은 경우 처음 한 번 스스로 등록해 이 PC 전용 토큰을 받는다. 그 뒤로는
    # 일반 원클릭 설치와 똑같이 "새 토큰이 내장된 설치"로 처리된다.
    tls_from_installer(embedded_cfg)
    global AGENT_MODE
    AGENT_MODE = existing_cfg.get('mode') or (embedded_cfg or {}).get('mode')
    if embedded_cfg and embedded_cfg.get('mode') == 'pc' and embedded_cfg.get('enroll'):
        AGENT_MODE = 'pc'
        if not existing_cfg.get('token') or existing_cfg.get('enroll') != embedded_cfg['enroll']:
            try:
                tok = pc_enroll(embedded_cfg['server'], embedded_cfg['enroll'])
                embedded_cfg = dict(embedded_cfg, token=tok)
                print('[agent] PC 등록 완료')
            except Exception as e:
                # 서버 주소/토큰을 직접 묻는 서버용 입력 화면으로 넘어가면 헷갈리므로 여기서 끝낸다.
                print('[agent] PC 등록에 실패했습니다 -- InfraSight 서버에 연결되는지(방화벽 5057, 8443 포트), '
                      '설치 파일이 최신인지(관리자가 등록 키를 바꿨다면 새로 받아야 함) 확인해주세요.')
                print('        원인:', e)
                if not args.silent:
                    try:
                        input('\nEnter 키를 누르면 창이 닫힙니다...')
                    except Exception:
                        pass
                sys.exit(1)
        else:
            embedded_cfg = dict(embedded_cfg, token=existing_cfg.get('token'))

    if args.check:
        # 1.9.1(2026-12-21, 사용자 요청 "cmd 창이 뜨는데 설치마법사처럼 그런 화면으로"): Windows에서는
        # 명령 창 대신 점검 창(agent_check_ui.py: 진행 막대 + 항목별 결과)을 띄운다.
        if IS_WINDOWS and AGENT_MODE == 'pc' and existing_cfg.get('token'):
            import agent_check_ui
            agent_check_ui.hide_own_console()

            def _work(progress):
                chk = run_full_check(existing_cfg['server'], progress)
                progress(92, '결과를 관리자에게 보내는 중...')
                try:
                    mon = PcMonitor(existing_cfg['server'], existing_cfg['token'])
                    rep = mon.build_report()
                    rep['check'] = chk
                    mon.send(rep)
                    sent = '점검을 마쳤고, 결과를 관리자에게 보냈습니다.'
                except Exception as e:
                    sent = f'점검을 마쳤지만 결과를 서버로 보내지 못했습니다: {e}'
                return chk, sent
            if agent_check_ui.run(_work, AGENT_VERSION):
                return
        if AGENT_MODE != 'pc' or not existing_cfg.get('token'):
            print('[agent] PC 에이전트가 설치·등록된 PC에서만 점검할 수 있습니다.')
        else:
            print('점검 중입니다... (30초 정도 걸립니다)')
            chk = run_full_check(existing_cfg['server'])
            print_check_summary(chk)
            try:
                mon = PcMonitor(existing_cfg['server'], existing_cfg['token'])
                rep = mon.build_report()
                rep['check'] = chk
                mon.send(rep)
                print('\n결과를 관리자에게 보냈습니다.')
            except Exception as e:
                print('\n결과를 서버로 보내지 못했습니다:', e)
        try:
            input('\nEnter 키를 누르면 창이 닫힙니다...')
        except Exception:
            pass
        return
    # A *different* embedded token than whatever's already saved means this
    # exe was just downloaded for a fresh (re)registration -- re-installing
    # on a machine that already has an old config.json from a previous
    # install (delete + re-register the same PC, for example) is exactly
    # this case, and it used to lose silently: the old check only looked at
    # embedded_cfg when there was *no* existing config at all, so a stale
    # saved token always won and the new one was never even read.
    is_fresh_embedded = bool(embedded_cfg) and embedded_cfg.get('token') and embedded_cfg.get('token') != existing_cfg.get('token')
    # 버그 수정(2026-12-18, PC 에이전트 1.4.0 배포 중 192.168.30.15에서 실측): 이미 설치된 PC에서
    # 새 버전 설치 파일을 실행하면 토큰이 같아 is_fresh_embedded가 False -> 표준 위치로 복사(재배치)를
    # 건너뛰고, 아래 another_agent_running()에서 "이미 실행 중"으로 그냥 종료했다. 즉 다시 설치해도
    # 기존 버전이 계속 돌아 업데이트가 불가능했다. 내장 설정이 있는 설치 파일이 표준 설치 위치가
    # 아닌 곳(다운로드 폴더 등)에서 실행되면, 토큰이 같아도 "업데이트"로 보고 기존 프로세스를
    # 멈추고 자신을 표준 위치로 복사해 다시 띄운다(자동 시작 등록은 그대로 두고 재등록하지 않음).
    is_upgrade_run = (not is_fresh_embedded and bool(embedded_cfg) and bool(embedded_cfg.get('token'))
                      and getattr(sys, 'frozen', False) and IS_WINDOWS
                      and os.path.normcase(os.path.abspath(sys.executable)) != os.path.normcase(installed_exe_path()))
    # Linux도 같다(2026-12-20): 설치 위치가 아닌 곳에서 설치 파일(토큰 내장)을 실행했거나
    # "agent.py --server --token --install-startup"으로 실행했으면, 토큰이 같아도 다시 설치하는 것이다.
    linux_install = (not IS_WINDOWS and not args.setup_only
                     and (bool((embedded_cfg or {}).get('token')) or bool(args.server and args.token and args.install_startup))
                     and os.path.realpath(__file__) != os.path.realpath(_linux_installed_script()))
    if linux_install:
        others = _other_user_agents()
        if others:
            names = ', '.join(sorted({u for u, _ in others}))
            print(f'[agent] 이 서버에 다른 계정({names})으로 설치된 에이전트가 실행 중이라 설치를 중단했습니다 (바뀐 것 없음).\n'
                  f'        그 계정으로 로그인해서 이 설치 파일을 실행하거나, 그 계정에서 먼저 제거해주세요.')
            sys.exit(1)
    had_install = linux_install and os.path.exists(_linux_installed_script())

    # Computed before the relocate call (not after, as before) so the
    # resolved server/token can be handed to the relaunched copy explicitly
    # -- see relocate_and_relaunch_if_needed's docstring for why that matters
    # for a sidecar-file config specifically.
    server = args.server or (embedded_cfg.get('server') if is_fresh_embedded or (linux_install and embedded_cfg) else None) or existing_cfg.get('server')
    token = args.token or (embedded_cfg.get('token') if is_fresh_embedded else None) or existing_cfg.get('token')

    # Hide as early as possible -- not just right before the report loop --
    # whenever server/token are already resolved, so a double-clicked
    # one-click installer or sidecar-config exe never shows even a brief
    # flash while it relocates and relaunches itself below. Skipped here
    # when server/token are still missing: that path falls through to
    # prompt_for_config() further down, which needs a visible window.
    if server and token:
        hide_console_window()

    # 버그 수정(2026-10-18, Linux 원클릭 백그라운드 설치 구현 중 실측으로
    # 발견): is_fresh_embedded 쪽 자동 시작 등록은 재배치 시도 *전에* 먼저
    # 해야 한다 -- 재배치가 성공하면 바로 아래에서 곧장 return하고, 그렇게
    # 재배치된 "자식" 프로세스 쪽에서는 config.json이 이미 (재배치 과정에서
    # save_config로) 저장돼 있어 is_fresh_embedded가 다시 False로 계산되므로,
    # 원래 이 블록이 있던 자리(재배치 분기 다음)로는 부모/자식 어느 쪽에서도
    # 실제로 도달하지 못했다 -- 즉 원클릭 설치의 가장 흔한 경로(재배치 성공)
    # 에서 자동 시작이 단 한 번도 등록되지 않고 있었다. server/token은 이미
    # 위에서 다 정해진 뒤이므로 여기서 먼저 호출해도 안전하다.
    startup_registered = False
    # 업데이트(is_upgrade_run)도 같은 단계를 거친다(2026-12-18, 1.4.1에서도 192.168.30.15가 1.3.1로 남은
    # 원인): 기존 에이전트는 예약 작업(S4U, 다른 로그온 세션)으로 돌고 있어 일반 권한으로는 멈출 수 없고
    # exe 파일도 잠겨 있다. 관리자 권한(UAC)으로 도는 작업 등록 스크립트가 그 프로세스를 멈추고 작업을
    # 다시 등록해야 아래 재배치(파일 교체)가 성공한다.
    if (is_fresh_embedded or is_upgrade_run or linux_install) and server and token:
        if AGENT_MODE == 'pc':
            save_config({'server': server, 'token': token})
        install_startup(allow_elevate=not args.silent)
        startup_registered = True
        if AGENT_MODE == 'pc' and not args.no_shortcut:
            create_check_shortcut()

    if (is_fresh_embedded or is_upgrade_run or linux_install) and relocate_and_relaunch_if_needed(server, token):
        if is_upgrade_run:
            print('[agent] 새 버전으로 업데이트했습니다.')
        elif had_install:
            print(f'[agent] 기존 에이전트를 멈추고 이번에 받은 설치 파일(버전 {AGENT_VERSION})로 교체했습니다.')
        return  # the relocated copy takes over from here; this process is done

    from_prompt = False

    if (not server or not token) and args.silent:
        print('[agent] 조용한 설치: 서버 주소/토큰이 없습니다 (InfraSight에서 받은 PC 설치 파일을 사용하세요).')
        sys.exit(2)
    if not server or not token:
        prompted = prompt_for_config()
        server, token = prompted['server'], prompted['token']
        from_prompt = True

    if not server or not token:
        print('[agent] 서버 주소와 토큰이 필요합니다.')
        sys.exit(1)

    if args.server or args.token or from_prompt or is_fresh_embedded:
        save_config({'server': server, 'token': token})

    # is_fresh_embedded 쪽은 위에서 이미 처리됐으니(재배치 성공/실패 어느
    # 쪽이든) 여기서 또 부르면 중복 호출 -- not is_fresh_embedded로 막는다.
    if args.install_startup and not startup_registered:
        install_startup(allow_elevate=True)
        startup_registered = True

    # 재발 방지(2026-11-12, 192.168.30.15 사례): --install-startup도
    # --setup-only의 "(+자동시작 등록)"도 명시적으로 안 넘기고 그냥
    # `agent.py --server .. --token ..`으로만 돌린 PC는 재부팅/Windows
    # 업데이트로 한 번 꺼지면 다시는 안 켜졌다 -- 시작프로그램 등록이
    # 아예 안 돼 있었기 때문. server/token이 정상적으로 확정된 모든
    # 경로에서 자동시작 등록을 보장해서, 이 플래그를 깜빡해도(그리고
    # Windows 업데이트가 기존 등록을 지워버려도) 다음 실행 때 스스로
    # 복구되게 한다. install_startup()은 매번 같은 내용을 덮어쓰는
    # idempotent 동작이라 이미 등록돼 있어도 안전하다.
    if not startup_registered:
        install_startup()

    if args.setup_only:
        print('[agent] 설정 완료. 모니터링은 백그라운드에서 시작됩니다.')
        return

    # Only an interactive prompt() exchange earns a visible window -- the
    # user just typed into it, so leave it up so they can see it actually
    # started. Every other path (embedded-config installer, saved config,
    # explicit --server/--token) has nothing left for a human to read here;
    # hide before the loop runs forever, as the guaranteed-to-work fallback
    # for whatever relocate_and_relaunch_if_needed() above could not do.
    if not from_prompt:
        hide_console_window()
    # 중복 실행 방지(2026-12-03): 로그인 없이 실행되는 예약 작업(부팅 시/1분마다
    # 재확인)과 설치 직후 띄운 프로세스, 또는 예전 시작프로그램 항목이 겹쳐도
    # 에이전트는 하나만 돈다 -- 나보다 먼저 떠 있는 에이전트가 있으면 조용히
    # 물러난다(예약 작업은 1분 뒤 다시 확인하므로 남은 쪽이 죽어도 곧 다시 뜸).
    # 나를 띄운 부모(설치 파일)는 곧 끝나므로 제외.
    if another_agent_running():
        print('[agent] 이미 실행 중인 에이전트가 있어 종료합니다.')
        return
    if AGENT_MODE == 'pc':
        run_pc(server, token)
    else:
        run(server, token, args.interval)


if __name__ == '__main__':
    main()
