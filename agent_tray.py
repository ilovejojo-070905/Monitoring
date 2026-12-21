"""에이전트 상태 아이콘 (작업 표시줄 오른쪽 알림 영역) -- 2026-12-18.

에이전트를 설치한 서버에 로그인하면 아이콘이 떠서 이 서버의 InfraSight 연결 상태와
CPU/메모리/디스크를 보여 준다.

안전 원칙 (서비스 중인 서버에 영향 없게):
- 에이전트 본체와 별도 프로세스, 별도 파일 이름(InfraSightTray.exe) -- 에이전트의 중복 실행 검사
  (InfraSightAgent.exe 이름 기준)와 자동 업데이트 교체에 걸리지 않는다
- 에이전트가 남기는 status.json을 5초마다 읽기만 한다. 네트워크 접속도, 서버/에이전트 제어도 없다
  (메뉴에 "에이전트 종료" 없음 -- 아이콘만 닫을 수 있다)
- 추가 부품 없이 Windows 기본 기능(ctypes)만 쓴다 -- 에이전트 빌드 환경/크기 그대로
- 이 프로그램이 죽어도 에이전트 보고는 그대로 계속된다
"""
import ctypes
import json
import os
import struct
import time
import webbrowser
from ctypes import wintypes
from datetime import datetime
from urllib.parse import urlsplit

STALE_SEC = 120          # status.json이 이만큼 안 바뀌면 에이전트가 멈춘 것으로 본다
FAIL_SEC = 60            # 마지막 성공 보고가 이만큼 지나면 "연결 끊김"
HIGH_PCT = 90
REFRESH_MS = 5000
COLORS = {'ok': (34, 160, 90), 'warn': (230, 160, 20), 'crit': (215, 55, 55), 'down': (120, 120, 120)}
LABELS = {'ok': '정상', 'warn': '사용률 높음', 'crit': 'InfraSight 연결 끊김', 'down': '에이전트 멈춤'}
SEV_KO = {'crit': '위험', 'warn': '주의'}


# ---------------------------------------------------------------- 순수 로직 (테스트 대상) --
def load_status(path):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return None


def _connected(st, now):
    return bool(st.get('lastOkAt')) and now - st['lastOkAt'] <= (st.get('failSec') or FAIL_SEC)


def tray_state(st, now=None):
    now = time.time() if now is None else now
    if not st or now - (st.get('updatedAt') or 0) > STALE_SEC:
        return 'down'
    if not _connected(st, now):
        return 'crit'
    sec = (st.get('security') or {}).get('status')
    if sec == 'crit':
        return 'crit'
    if sec == 'warn' or any((st.get(k) or 0) >= HIGH_PCT for k in ('cpu', 'mem', 'disk')):
        return 'warn'
    return 'ok'


def state_label(st, now=None):
    now = time.time() if now is None else now
    state = tray_state(st, now)
    if state in ('ok', 'down'):
        return LABELS[state]
    if not _connected(st, now):
        return LABELS['crit']
    sec = (st.get('security') or {}).get('status')
    if sec in ('crit', 'warn'):
        n = len((st.get('security') or {}).get('findings') or [])
        return f"보안 점검 {SEV_KO[sec]}" + (f' {n}건' if n else '')
    return LABELS['warn']


def _ago(ts, now):
    if not ts:
        return '없음'
    s = max(0, int(now - ts))
    if s < 60:
        return f'{s}초 전'
    if s < 3600:
        return f'{s // 60}분 전'
    if s < 86400:
        return f'{s // 3600}시간 전'
    return f'{s // 86400}일 전'


def dashboard_url(server):
    """에이전트가 보고하는 주소(보통 http://서버:5057)에서 대시보드(https://서버:8443) 주소를 만든다."""
    try:
        u = urlsplit(server or '')
        if not u.hostname:
            return None
        if u.port == 5057:
            return f'https://{u.hostname}:8443/'
        return f'{u.scheme}://{u.netloc}/'
    except Exception:
        return None


def menu_lines(st, now=None):
    """메뉴에 보일 정보 줄 (선택 불가 항목)."""
    now = time.time() if now is None else now
    state = tray_state(st, now)
    lines = [f'InfraSight 에이전트: {state_label(st, now)}']
    if not st:
        lines.append('에이전트 상태 정보가 아직 없습니다')
        return lines
    if st.get('mode') == 'pc':
        sec = st.get('security')
        if sec and sec.get('status') in ('crit', 'warn'):
            for f in (sec.get('findings') or [])[:6]:
                lines.append(f"  [{SEV_KO.get(f.get('level'), '')}] {f.get('title')}")
        elif sec and sec.get('status') == 'good':
            lines.append('보안 점검: 문제 없음')
        else:
            lines.append('보안 점검: 아직 결과 없음')
        if sec and sec.get('checkedAt'):
            lines.append(f"  마지막 보안 점검 {_ago(sec['checkedAt'] / 1000, now)}")
    lines.append(f"보고 대상: {st.get('server') or '-'}")
    if st.get('lastOkAt'):
        lines.append(f"마지막 보고 성공: {_ago(st['lastOkAt'], now)} ({datetime.fromtimestamp(st['lastOkAt']):%H:%M:%S})")
    else:
        lines.append('아직 보고에 성공하지 못했습니다')
    if st.get('secure') is not None:
        lines.append('통신 암호화: ' + ('사용 중 (HTTPS)' if st['secure'] else '아직 사용 안 함 (HTTP)'))
    if st.get('lastError') and (st.get('lastErrorAt') or 0) >= (st.get('lastOkAt') or 0):
        lines.append(f"오류: {str(st['lastError'])[:80]}")
    if state == 'down':
        lines.append(f"에이전트 상태 갱신 없음 ({_ago(st.get('updatedAt'), now)})")
    lines.append(f"CPU {st.get('cpu', '-')}% · 메모리 {st.get('mem', '-')}% · 디스크 {st.get('disk', '-')}%")
    for d in (st.get('disks') or [])[:4]:
        lines.append(f"  {d.get('mount', '?')}  {d.get('usedPct', '-')}% 사용 (여유 {d.get('freeGB', '-')}GB)")
    net = st.get('net') or {}
    if net:
        parts = [str(net.get('adapter') or '네트워크')]
        if net.get('wifiSignal') is not None:
            parts.append(f"신호 {net['wifiSignal']}%")
        if net.get('gwMs') is not None:
            parts.append(f"게이트웨이 {net['gwMs']}ms" + (f" (손실 {net['gwLoss']}%)" if net.get('gwLoss') else ''))
        if net.get('inetOk') is False:
            parts.append('인터넷 응답 없음')
        elif net.get('inetMs') is not None:
            parts.append(f"인터넷 {net['inetMs']}ms")
        lines.append(' · '.join(parts))
    lines.append(f"에이전트 {st.get('version') or '-'} · {st.get('hostname') or ''}")
    return lines


def tooltip(st, now=None):
    state = tray_state(st, now)
    t = f'InfraSight 에이전트: {state_label(st, now)}'
    if st and state != 'down':
        t += f"\nCPU {st.get('cpu', '-')}% · 메모리 {st.get('mem', '-')}% · 디스크 {st.get('disk', '-')}%"
    return t[:127]


def icon_dib(state, size=32):
    """아이콘 이미지(DIB: BITMAPINFOHEADER + BGRA + AND 마스크) -- CreateIconFromResourceEx용."""
    r, g, b = COLORS[state]
    rad = size * 7 // 32
    px = bytearray()
    for row in range(size - 1, -1, -1):          # DIB는 아래 줄부터
        y = row
        for x in range(size):
            # 둥근 사각형 안쪽인지
            cx = min(max(x, rad), size - 1 - rad)
            cy = min(max(y, rad), size - 1 - rad)
            inside = (x - cx) ** 2 + (y - cy) ** 2 <= rad * rad
            if not inside:
                px += b'\x00\x00\x00\x00'
                continue
            s = size / 32
            white = (13 * s <= x < 19 * s and 7 * s <= y < 25 * s) or \
                    (10 * s <= x < 22 * s and (6 * s <= y < 9 * s or 23 * s <= y < 26 * s))
            slash = state == 'down' and abs((x + y) - (size - 1)) <= 1.5 * s
            if slash:
                px += bytes((40, 40, 40, 255))
            elif white:
                px += b'\xff\xff\xff\xff'
            else:
                px += bytes((b, g, r, 255))
    mask = b'\x00' * (((size + 31) // 32) * 4 * size)
    header = struct.pack('<IiiHHIIiiII', 40, size, size * 2, 1, 32, 0, len(px) + len(mask), 0, 0, 0, 0)
    return header + bytes(px) + mask


# ---------------------------------------------------------------- Windows 알림 영역 아이콘 --
WM_DESTROY, WM_COMMAND, WM_TIMER, WM_NULL = 0x0002, 0x0111, 0x0113, 0x0000
WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_APP = 0x0202, 0x0203, 0x0205, 0x8000
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 0x10
MF_STRING, MF_GRAYED, MF_SEPARATOR = 0, 1, 0x800
TPM_RETURNCMD, TPM_RIGHTBUTTON, TPM_NONOTIFY = 0x100, 0x2, 0x80
CMD_DASHBOARD, CMD_FOLDER, CMD_CLOSE, CMD_CHECK = 1001, 1002, 1003, 1004
CALLBACK_MSG = WM_APP + 1

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class GUID(ctypes.Structure):
    _fields_ = [('Data1', wintypes.DWORD), ('Data2', wintypes.WORD), ('Data3', wintypes.WORD), ('Data4', ctypes.c_ubyte * 8)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('hWnd', wintypes.HWND), ('uID', wintypes.UINT), ('uFlags', wintypes.UINT),
                ('uCallbackMessage', wintypes.UINT), ('hIcon', wintypes.HICON), ('szTip', wintypes.WCHAR * 128),
                ('dwState', wintypes.DWORD), ('dwStateMask', wintypes.DWORD), ('szInfo', wintypes.WCHAR * 256),
                ('uTimeoutOrVersion', wintypes.UINT), ('szInfoTitle', wintypes.WCHAR * 64), ('dwInfoFlags', wintypes.DWORD),
                ('guidItem', GUID), ('hBalloonIcon', wintypes.HICON)]


class WNDCLASSW(ctypes.Structure):
    _fields_ = [('style', wintypes.UINT), ('lpfnWndProc', WNDPROC), ('cbClsExtra', ctypes.c_int), ('cbWndExtra', ctypes.c_int),
                ('hInstance', wintypes.HINSTANCE), ('hIcon', wintypes.HICON), ('hCursor', wintypes.HANDLE),
                ('hbrBackground', wintypes.HBRUSH), ('lpszMenuName', wintypes.LPCWSTR), ('lpszClassName', wintypes.LPCWSTR)]


def _api():
    u, s, k = ctypes.WinDLL('user32', use_last_error=True), ctypes.WinDLL('shell32'), ctypes.WinDLL('kernel32', use_last_error=True)
    u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u.DefWindowProcW.restype = LRESULT
    u.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    u.CreateWindowExW.restype = wintypes.HWND
    u.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    u.RegisterClassW.restype = wintypes.ATOM
    u.CreateIconFromResourceEx.argtypes = [ctypes.c_char_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD, ctypes.c_int, ctypes.c_int, wintypes.UINT]
    u.CreateIconFromResourceEx.restype = wintypes.HICON
    u.CreatePopupMenu.restype = wintypes.HMENU
    u.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    u.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.LPVOID]
    u.TrackPopupMenu.restype = wintypes.BOOL
    u.DestroyMenu.argtypes = [wintypes.HMENU]
    u.SetForegroundWindow.argtypes = [wintypes.HWND]
    u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, wintypes.LPVOID]
    u.SetTimer.restype = ctypes.c_size_t
    u.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    u.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    u.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    u.DispatchMessageW.restype = LRESULT
    u.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    u.RegisterWindowMessageW.restype = wintypes.UINT
    u.DestroyWindow.argtypes = [wintypes.HWND]
    s.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    s.Shell_NotifyIconW.restype = wintypes.BOOL
    k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    k.GetModuleHandleW.restype = wintypes.HMODULE
    k.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    k.CreateMutexW.restype = wintypes.HANDLE
    return u, s, k


class AgentTray:
    def __init__(self, status_path, folder):
        self.status_path, self.folder = status_path, folder
        self.u, self.s, self.k = _api()
        self.st, self.state = None, None
        self.icons = {}
        self._proc = WNDPROC(self._wndproc)    # 참조 유지 (GC되면 크래시)
        self.taskbar_created = self.u.RegisterWindowMessageW('TaskbarCreated')
        hinst = self.k.GetModuleHandleW(None)
        wc = WNDCLASSW(lpfnWndProc=self._proc, hInstance=hinst, lpszClassName='InfraSightAgentTrayWnd')
        self.u.RegisterClassW(ctypes.byref(wc))
        self.hwnd = self.u.CreateWindowExW(0, 'InfraSightAgentTrayWnd', 'InfraSight Agent Tray', 0, 0, 0, 0, 0, None, None, hinst, None)
        self.nid = NOTIFYICONDATAW()
        self.nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        self.nid.hWnd, self.nid.uID, self.nid.uCallbackMessage = self.hwnd, 1, CALLBACK_MSG

    def _icon(self, state):
        if state not in self.icons:
            dib = icon_dib(state)
            self.icons[state] = self.u.CreateIconFromResourceEx(dib, len(dib), True, 0x00030000, 32, 32, 0)
        return self.icons[state]

    def _add(self):
        self.st = load_status(self.status_path)
        self.state = tray_state(self.st)
        self.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        self.nid.hIcon = self._icon(self.state)
        self.nid.szTip = tooltip(self.st)
        self.s.Shell_NotifyIconW(NIM_ADD, ctypes.byref(self.nid))

    def refresh(self):
        st = load_status(self.status_path)
        if st and st.get('tray') is False:     # 관리자가 이 PC(그룹)의 아이콘을 끔
            self.u.DestroyWindow(self.hwnd)
            return
        state = tray_state(st)
        prev = self.state
        self.st, self.state = st, state
        self.nid.uFlags = NIF_ICON | NIF_TIP
        self.nid.hIcon = self._icon(state)
        self.nid.szTip = tooltip(st)
        # 연결 끊김/복구는 풍선 알림 (서버 모드만 -- PC 사용자 화면에는 알림을 띄우지 않는다)
        if st and st.get('mode') == 'pc':
            pass
        elif prev in ('ok', 'warn') and state in ('crit', 'down'):
            self._balloon('InfraSight 연결 끊김' if state == 'crit' else 'InfraSight 에이전트 멈춤',
                          '이 서버의 상태 보고가 InfraSight에 들어가지 않고 있습니다.')
        elif prev in ('crit', 'down') and state in ('ok', 'warn'):
            self._balloon('InfraSight 연결 복구', '이 서버의 상태 보고가 다시 정상으로 들어갑니다.')
        self.s.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self.nid))

    def _balloon(self, title, msg):
        self.nid.uFlags |= NIF_INFO
        self.nid.szInfoTitle, self.nid.szInfo, self.nid.dwInfoFlags = title[:63], msg[:255], 1
        self.s.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self.nid))
        self.nid.uFlags &= ~NIF_INFO

    def _menu(self):
        self.refresh()
        h = self.u.CreatePopupMenu()
        for i, line in enumerate(menu_lines(self.st)):
            self.u.AppendMenuW(h, MF_STRING | MF_GRAYED, 2000 + i, line)
            if i == 0:
                self.u.AppendMenuW(h, MF_SEPARATOR, 0, None)
        self.u.AppendMenuW(h, MF_SEPARATOR, 0, None)
        if (self.st or {}).get('mode') == 'pc':
            if (self.st or {}).get('agentExe'):
                self.u.AppendMenuW(h, MF_STRING, CMD_CHECK, '지금 점검 (네트워크·PC 상태)')
        else:
            if dashboard_url((self.st or {}).get('server')):
                self.u.AppendMenuW(h, MF_STRING, CMD_DASHBOARD, 'InfraSight 대시보드 열기')
            self.u.AppendMenuW(h, MF_STRING, CMD_FOLDER, '에이전트 폴더 열기')
        self.u.AppendMenuW(h, MF_SEPARATOR, 0, None)
        self.u.AppendMenuW(h, MF_STRING, CMD_CLOSE, '아이콘 닫기 (에이전트 보고는 계속됩니다)')
        pt = wintypes.POINT()
        self.u.GetCursorPos(ctypes.byref(pt))
        self.u.SetForegroundWindow(self.hwnd)
        cmd = self.u.TrackPopupMenu(h, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, self.hwnd, None)
        self.u.PostMessageW(self.hwnd, WM_NULL, 0, 0)
        self.u.DestroyMenu(h)
        self._command(cmd)

    def _command(self, cmd):
        if cmd == CMD_CHECK:
            exe = (self.st or {}).get('agentExe')
            if exe and os.path.exists(exe):
                try:
                    import subprocess
                    # 1.9.1부터 점검 결과는 창(agent_check_ui)으로 보여 주므로 명령 창 없이 실행 (CREATE_NO_WINDOW)
                    subprocess.Popen([exe, '--check'], creationflags=0x08000000)
                except Exception:
                    pass
            return
        if cmd == CMD_DASHBOARD and (self.st or {}).get('mode') == 'pc':
            return
        if cmd == CMD_DASHBOARD:
            url = dashboard_url((self.st or {}).get('server'))
            if url:
                webbrowser.open(url)
        elif cmd == CMD_FOLDER:
            try:
                os.startfile(self.folder)
            except Exception:
                pass
        elif cmd == CMD_CLOSE:
            self.u.DestroyWindow(self.hwnd)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == CALLBACK_MSG:
                ev = lparam & 0xFFFF
                if ev in (WM_LBUTTONUP, WM_RBUTTONUP):
                    self._menu()
                elif ev == WM_LBUTTONDBLCLK:
                    self._command(CMD_DASHBOARD)
                return 0
            if msg == WM_TIMER:
                self.refresh()
                return 0
            if msg == self.taskbar_created:     # 탐색기가 다시 시작되면 아이콘 다시 등록
                self._add()
                return 0
            if msg == WM_DESTROY:
                self.s.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self.nid))
                self.u.PostQuitMessage(0)
                return 0
        except Exception:
            pass
        return self.u.DefWindowProcW(hwnd, msg, wparam, lparam)

    def run(self):
        self._add()
        self.u.SetTimer(self.hwnd, 1, REFRESH_MS, None)
        msg = wintypes.MSG()
        while self.u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.u.TranslateMessage(ctypes.byref(msg))
            self.u.DispatchMessageW(ctypes.byref(msg))


def run(status_path, folder):
    """같은 사용자 화면에 하나만 (이미 떠 있으면 조용히 끝)."""
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    k.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    k.CreateMutexW.restype = wintypes.HANDLE
    run.mutex = k.CreateMutexW(None, False, 'Local\\InfraSightAgentTray')
    if ctypes.get_last_error() == 183:   # ERROR_ALREADY_EXISTS
        return
    AgentTray(status_path, folder).run()
