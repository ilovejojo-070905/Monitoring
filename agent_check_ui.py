"""PC 에이전트 "지금 점검" 창 -- 2026-12-21.

사용자 요청: "아이콘에서 지금 점검 하면 cmd 창이 뜨는데 이걸 설치마법사처럼 그런 화면으로 바꿔줘".
예전에는 검은 명령 창에 글자로 결과를 찍고 "Enter 키를 누르면 창이 닫힙니다"를 기다렸다.
이제 설치 마법사(NSIS)와 비슷한 창을 띄운다:
  - 위: 흰 머리말(제목 + 한 줄 설명)
  - 가운데: 진행 막대 + 지금 하는 단계, 끝나면 항목별 결과([정상]/[주의]/[문제])
  - 아래: [다시 점검] [닫기]

상태 아이콘(agent_tray.py)과 같은 원칙: 추가 부품 없이 Windows 기본 기능(ctypes)만 쓴다 --
에이전트 빌드 환경/크기 그대로. 창을 만들지 못하면 메시지 상자로 결과만 보여 준다.
점검 자체(run_full_check)와 서버 전송은 agent.py가 그대로 하고, 이 파일은 화면만 맡는다.
"""
import ctypes
import os
import sys
import threading
from ctypes import wintypes

TITLE = 'InfraSight 네트워크 점검'
LEVEL_TAG = {'ok': '정상', 'warn': '주의', 'bad': '문제', 'info': '정보'}


# ---------------------------------------------------------------- 순수 로직 (테스트 대상) --
def _f(v, unit=''):
    return '-' if v is None else f'{v}{unit}'


def check_rows(c):
    """점검 결과 -> [(수준, 항목, 값)]. 수준: ok / warn / bad / info."""
    c = c or {}
    rows = [('info', '이 PC', f"{_f(c.get('ip'))}   (게이트웨이 {_f(c.get('gateway'))})")]
    w, nic = c.get('wifi'), c.get('nic') or {}
    if w:
        sig = w.get('signalPct')
        rows.append(('warn' if sig is not None and sig < 50 else 'ok', '연결', f"무선 {w.get('ssid') or ''}  신호 {_f(sig, '%')}"))
    else:
        mbps = nic.get('linkMbps')
        rows.append(('warn' if mbps is not None and mbps < 100 else 'ok', '연결', f"유선 {_f(mbps, 'Mbps')}"))
    g = c.get('gwPing') or {}
    if g.get('ms') is None:
        rows.append(('bad', '게이트웨이 응답', '응답 없음'))
    else:
        rows.append(('warn' if (g.get('loss') or 0) > 0 or g['ms'] > 100 else 'ok', '게이트웨이 응답',
                     f"{g['ms']}ms  (손실 {_f(g.get('loss'), '%')})"))
    d = c.get('dns') or {}
    servers = ', '.join(d.get('servers') or []) or '-'
    if not d.get('ok'):
        rows.append(('bad', 'DNS(이름 찾기)', f'실패   서버 {servers}'))
    else:
        rows.append(('warn' if (d.get('ms') or 0) > 300 else 'ok', 'DNS(이름 찾기)', f"{_f(d.get('ms'), 'ms')}   서버 {servers}"))
    if c.get('internetTcpMs') is None:
        rows.append(('warn', '인터넷', '연결 안 됨 (회사 정책으로 막혀 있을 수 있음)'))
    else:
        rows.append(('ok', '인터넷', f"연결됨  {c['internetTcpMs']}ms"))
    s = c.get('serverTcpMs')
    rows.append(('bad', 'InfraSight 서버', '연결 안 됨') if s is None else
                ('warn' if s > 200 else 'ok', 'InfraSight 서버', f'{s}ms'))
    for key, label in (('cpu', 'CPU'), ('mem', '메모리')):
        v = c.get(key)
        rows.append(('warn' if v is not None and v >= 90 else 'ok', label, _f(v, '%')))
    for dk in c.get('disks') or []:
        mount = str(dk.get('mount') or '').rstrip('\\/') or '/'    # 한글 글꼴은 \ 를 ₩로 그려서 C:\ -> C:
        rows.append(('warn' if (dk.get('freePct') or 0) < 10 else 'ok', f'디스크 {mount}',
                     f"남은 공간 {dk.get('freePct')}%  ({dk.get('freeGB')}GB)"))
    top = (c.get('processes') or {}).get('topCpu') or []
    if top:
        names = [f"{str(p.get('name') or '')[:-4] if str(p.get('name') or '').lower().endswith('.exe') else p.get('name')}({p.get('cpu')}%)" for p in top[:3]]
        rows.append(('info', 'CPU 많이 쓰는 프로그램', ', '.join(names)))
    se = c.get('systemErrors')
    if se is not None:
        n = se.get('count') or 0
        rows.append(('warn' if n >= 20 else 'ok', 'Windows 오류 기록', f'최근 24시간 {n}건'))
    px = c.get('proxy') or {}
    if px.get('enabled') or px.get('autoConfig'):
        rows.append(('info', '프록시', px.get('server') or px.get('autoConfig') or '사용'))
    return rows


def summary_text(rows):
    bad = sum(1 for r in rows if r[0] == 'bad')
    warn = sum(1 for r in rows if r[0] == 'warn')
    if not bad and not warn:
        return '문제 없음 -- 네트워크와 PC 상태가 정상입니다.'
    parts = ([f'문제 {bad}개'] if bad else []) + ([f'확인 필요 {warn}개'] if warn else [])
    return ', '.join(parts) + ' -- 아래 [문제]/[주의] 항목을 확인하세요.'


def rows_text(rows):
    """결과 칸에 넣을 글 (탭으로 열 맞춤, 줄바꿈은 Windows 편집 칸에 맞게 CRLF)."""
    return '\r\n'.join(f'[{LEVEL_TAG[lv]}]\t{label}\t{value}' for lv, label, value in rows)


# ---------------------------------------------------------------- Windows 창 --
WS_OVERLAPPED, WS_CAPTION, WS_SYSMENU, WS_MINIMIZEBOX = 0, 0x00C00000, 0x00080000, 0x00020000
WS_CHILD, WS_VISIBLE, WS_TABSTOP, WS_VSCROLL, WS_BORDER, WS_DISABLED = 0x40000000, 0x10000000, 0x00010000, 0x00200000, 0x00800000, 0x08000000
ES_MULTILINE, ES_READONLY, ES_AUTOVSCROLL = 0x0004, 0x0800, 0x0040
BS_PUSHBUTTON, BS_DEFPUSHBUTTON = 0, 1
SS_LEFT, SS_NOPREFIX = 0, 0x80
WM_DESTROY, WM_CLOSE, WM_COMMAND, WM_TIMER, WM_PAINT = 0x0002, 0x0010, 0x0111, 0x0113, 0x000F
WM_SETFONT, WM_SETICON, WM_CTLCOLORSTATIC, WM_CTLCOLOREDIT = 0x0030, 0x0080, 0x0138, 0x0133
PBM_SETRANGE32, PBM_SETPOS = 0x0406, 0x0402
EM_SETTABSTOPS, EM_SETSEL = 0x00CB, 0x00B1
IDOK, IDCANCEL, ID_RETRY = 1, 2, 1001
COLOR_BTNFACE = 15
LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [('style', wintypes.UINT), ('lpfnWndProc', WNDPROC), ('cbClsExtra', ctypes.c_int), ('cbWndExtra', ctypes.c_int),
                ('hInstance', wintypes.HINSTANCE), ('hIcon', wintypes.HICON), ('hCursor', wintypes.HANDLE),
                ('hbrBackground', wintypes.HBRUSH), ('lpszMenuName', wintypes.LPCWSTR), ('lpszClassName', wintypes.LPCWSTR)]


class PAINTSTRUCT(ctypes.Structure):
    _fields_ = [('hdc', wintypes.HDC), ('fErase', wintypes.BOOL), ('rcPaint', wintypes.RECT), ('fRestore', wintypes.BOOL),
                ('fIncUpdate', wintypes.BOOL), ('rgbReserved', ctypes.c_byte * 32)]


class ACTCTXW(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.ULONG), ('dwFlags', wintypes.DWORD), ('lpSource', wintypes.LPCWSTR),
                ('wProcessorArchitecture', wintypes.USHORT), ('wLangId', wintypes.USHORT), ('lpAssemblyDirectory', wintypes.LPCWSTR),
                ('lpResourceName', ctypes.c_void_p), ('lpApplicationName', wintypes.LPCWSTR), ('hModule', wintypes.HMODULE)]


class INITCOMMONCONTROLSEX(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('dwICC', wintypes.DWORD)]


def _api():
    u, g, k = ctypes.WinDLL('user32', use_last_error=True), ctypes.WinDLL('gdi32'), ctypes.WinDLL('kernel32', use_last_error=True)
    H, P = wintypes.HANDLE, ctypes.c_void_p
    u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u.DefWindowProcW.restype = LRESULT
    u.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    u.CreateWindowExW.restype = wintypes.HWND
    u.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    u.RegisterClassW.restype = wintypes.ATOM
    u.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    u.SendMessageW.restype = LRESULT
    u.SetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPCWSTR]
    u.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, wintypes.LPVOID]
    u.SetTimer.restype = ctypes.c_size_t
    u.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    u.IsDialogMessageW.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.MSG)]
    u.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    u.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    u.DispatchMessageW.restype = LRESULT
    u.DestroyWindow.argtypes = [wintypes.HWND]
    u.EnableWindow.argtypes = [wintypes.HWND, wintypes.BOOL]
    u.GetDlgItem.argtypes = [wintypes.HWND, ctypes.c_int]
    u.GetDlgItem.restype = wintypes.HWND
    u.GetDlgCtrlID.argtypes = [wintypes.HWND]
    u.BeginPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
    u.BeginPaint.restype = wintypes.HDC
    u.EndPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
    u.FillRect.argtypes = [wintypes.HDC, ctypes.POINTER(wintypes.RECT), wintypes.HBRUSH]
    u.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    u.AdjustWindowRectEx.argtypes = [ctypes.POINTER(wintypes.RECT), wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    u.GetSysColorBrush.argtypes = [ctypes.c_int]
    u.GetSysColorBrush.restype = wintypes.HBRUSH
    u.GetSysColor.argtypes = [ctypes.c_int]
    u.GetSysColor.restype = wintypes.DWORD
    u.SetForegroundWindow.argtypes = [wintypes.HWND]
    u.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    u.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
    u.GetSystemMetrics.argtypes = [ctypes.c_int]
    u.LoadCursorW.argtypes = [wintypes.HINSTANCE, P]
    u.LoadCursorW.restype = H
    g.CreateFontW.argtypes = [ctypes.c_int] * 5 + [wintypes.DWORD] * 8 + [wintypes.LPCWSTR]
    g.CreateFontW.restype = wintypes.HFONT
    g.CreateSolidBrush.argtypes = [wintypes.DWORD]
    g.CreateSolidBrush.restype = wintypes.HBRUSH
    g.SetBkColor.argtypes = [wintypes.HDC, wintypes.DWORD]
    g.SetTextColor.argtypes = [wintypes.HDC, wintypes.DWORD]
    g.DeleteObject.argtypes = [H]
    k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    k.GetModuleHandleW.restype = wintypes.HMODULE
    return u, g, k


def _enable_visual_styles(k):
    """Windows 기본 모양(둥근 버튼, 초록 진행 막대)을 쓰도록 공용 컨트롤 6을 켠다 (shell32의 매니페스트 사용)."""
    try:
        k.CreateActCtxW.argtypes = [ctypes.POINTER(ACTCTXW)]
        k.CreateActCtxW.restype = wintypes.HANDLE
        k.ActivateActCtx.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_size_t)]
        sysdir = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32')
        ctx = ACTCTXW(cbSize=ctypes.sizeof(ACTCTXW), dwFlags=0x008 | 0x004, lpSource=os.path.join(sysdir, 'shell32.dll'),
                      lpAssemblyDirectory=sysdir, lpResourceName=124)
        h = k.CreateActCtxW(ctypes.byref(ctx))
        if h and h != wintypes.HANDLE(-1).value:
            cookie = ctypes.c_size_t()
            k.ActivateActCtx(h, ctypes.byref(cookie))
    except Exception:
        pass
    try:
        cc = ctypes.WinDLL('comctl32')
        icc = INITCOMMONCONTROLSEX(ctypes.sizeof(INITCOMMONCONTROLSEX), 0x20 | 0x4000)   # 진행 막대 + 표준 컨트롤
        cc.InitCommonControlsEx(ctypes.byref(icc))
    except Exception:
        pass


def _rgb(r, g, b):
    return r | (g << 8) | (b << 16)


class CheckWindow:
    """work(progress) -> (점검 결과 dict, 보낸 결과 문구) 를 뒤에서 돌리며 진행을 보여 준다."""
    W, H, HEAD = 560, 440, 64

    def __init__(self, work):
        self.work = work
        self.u, self.g, self.k = _api()
        _enable_visual_styles(self.k)
        try:
            ctypes.WinDLL('user32').SetProcessDPIAware()
            dpi = ctypes.WinDLL('user32').GetDpiForSystem()
        except Exception:
            dpi = 96
        self.sc = max(1.0, dpi / 96)
        self.lock = threading.Lock()
        self.state = {'pct': 0, 'text': '점검을 준비하는 중...', 'done': False}
        self.shown = (None, None, None)
        self.running = False
        self.white = self.g.CreateSolidBrush(_rgb(255, 255, 255))
        self.line = self.g.CreateSolidBrush(_rgb(200, 200, 200))
        face = 'Malgun Gothic'
        self.f_body = self.g.CreateFontW(-self.S(12), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, face)
        self.f_bold = self.g.CreateFontW(-self.S(12), 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, face)
        self.f_small = self.g.CreateFontW(-self.S(11), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, face)
        self._proc = WNDPROC(self._wndproc)      # 참조 유지 (GC되면 크래시)
        hinst = self.k.GetModuleHandleW(None)
        wc = WNDCLASSW(lpfnWndProc=self._proc, hInstance=hinst, lpszClassName='InfraSightCheckWnd',
                       hbrBackground=self.u.GetSysColorBrush(COLOR_BTNFACE), hCursor=self.u.LoadCursorW(None, 32512))
        self.u.RegisterClassW(ctypes.byref(wc))
        style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX
        rc = wintypes.RECT(0, 0, self.S(self.W), self.S(self.H))
        self.u.AdjustWindowRectEx(ctypes.byref(rc), style, False, 0)
        ww, wh = rc.right - rc.left, rc.bottom - rc.top
        x = max(0, (self.u.GetSystemMetrics(0) - ww) // 2)
        y = max(0, (self.u.GetSystemMetrics(1) - wh) // 2)
        self.hwnd = self.u.CreateWindowExW(0, 'InfraSightCheckWnd', TITLE, style, x, y, ww, wh, None, None, hinst, None)
        self._set_icon(hinst)
        S, W, H = self.S, self.W, self.H
        self.head_title = self._ctl('STATIC', '네트워크 · PC 상태 점검', SS_LEFT | SS_NOPREFIX, 18, 12, W - 36, 20, self.f_bold)
        self.head_sub = self._ctl('STATIC', '이 PC의 네트워크와 상태를 점검하고, 결과를 관리자(InfraSight)에게 보냅니다.',
                                  SS_LEFT | SS_NOPREFIX, 28, 35, W - 46, 20, self.f_body)
        self.status = self._ctl('STATIC', self.state['text'], SS_LEFT | SS_NOPREFIX, 24, self.HEAD + 18, W - 48, 20, self.f_body)
        self.bar = self._ctl('msctls_progress32', '', 0, 24, self.HEAD + 42, W - 48, 18)
        self.u.SendMessageW(self.bar, PBM_SETRANGE32, 0, 100)
        self.edit = self._ctl('EDIT', '', ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL | WS_BORDER | WS_TABSTOP,
                              24, self.HEAD + 74, W - 48, H - self.HEAD - 74 - 64, self.f_body)
        tabs = (ctypes.c_int * 2)(36, 130)       # 대화 단위 (글자 폭 1/4): [수준] | 항목 | 값
        self.u.SendMessageW(self.edit, EM_SETTABSTOPS, 2, ctypes.cast(tabs, ctypes.c_void_p).value)
        self.brand = self._ctl('STATIC', 'InfraSight PC 에이전트', SS_LEFT | SS_NOPREFIX, 18, H - 38, 200, 18, self.f_small)
        self.retry = self._ctl('BUTTON', '다시 점검', BS_PUSHBUTTON | WS_TABSTOP | WS_DISABLED, W - 24 - 96 - 8 - 96, H - 44, 96, 28,
                               self.f_body, ID_RETRY)
        self.close = self._ctl('BUTTON', '닫기', BS_DEFPUSHBUTTON | WS_TABSTOP, W - 24 - 96, H - 44, 96, 28, self.f_body, IDCANCEL)

    def S(self, v):
        return int(round(v * self.sc))

    def _ctl(self, cls, text, style, x, y, w, h, font=None, cid=0):
        hwnd = self.u.CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, self.S(x), self.S(y), self.S(w), self.S(h),
                                      self.hwnd, wintypes.HMENU(cid), self.k.GetModuleHandleW(None), None)
        if font:
            self.u.SendMessageW(hwnd, WM_SETFONT, font, 1)
        return hwnd

    def _set_icon(self, hinst):
        try:
            if getattr(sys, 'frozen', False):
                sh = ctypes.WinDLL('shell32')
                sh.ExtractIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT]
                sh.ExtractIconW.restype = wintypes.HICON
                ic = sh.ExtractIconW(hinst, sys.executable, 0)
                if ic and ic > 1:
                    self.u.SendMessageW(self.hwnd, WM_SETICON, 1, ic)
                    self.u.SendMessageW(self.hwnd, WM_SETICON, 0, ic)
        except Exception:
            pass

    # -- 점검 (뒤에서) --
    def progress(self, pct, text):
        with self.lock:
            self.state.update(pct=max(self.state['pct'], int(pct)), text=text)

    def _worker(self):
        try:
            chk, sent = self.work(self.progress)
            rows = check_rows(chk)
            with self.lock:
                self.state.update(pct=100, done=True, rows=rows, text=sent, summary=summary_text(rows))
        except Exception as e:
            with self.lock:
                self.state.update(pct=100, done=True, rows=[], text=f'점검하지 못했습니다: {e}', summary='점검 실패')
        finally:
            self.running = False

    def start(self):
        if self.running:
            return
        self.running = True
        with self.lock:
            self.state = {'pct': 0, 'text': '점검을 준비하는 중...', 'done': False}
        self.shown = (None, None, None)
        self.u.EnableWindow(self.retry, False)
        self.u.SetWindowTextW(self.edit, '점검이 끝나면 결과가 여기에 나옵니다. (30초 정도 걸립니다)')
        self.u.SetWindowTextW(self.head_sub, '이 PC의 네트워크와 상태를 점검하고, 결과를 관리자(InfraSight)에게 보냅니다.')
        threading.Thread(target=self._worker, daemon=True).start()

    def _tick(self):
        with self.lock:
            st = dict(self.state)
        key = (st['pct'], st['text'], st['done'])
        if key == self.shown:
            return
        self.shown = key
        self.u.SendMessageW(self.bar, PBM_SETPOS, st['pct'], 0)
        self.u.SetWindowTextW(self.status, st['text'])
        if st['done']:
            self.u.SetWindowTextW(self.head_sub, st.get('summary') or '')
            self.u.SetWindowTextW(self.edit, rows_text(st.get('rows') or []) or st['text'])
            self.u.EnableWindow(self.retry, True)

    def _wndproc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == WM_TIMER:
                self._tick()
                return 0
            if msg == WM_PAINT:
                ps = PAINTSTRUCT()
                hdc = self.u.BeginPaint(hwnd, ctypes.byref(ps))
                rc = wintypes.RECT()
                self.u.GetClientRect(hwnd, ctypes.byref(rc))
                head = wintypes.RECT(0, 0, rc.right, self.S(self.HEAD))
                self.u.FillRect(hdc, ctypes.byref(head), self.white)
                for y in (self.S(self.HEAD), rc.bottom - self.S(56)):
                    ln = wintypes.RECT(0, y, rc.right, y + 1)
                    self.u.FillRect(hdc, ctypes.byref(ln), self.line)
                self.u.EndPaint(hwnd, ctypes.byref(ps))
                return 0
            if msg in (WM_CTLCOLORSTATIC, WM_CTLCOLOREDIT):
                ctl = lparam
                if ctl in (self.head_title, self.head_sub, self.edit):     # 머리말과 결과 칸은 흰 바탕
                    self.g.SetBkColor(wparam, _rgb(255, 255, 255))
                    return self.white
                if ctl == self.brand:
                    self.g.SetTextColor(wparam, _rgb(130, 130, 130))
                self.g.SetBkColor(wparam, self.u.GetSysColor(COLOR_BTNFACE))
                return self.u.GetSysColorBrush(COLOR_BTNFACE)
            if msg == WM_COMMAND:
                cid = wparam & 0xFFFF
                if cid in (IDOK, IDCANCEL):
                    self.u.DestroyWindow(hwnd)
                elif cid == ID_RETRY:
                    self.start()
                return 0
            if msg == WM_CLOSE:
                self.u.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                self.u.PostQuitMessage(0)
                return 0
        except Exception:
            pass
        return self.u.DefWindowProcW(hwnd, msg, wparam, lparam)

    def run(self):
        self.u.ShowWindow(self.hwnd, 1)
        self.u.SetForegroundWindow(self.hwnd)
        self.start()
        self.u.SetTimer(self.hwnd, 1, 150, None)
        msg = wintypes.MSG()
        while self.u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if self.u.IsDialogMessageW(self.hwnd, ctypes.byref(msg)):     # Tab / Enter / Esc
                continue
            self.u.TranslateMessage(ctypes.byref(msg))
            self.u.DispatchMessageW(ctypes.byref(msg))


def hide_own_console():
    """이 점검만을 위해 새로 생긴 명령 창이면 숨긴다 (예전 아이콘·바탕화면 바로가기로 실행된 경우).
    다른 명령 창에서 직접 실행했으면(창을 같이 쓰는 프로세스가 있으면) 그 창은 건드리지 않는다."""
    try:
        k = ctypes.WinDLL('kernel32')
        k.GetConsoleWindow.restype = wintypes.HWND
        h = k.GetConsoleWindow()
        if not h:
            return
        ids = (wintypes.DWORD * 8)()
        if k.GetConsoleProcessList(ids, 8) <= 1:
            ctypes.WinDLL('user32').ShowWindow(h, 0)
    except Exception:
        pass


def run(work):
    """창으로 점검. 창을 만들지 못하면 점검만 하고 메시지 상자로 결과를 보여 준다."""
    try:
        CheckWindow(work).run()
        return True
    except Exception:
        pass
    try:
        chk, sent = work(lambda pct, text: None)
        rows = check_rows(chk)
        text = summary_text(rows) + '\n\n' + '\n'.join(f'[{LEVEL_TAG[lv]}] {label}: {value}' for lv, label, value in rows) + '\n\n' + sent
        ctypes.WinDLL('user32').MessageBoxW(None, text, TITLE, 0x40)
        return True
    except Exception:
        return False
