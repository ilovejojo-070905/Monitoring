"""PC 에이전트 "지금 점검" 창 -- 2026-12-21.

사용자 요청: "아이콘에서 지금 점검 하면 cmd 창이 뜨는데 이걸 설치마법사처럼 그런 화면으로 바꿔줘",
이어서 "알약처럼 ... 보기 좋고, 예쁘게 해줘". 예전에는 검은 명령 창에 글자로 결과를 찍었다.
이제 카드형 창을 띄운다:
  - 위: 큰 상태 판 -- "네트워크·PC 상태 정상"처럼 핵심 단어를 색으로, 오른쪽에 진행률 원(끝나면 ✓ / !)
  - 가운데: 점검 중엔 단계 카드(완료/확인 중/대기), 끝나면 항목별 결과 카드(정상/주의/문제)
  - 아래: 둥근 [다시 점검] [닫기] 버튼 (Esc/Enter 닫기, F5 다시 점검)

상태 아이콘(agent_tray.py)과 같은 원칙: 추가 부품 없이 Windows 기본 기능(ctypes + GDI+)만 쓴다 --
에이전트 빌드 환경/크기 그대로. 창을 만들지 못하면 메시지 상자로 결과만 보여 준다.
점검 자체(run_full_check)와 서버 전송은 agent.py가 그대로 하고, 이 파일은 화면만 맡는다.
"""
import ctypes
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


def hero_texts(st):
    """큰 상태 판의 제목(앞 글, 강조 글, 강조 색 이름)과 설명 두 줄."""
    if not st.get('done'):
        return ('네트워크 점검 ', '진행 중', 'info'), st.get('text') or '', '30초 정도 걸립니다. 창을 닫으면 점검이 멈춥니다.'
    rows = st.get('rows') or []
    sent = st.get('sent') or ''
    if not rows:
        return ('점검을 ', '하지 못했습니다', 'bad'), st.get('text') or '', '잠시 뒤 [다시 점검]을 눌러 주세요.'
    bad = sum(1 for r in rows if r[0] == 'bad')
    warn = sum(1 for r in rows if r[0] == 'warn')
    if bad:
        return ('문제가 있는 항목 ', f'{bad}개', 'bad'), \
            '아래 빨간 [문제] 항목을 확인하세요.' + (f' 확인이 필요한 항목도 {warn}개 있습니다.' if warn else ''), sent
    if warn:
        return ('확인이 필요한 항목 ', f'{warn}개', 'warn'), '아래 주황색 [주의] 항목을 확인하세요.', sent
    return ('네트워크·PC 상태 ', '정상', 'ok'), '모든 항목이 정상입니다.', sent


# 점검 단계 (agent.run_full_check가 알려 주는 진행률 기준)
STEPS = ((5, '연결 정보 읽기'), (15, '게이트웨이 응답'), (35, '인터넷·서버 연결'), (50, 'DNS(이름 찾기)'),
         (65, 'Windows 오류 기록'), (80, '디스크·CPU·메모리'), (92, '결과 보내기'))


def step_rows(pct):
    """점검 중 카드: 단계마다 (수준, 이름, 상태 글). 끝난 단계 ok, 지금 단계 info, 남은 단계 wait."""
    cur = max([i for i, (p, _) in enumerate(STEPS) if pct >= p] or [0])
    out = []
    for i, (_, name) in enumerate(STEPS):
        out.append(('ok', name, '완료') if i < cur else ('info', name, '확인 중') if i == cur else ('wait', name, '대기'))
    return out


# ---------------------------------------------------------------- Windows 창 (GDI+로 직접 그림) --
WS_OVERLAPPED, WS_CAPTION, WS_SYSMENU, WS_MINIMIZEBOX = 0, 0x00C00000, 0x00080000, 0x00020000
WM_DESTROY, WM_CLOSE, WM_TIMER, WM_PAINT, WM_ERASEBKGND = 0x0002, 0x0010, 0x0113, 0x000F, 0x0014
WM_SETICON, WM_KEYDOWN, WM_MOUSEMOVE, WM_LBUTTONUP, WM_SETCURSOR, WM_MOUSELEAVE = 0x0080, 0x0100, 0x0200, 0x0202, 0x0020, 0x02A3
LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
VP = ctypes.c_void_p
FL = ctypes.c_float

# 색 (ARGB)
C_BG, C_PANEL, C_CARD, C_LINE = 0xFFFFFFFF, 0xFFF2F5F9, 0xFFFFFFFF, 0xFFE3E8EF
C_TEXT, C_SUB, C_FAINT = 0xFF1F2937, 0xFF5B6472, 0xFF9AA3AF
LEVEL_COLOR = {'ok': 0xFF22C55E, 'warn': 0xFFF59E0B, 'bad': 0xFFEF4444, 'info': 0xFF3B82F6, 'wait': 0xFFCBD5E1}
PILL = {'ok': (0xFFDCFCE7, 0xFF15803D), 'warn': (0xFFFEF3C7, 0xFFB45309), 'bad': (0xFFFEE2E2, 0xFFB91C1C),
        'info': (0xFFDBEAFE, 0xFF1D4ED8), 'wait': (0xFFF1F5F9, 0xFF94A3B8)}
BTN = {'retry': (0xFF22C55E, 0xFF16A34A), 'close': (0xFF3B82F6, 0xFF2563EB)}
C_DISABLED = 0xFFCBD5E1


class WNDCLASSW(ctypes.Structure):
    _fields_ = [('style', wintypes.UINT), ('lpfnWndProc', WNDPROC), ('cbClsExtra', ctypes.c_int), ('cbWndExtra', ctypes.c_int),
                ('hInstance', wintypes.HINSTANCE), ('hIcon', wintypes.HICON), ('hCursor', wintypes.HANDLE),
                ('hbrBackground', wintypes.HBRUSH), ('lpszMenuName', wintypes.LPCWSTR), ('lpszClassName', wintypes.LPCWSTR)]


class PAINTSTRUCT(ctypes.Structure):
    _fields_ = [('hdc', wintypes.HDC), ('fErase', wintypes.BOOL), ('rcPaint', wintypes.RECT), ('fRestore', wintypes.BOOL),
                ('fIncUpdate', wintypes.BOOL), ('rgbReserved', ctypes.c_byte * 32)]


class TRACKMOUSEEVENT(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('dwFlags', wintypes.DWORD), ('hwndTrack', wintypes.HWND), ('dwHoverTime', wintypes.DWORD)]


class RectF(ctypes.Structure):
    _fields_ = [('X', FL), ('Y', FL), ('Width', FL), ('Height', FL)]


class PointF(ctypes.Structure):
    _fields_ = [('X', FL), ('Y', FL)]


class GdiplusStartupInput(ctypes.Structure):
    _fields_ = [('GdiplusVersion', ctypes.c_uint32), ('DebugEventCallback', VP),
                ('SuppressBackgroundThread', wintypes.BOOL), ('SuppressExternalCodecs', wintypes.BOOL)]


def _user32():
    u = ctypes.WinDLL('user32', use_last_error=True)
    sig = {
        'DefWindowProcW': ([wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM], LRESULT),
        'CreateWindowExW': ([wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int,
                             ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID], wintypes.HWND),
        'RegisterClassW': ([ctypes.POINTER(WNDCLASSW)], wintypes.ATOM),
        'SendMessageW': ([wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM], LRESULT),
        'SetTimer': ([wintypes.HWND, ctypes.c_size_t, wintypes.UINT, VP], ctypes.c_size_t),
        'KillTimer': ([wintypes.HWND, ctypes.c_size_t], wintypes.BOOL),
        'GetMessageW': ([ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT], wintypes.BOOL),
        'TranslateMessage': ([ctypes.POINTER(wintypes.MSG)], wintypes.BOOL),
        'DispatchMessageW': ([ctypes.POINTER(wintypes.MSG)], LRESULT),
        'DestroyWindow': ([wintypes.HWND], wintypes.BOOL),
        'BeginPaint': ([wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)], wintypes.HDC),
        'EndPaint': ([wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)], wintypes.BOOL),
        'GetClientRect': ([wintypes.HWND, ctypes.POINTER(wintypes.RECT)], wintypes.BOOL),
        'AdjustWindowRectEx': ([ctypes.POINTER(wintypes.RECT), wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.BOOL),
        'InvalidateRect': ([wintypes.HWND, VP, wintypes.BOOL], wintypes.BOOL),
        'SetForegroundWindow': ([wintypes.HWND], wintypes.BOOL),
        'ShowWindow': ([wintypes.HWND, ctypes.c_int], wintypes.BOOL),
        'GetSystemMetrics': ([ctypes.c_int], ctypes.c_int),
        'LoadCursorW': ([wintypes.HINSTANCE, VP], VP),
        'SetCursor': ([VP], VP),
        'TrackMouseEvent': ([ctypes.POINTER(TRACKMOUSEEVENT)], wintypes.BOOL),
        'PostQuitMessage': ([ctypes.c_int], None),
        'MessageBoxW': ([wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT], ctypes.c_int),
    }
    for name, (args, res) in sig.items():
        f = getattr(u, name)
        f.argtypes, f.restype = args, res
    return u


def _gdi32():
    g = ctypes.WinDLL('gdi32')
    for name, args, res in (('CreateCompatibleDC', [VP], VP), ('CreateCompatibleBitmap', [VP, ctypes.c_int, ctypes.c_int], VP),
                            ('SelectObject', [VP, VP], VP), ('DeleteObject', [VP], wintypes.BOOL), ('DeleteDC', [VP], wintypes.BOOL),
                            ('BitBlt', [VP, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, VP, ctypes.c_int, ctypes.c_int,
                                        wintypes.DWORD], wintypes.BOOL)):
        f = getattr(g, name)
        f.argtypes, f.restype = args, res
    return g


class Gdip:
    """GDI+ 평면 함수 (부드러운 둥근 모서리·원·글자). Windows XP부터 기본 포함."""
    SIG = {
        'GdiplusStartup': [ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(GdiplusStartupInput), VP],
        'GdipCreateFromHDC': [VP, ctypes.POINTER(VP)], 'GdipDeleteGraphics': [VP],
        'GdipSetSmoothingMode': [VP, ctypes.c_int], 'GdipSetTextRenderingHint': [VP, ctypes.c_int],
        'GdipGraphicsClear': [VP, ctypes.c_uint32],
        'GdipCreateSolidFill': [ctypes.c_uint32, ctypes.POINTER(VP)], 'GdipDeleteBrush': [VP],
        'GdipCreatePen1': [ctypes.c_uint32, FL, ctypes.c_int, ctypes.POINTER(VP)], 'GdipDeletePen': [VP],
        'GdipSetPenStartCap': [VP, ctypes.c_int], 'GdipSetPenEndCap': [VP, ctypes.c_int], 'GdipSetPenLineJoin': [VP, ctypes.c_int],
        'GdipCreatePath': [ctypes.c_int, ctypes.POINTER(VP)], 'GdipDeletePath': [VP],
        'GdipAddPathArc': [VP, FL, FL, FL, FL, FL, FL], 'GdipClosePathFigure': [VP],
        'GdipFillPath': [VP, VP, VP], 'GdipDrawPath': [VP, VP, VP],
        'GdipFillEllipse': [VP, VP, FL, FL, FL, FL], 'GdipDrawArc': [VP, VP, FL, FL, FL, FL, FL, FL],
        'GdipDrawLines': [VP, VP, ctypes.POINTER(PointF), ctypes.c_int],
        'GdipCreateFontFamilyFromName': [wintypes.LPCWSTR, VP, ctypes.POINTER(VP)], 'GdipDeleteFontFamily': [VP],
        'GdipCreateFont': [VP, FL, ctypes.c_int, ctypes.c_int, ctypes.POINTER(VP)], 'GdipDeleteFont': [VP],
        'GdipCreateStringFormat': [ctypes.c_int, ctypes.c_uint16, ctypes.POINTER(VP)], 'GdipDeleteStringFormat': [VP],
        'GdipSetStringFormatAlign': [VP, ctypes.c_int], 'GdipSetStringFormatLineAlign': [VP, ctypes.c_int],
        'GdipSetStringFormatTrimming': [VP, ctypes.c_int],
        'GdipDrawString': [VP, wintypes.LPCWSTR, ctypes.c_int, VP, ctypes.POINTER(RectF), VP, VP],
        'GdipMeasureString': [VP, wintypes.LPCWSTR, ctypes.c_int, VP, ctypes.POINTER(RectF), VP, ctypes.POINTER(RectF),
                              ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)],
    }

    def __init__(self):
        self.d = ctypes.WinDLL('gdiplus')
        for name, args in self.SIG.items():
            f = getattr(self.d, name)
            f.argtypes, f.restype = args, ctypes.c_int
        self.token = ctypes.c_size_t()
        si = GdiplusStartupInput(1, None, False, False)
        if self.d.GdiplusStartup(ctypes.byref(self.token), ctypes.byref(si), None) != 0:
            raise OSError('GDI+ 시작 실패')
        self.fam = VP()
        for face in ('Malgun Gothic', '맑은 고딕', 'Segoe UI'):
            if self.d.GdipCreateFontFamilyFromName(face, None, ctypes.byref(self.fam)) == 0:
                break
        self.fonts = {}
        self.formats = {}

    def font(self, px, bold=False):
        key = (round(px, 1), bold)
        if key not in self.fonts:
            f = VP()
            self.d.GdipCreateFont(self.fam, FL(px), 1 if bold else 0, 2, ctypes.byref(f))   # 2 = 픽셀 단위
            self.fonts[key] = f
        return self.fonts[key]

    def fmt(self, align=0, valign=0, wrap=False):
        key = (align, valign, wrap)
        if key not in self.formats:
            f = VP()
            self.d.GdipCreateStringFormat(0 if wrap else 0x1000, 0, ctypes.byref(f))   # 0x1000 = 줄바꿈 안 함
            self.d.GdipSetStringFormatAlign(f, align)
            self.d.GdipSetStringFormatLineAlign(f, valign)
            self.d.GdipSetStringFormatTrimming(f, 3)      # 넘치면 "…"
            self.formats[key] = f
        return self.formats[key]


class Painter:
    """그리기 한 번(한 장면)에 쓰는 도구. 만든 붓·펜·경로는 끝날 때 지운다."""

    def __init__(self, gp, graphics):
        self.gp, self.d, self.g = gp, gp.d, graphics
        self.d.GdipSetSmoothingMode(graphics, 4)          # 안티에일리어스
        self.d.GdipSetTextRenderingHint(graphics, 5)      # ClearType
        self.trash = []

    def _brush(self, argb):
        b = VP()
        self.d.GdipCreateSolidFill(argb, ctypes.byref(b))
        self.trash.append((self.d.GdipDeleteBrush, b))
        return b

    def _pen(self, argb, width, round_cap=True):
        p = VP()
        self.d.GdipCreatePen1(argb, FL(width), 2, ctypes.byref(p))
        if round_cap:
            self.d.GdipSetPenStartCap(p, 2)
            self.d.GdipSetPenEndCap(p, 2)
            self.d.GdipSetPenLineJoin(p, 2)
        self.trash.append((self.d.GdipDeletePen, p))
        return p

    def _rpath(self, x, y, w, h, r):
        p = VP()
        self.d.GdipCreatePath(0, ctypes.byref(p))
        r = min(r, w / 2, h / 2)
        d = r * 2
        a = self.d.GdipAddPathArc
        a(p, FL(x), FL(y), FL(d), FL(d), FL(180), FL(90))
        a(p, FL(x + w - d), FL(y), FL(d), FL(d), FL(270), FL(90))
        a(p, FL(x + w - d), FL(y + h - d), FL(d), FL(d), FL(0), FL(90))
        a(p, FL(x), FL(y + h - d), FL(d), FL(d), FL(90), FL(90))
        self.d.GdipClosePathFigure(p)
        self.trash.append((self.d.GdipDeletePath, p))
        return p

    def clear(self, argb):
        self.d.GdipGraphicsClear(self.g, argb)

    def round_rect(self, x, y, w, h, r, fill, border=None):
        p = self._rpath(x, y, w, h, r)
        self.d.GdipFillPath(self.g, self._brush(fill), p)
        if border:
            self.d.GdipDrawPath(self.g, self._pen(border, 1, False), p)

    def circle(self, cx, cy, r, fill):
        self.d.GdipFillEllipse(self.g, self._brush(fill), FL(cx - r), FL(cy - r), FL(2 * r), FL(2 * r))

    def arc(self, cx, cy, r, width, argb, start, sweep):
        if abs(sweep) < 0.1:
            return
        self.d.GdipDrawArc(self.g, self._pen(argb, width), FL(cx - r), FL(cy - r), FL(2 * r), FL(2 * r), FL(start), FL(sweep))

    def lines(self, pts, argb, width):
        arr = (PointF * len(pts))(*[PointF(x, y) for x, y in pts])
        self.d.GdipDrawLines(self.g, self._pen(argb, width), arr, len(pts))

    def text(self, s, x, y, w, h, px, argb, bold=False, align=0, valign=0, wrap=False):
        rc = RectF(x, y, w, h)
        self.d.GdipDrawString(self.g, s, -1, self.gp.font(px, bold), ctypes.byref(rc), self.gp.fmt(align, valign, wrap), self._brush(argb))

    def measure(self, s, px, bold=False):
        box, a, b = RectF(), ctypes.c_int(), ctypes.c_int()
        lay = RectF(0, 0, 4000, 400)
        self.d.GdipMeasureString(self.g, s, -1, self.gp.font(px, bold), ctypes.byref(lay), self.gp.fmt(), ctypes.byref(box),
                                 ctypes.byref(a), ctypes.byref(b))
        return box.Width

    def done(self):
        for f, h in self.trash:
            f(h)
        self.trash = []


class CheckWindow:
    """work(progress) -> (점검 결과 dict, 보낸 결과 문구)를 뒤에서 돌리며, 카드형 화면으로 진행과 결과를 보여 준다."""
    W, H, M = 640, 640, 22
    HERO_Y, HERO_H = 18, 150
    CARDS_Y, CARD_H, GAP = 214, 48, 8
    BTN_H = 42

    def __init__(self, work, version=None):
        self.work, self.version = work, version
        self.u, self.gdi = _user32(), _gdi32()
        self.k = ctypes.WinDLL('kernel32')
        self.k.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        self.k.GetModuleHandleW.restype = wintypes.HMODULE
        self.gp = Gdip()
        try:
            ctypes.WinDLL('user32').SetProcessDPIAware()
            dpi = ctypes.WinDLL('user32').GetDpiForSystem()
        except Exception:
            dpi = 96
        sh = self.u.GetSystemMetrics(1) or 768
        self.sc = max(1.0, min(dpi / 96, sh * 0.88 / (self.H + 40)))
        self.lock = threading.Lock()
        self.state = {'pct': 0, 'text': '점검을 준비하는 중...', 'done': False}
        self.disp = 0.0          # 화면에 그리는 진행률 (부드럽게 따라감)
        self.spin = 0.0
        self.running = False
        self.hover = None
        self.tracking = False
        self.finished_at = None
        self._proc = WNDPROC(self._wndproc)      # 참조 유지 (GC되면 크래시)
        hinst = self.k.GetModuleHandleW(None)
        wc = WNDCLASSW(lpfnWndProc=self._proc, hInstance=hinst, lpszClassName='InfraSightCheckWnd2',
                       hCursor=self.u.LoadCursorW(None, 32512))
        self.u.RegisterClassW(ctypes.byref(wc))
        style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX
        rc = wintypes.RECT(0, 0, self.S(self.W), self.S(self.H))
        self.u.AdjustWindowRectEx(ctypes.byref(rc), style, False, 0)
        ww, wh = rc.right - rc.left, rc.bottom - rc.top
        x = max(0, (self.u.GetSystemMetrics(0) - ww) // 2)
        y = max(0, (self.u.GetSystemMetrics(1) - wh) // 2)
        self.hwnd = self.u.CreateWindowExW(0, 'InfraSightCheckWnd2', TITLE, style, x, y, ww, wh, None, None, hinst, None)
        if not self.hwnd:
            raise OSError('창을 만들지 못했습니다')
        self._set_icon(hinst)

    def S(self, v):
        return int(round(v * self.sc))

    def _set_icon(self, hinst):
        try:
            if getattr(sys, 'frozen', False):
                sh = ctypes.WinDLL('shell32')
                sh.ExtractIconW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT]
                sh.ExtractIconW.restype = VP
                ic = sh.ExtractIconW(hinst, sys.executable, 0)
                if ic and ic > 1:
                    self.u.SendMessageW(self.hwnd, WM_SETICON, 1, ic)
                    self.u.SendMessageW(self.hwnd, WM_SETICON, 0, ic)
        except Exception:
            pass

    # ---- 점검 (뒤에서) ----
    def progress(self, pct, text):
        with self.lock:
            self.state.update(pct=max(self.state['pct'], int(pct)), text=text)

    def _worker(self):
        try:
            chk, sent = self.work(self.progress)
            rows = check_rows(chk)
            with self.lock:
                self.state.update(pct=100, done=True, rows=rows, sent=sent, text='')
        except Exception as e:
            with self.lock:
                self.state.update(pct=100, done=True, rows=[], sent='', text=f'오류: {e}')
        finally:
            self.running = False

    def start(self):
        if self.running:
            return
        self.running = True
        with self.lock:
            self.state = {'pct': 0, 'text': '점검을 준비하는 중...', 'done': False}
        self.disp = 0.0
        self.finished_at = None
        threading.Thread(target=self._worker, daemon=True).start()

    # ---- 배치 ----
    def _buttons(self):
        y = self.H - self.M - self.BTN_H
        close = (self.W - self.M - 110, y, 110, self.BTN_H)
        retry = (close[0] - 10 - 130, y, 130, self.BTN_H)
        return {'retry': retry, 'close': close}

    def _hit(self, lx, ly):
        for name, (x, y, w, h) in self._buttons().items():
            if x <= lx <= x + w and y <= ly <= y + h:
                return name
        return None

    # ---- 그리기 ----
    def _paint(self, hdc):
        rc = wintypes.RECT()
        self.u.GetClientRect(self.hwnd, ctypes.byref(rc))
        w, h = rc.right, rc.bottom
        mdc = self.gdi.CreateCompatibleDC(hdc)
        bmp = self.gdi.CreateCompatibleBitmap(hdc, w, h)
        old = self.gdi.SelectObject(mdc, bmp)
        g = VP()
        self.gp.d.GdipCreateFromHDC(mdc, ctypes.byref(g))
        p = Painter(self.gp, g)
        try:
            self._scene(p)
        finally:
            p.done()
            self.gp.d.GdipDeleteGraphics(g)
        self.gdi.BitBlt(hdc, 0, 0, w, h, mdc, 0, 0, 0x00CC0020)
        self.gdi.SelectObject(mdc, old)
        self.gdi.DeleteObject(bmp)
        self.gdi.DeleteDC(mdc)

    def _scene(self, p):
        S, M, W = self.S, self.M, self.W
        with self.lock:
            st = dict(self.state)
        done = st.get('done')
        p.clear(C_BG)
        # 1) 큰 상태 판
        hx, hy, hw, hh = M, self.HERO_Y, W - 2 * M, self.HERO_H
        p.round_rect(S(hx), S(hy), S(hw), S(hh), S(16), C_PANEL)
        (t1, t2, lv), sub1, sub2 = hero_texts(st)
        tx, ty = hx + 28, hy + 30
        p.text(t1, S(tx), S(ty), S(400), S(40), S(25), C_TEXT, bold=True)
        p.text(t2, S(tx) + p.measure(t1, S(25), True), S(ty), S(300), S(40), S(25), LEVEL_COLOR[lv], bold=True)
        p.text(sub1, S(tx), S(ty + 46), S(hw - 190), S(22), S(14), C_SUB)
        p.text(sub2, S(tx), S(ty + 68), S(hw - 190), S(22), S(14), C_SUB)
        info = next((v for l, n, v in (st.get('rows') or []) if n == '이 PC'), None)
        if info:
            p.text(f'이 PC {info}', S(tx), S(hy + hh - 30), S(hw - 190), S(20), S(12), C_FAINT)
        # 오른쪽 원: 점검 중엔 진행률, 끝나면 ✓ / !
        cx, cy, r = hx + hw - 92, hy + hh / 2, 50
        p.arc(S(cx), S(cy), S(r), S(10), 0xFFE2E8F0, 0, 359.9)
        if not done:
            p.arc(S(cx), S(cy), S(r), S(10), LEVEL_COLOR['info'], -90, self.disp * 3.6)
            p.arc(S(cx), S(cy), S(r), S(10), 0x553B82F6, self.spin, 40)
            p.text(f'{int(self.disp)}%', S(cx - 40), S(cy - 16), S(80), S(32), S(24), C_TEXT, bold=True, align=1, valign=1)
        else:
            col = LEVEL_COLOR[lv]
            p.arc(S(cx), S(cy), S(r), S(10), col, -90, 359.9)
            p.circle(S(cx), S(cy), S(34), col)
            if lv == 'ok':
                p.lines([(S(cx - 15), S(cy + 1)), (S(cx - 4), S(cy + 12)), (S(cx + 16), S(cy - 11))], 0xFFFFFFFF, S(6))
            else:
                p.lines([(S(cx), S(cy - 17)), (S(cx), S(cy + 4))], 0xFFFFFFFF, S(6))
                p.circle(S(cx), S(cy + 15), S(3.6), 0xFFFFFFFF)
        # 2) 카드: 점검 중엔 단계, 끝나면 항목별 결과
        if done:
            rows = [r for r in (st.get('rows') or []) if r[0] != 'info'][:12]
            head = '점검 결과'
            counts = '   '.join(f'{LEVEL_TAG[k]} {sum(1 for r in rows if r[0] == k)}' for k in ('ok', 'warn', 'bad'))
        else:
            rows = step_rows(st.get('pct') or 0)
            head, counts = '점검 단계', ''
        p.text(head, S(M + 2), S(self.CARDS_Y - 30), S(200), S(22), S(15), C_TEXT, bold=True)
        if counts:
            p.text(counts, S(W - M - 300), S(self.CARDS_Y - 28), S(300), S(20), S(13), C_SUB, align=2)
        cw = (W - 2 * M - 10) / 2
        for i, (lvl, name, val) in enumerate(rows):
            x = M + (i % 2) * (cw + 10)
            y = self.CARDS_Y + (i // 2) * (self.CARD_H + self.GAP)
            p.round_rect(S(x), S(y), S(cw), S(self.CARD_H), S(10), C_CARD, C_LINE)
            p.circle(S(x + 18), S(y + self.CARD_H / 2), S(5), LEVEL_COLOR[lvl])
            tag = LEVEL_TAG.get(lvl, '') if done else val
            pw = p.measure(tag, S(12), True) + S(18)
            px_ = S(x + cw - 12) - pw
            p.round_rect(px_, S(y + 14), pw, S(20), S(10), PILL[lvl][0])
            p.text(tag, px_, S(y + 14), pw, S(20), S(12), PILL[lvl][1], bold=True, align=1, valign=1)
            if done:
                p.text(name, S(x + 32), S(y + 7), S(cw - 44) - pw, S(18), S(13), C_TEXT, bold=True)
                p.text(val, S(x + 32), S(y + 26), S(cw - 44) - pw, S(18), S(12), C_SUB)
            else:
                p.text(name, S(x + 32), S(y), S(cw - 44) - pw, S(self.CARD_H), S(13),
                       C_FAINT if lvl == 'wait' else C_TEXT, bold=lvl == 'info', valign=1)
        # 3) 참고 줄 (많이 쓰는 프로그램, 프록시)
        if done:
            notes = [f'{n}: {v}' for l, n, v in (st.get('rows') or []) if l == 'info' and n != '이 PC']
            ny = self.CARDS_Y + 6 * (self.CARD_H + self.GAP) + 2
            for j, line in enumerate(notes[:2]):
                p.text(line, S(M + 4), S(ny + j * 18), S(W - 2 * M), S(18), S(12), C_FAINT)
        # 4) 아래: 정보 + 버튼
        foot = 'InfraSight PC 에이전트' + (f' {self.version}' if self.version else '')
        if self.finished_at:
            foot += f'   ·   마지막 점검 {self.finished_at}'
        by = self.H - M - self.BTN_H
        p.text(foot, S(M + 2), S(by), S(330), S(self.BTN_H), S(12), C_FAINT, valign=1)
        for name, (x, y, bw, bh) in self._buttons().items():
            enabled = not (name == 'retry' and not done)
            col = BTN[name][1 if self.hover == name and enabled else 0] if enabled else C_DISABLED
            p.round_rect(S(x), S(y), S(bw), S(bh), S(12), col)
            p.text('다시 점검' if name == 'retry' else '닫기', S(x), S(y), S(bw), S(bh), S(15), 0xFFFFFFFF,
                   bold=True, align=1, valign=1)

    # ---- 메시지 ----
    def _wndproc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == WM_TIMER:
                with self.lock:
                    target, done = self.state['pct'], self.state['done']
                if done and self.finished_at is None:
                    import time as _t
                    self.finished_at = _t.strftime('%m-%d %H:%M')
                if self.disp < target:
                    self.disp = min(target, self.disp + max(0.6, (target - self.disp) * 0.18))
                self.spin = (self.spin + 7) % 360
                self.u.InvalidateRect(hwnd, None, False)
                return 0
            if msg == WM_PAINT:
                ps = PAINTSTRUCT()
                hdc = self.u.BeginPaint(hwnd, ctypes.byref(ps))
                try:
                    self._paint(hdc)
                finally:
                    self.u.EndPaint(hwnd, ctypes.byref(ps))
                return 0
            if msg == WM_ERASEBKGND:
                return 1
            if msg == WM_MOUSEMOVE:
                lx, ly = (lparam & 0xFFFF) / self.sc, ((lparam >> 16) & 0xFFFF) / self.sc
                hv = self._hit(lx, ly)
                if not self.tracking:
                    tme = TRACKMOUSEEVENT(ctypes.sizeof(TRACKMOUSEEVENT), 2, hwnd, 0)   # 2 = 창 밖으로 나가면 알림
                    self.tracking = bool(self.u.TrackMouseEvent(ctypes.byref(tme)))
                if hv != self.hover:
                    self.hover = hv
                    self.u.InvalidateRect(hwnd, None, False)
                return 0
            if msg == WM_MOUSELEAVE:
                self.tracking = False
                if self.hover:
                    self.hover = None
                    self.u.InvalidateRect(hwnd, None, False)
                return 0
            if msg == WM_SETCURSOR and self.hover and (lparam & 0xFFFF) == 1:
                self.u.SetCursor(self.u.LoadCursorW(None, 32649))    # 손가락 모양
                return 1
            if msg == WM_LBUTTONUP:
                hit = self._hit((lparam & 0xFFFF) / self.sc, ((lparam >> 16) & 0xFFFF) / self.sc)
                if hit == 'close':
                    self.u.DestroyWindow(hwnd)
                elif hit == 'retry' and not self.running:
                    self.start()
                return 0
            if msg == WM_KEYDOWN:
                if wparam == 0x1B or (wparam == 0x0D and not self.running):    # Esc, Enter
                    self.u.DestroyWindow(hwnd)
                elif wparam == 0x74 and not self.running:                     # F5 = 다시 점검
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
        self.u.SetTimer(self.hwnd, 1, 40, None)
        msg = wintypes.MSG()
        while self.u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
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


def run(work, version=None):
    """창으로 점검. 창을 만들지 못하면 점검만 하고 메시지 상자로 결과를 보여 준다."""
    try:
        CheckWindow(work, version).run()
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
