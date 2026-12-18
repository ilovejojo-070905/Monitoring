"""InfraSight 서버 상태 아이콘 (작업 표시줄 오른쪽 알림 영역) -- 2026-12-18.

서버 PC에 로그인한 관리자 화면에 아이콘을 띄워 서버 상태를 보여 준다.

절대 원칙: 운영 중인 서버에 아무 영향도 주지 않는다.
- 서버 코드/설정/Python 환경을 건드리지 않는다 (이 파일은 별도 실행 파일로 빌드, 서버 Python에 패키지 설치 없음)
- 읽기만 한다:
  * supervisor가 쓰는 run/status.json (백엔드/Caddy 살아 있는지, 재시작 횟수)
  * 웹 응답 확인: http://127.0.0.1:5057/status, https://localhost:8443/status (정적 페이지, 30초마다 1번)
  * DB는 읽기 전용(mode=ro, query_only)으로 짧은 조회만 -- WAL이라 서버의 쓰기를 막지 않음
- 서버를 끄거나 재시작하는 메뉴는 없다. 이 프로그램이 죽어도 서버와 무관 (다른 세션의 다른 프로세스)
"""
import argparse
import ctypes
import json
import os
import shutil
import sqlite3
import ssl
import threading
import time
import urllib.request
import webbrowser
from datetime import datetime

import pystray
from PIL import Image, ImageDraw

APP_NAME = 'InfraSight 서버'
VERSION = '1.0.0'
POLL_SEC = 30
STATUS_STALE_SEC = 180          # supervisor가 status.json을 이만큼 안 고치면 supervisor 정지로 본다
PC_RECENT_MS = 10 * 60 * 1000   # PC 에이전트 "최근 보고" 기준 (DB에는 5분마다 기록됨)

COLORS = {'ok': (34, 160, 90), 'warn': (230, 160, 20), 'crit': (215, 55, 55), 'down': (120, 120, 120)}
LABELS = {'ok': '정상', 'warn': '주의 장애 있음', 'crit': '위험 장애 있음', 'down': '서버 응답 없음'}
SEV_KO = {'crit': '위험', 'warn': '주의', 'info': '정보'}


def make_icon(state):
    """64x64 아이콘: 상태 색 둥근 사각형 + 흰 'I'."""
    img = Image.new('RGBA', (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((2, 2, 62, 62), radius=14, fill=COLORS[state] + (255,))
    d.rectangle((26, 14, 38, 50), fill=(255, 255, 255, 255))
    d.rectangle((20, 12, 44, 18), fill=(255, 255, 255, 255))
    d.rectangle((20, 46, 44, 52), fill=(255, 255, 255, 255))
    if state == 'down':
        d.line((10, 54, 54, 10), fill=(40, 40, 40, 255), width=6)
    return img


def http_ok(url, timeout=4):
    """(ok, ms). localhost 인증서는 mkcert라 검증하지 않는다 (이 PC 안에서만 접속)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'InfraSightServerTray'})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx if url.startswith('https') else None) as r:
            r.read(256)
            return 200 <= r.status < 400, int((time.perf_counter() - t0) * 1000)
    except Exception:
        return False, None


def read_status_json(path):
    try:
        with open(path, 'r', encoding='utf-8-sig') as f:
            data = json.load(f)
        age = time.time() - os.path.getmtime(path)
        return data, age
    except Exception:
        return None, None


def read_db(db_path):
    """읽기 전용 짧은 조회. 실패하면 None."""
    if not os.path.exists(db_path):
        return None
    uri = 'file:' + db_path.replace('\\', '/') + '?mode=ro'
    conn = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2)
        conn.execute('PRAGMA query_only=1')
        out = {'sev': {}, 'top': [], 'down': 0, 'devices': 0, 'pcTotal': 0, 'pcRecent': 0, 'maxCritId': 0, 'newCrit': []}
        for sev, n in conn.execute("SELECT severity, COUNT(*) FROM incidents WHERE status IN ('open','ack') GROUP BY severity"):
            out['sev'][sev] = n
        out['top'] = conn.execute(
            "SELECT id, severity, source, message, last_occurred_at FROM incidents WHERE status IN ('open','ack') "
            "ORDER BY CASE severity WHEN 'crit' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END, last_occurred_at DESC LIMIT 8").fetchall()
        out['down'] = conn.execute("SELECT COUNT(DISTINCT device_id) FROM incidents WHERE status IN ('open','ack') "
                                   "AND event_type='REACHABILITY'").fetchone()[0]
        out['devices'] = conn.execute('SELECT COUNT(*) FROM devices').fetchone()[0]
        now_ms = int(time.time() * 1000)
        row = conn.execute('SELECT COUNT(*), SUM(CASE WHEN last_seen > ? THEN 1 ELSE 0 END) FROM pc_agents',
                           (now_ms - PC_RECENT_MS,)).fetchone()
        out['pcTotal'], out['pcRecent'] = row[0] or 0, row[1] or 0
        r = conn.execute("SELECT MAX(id) FROM incidents WHERE severity='crit'").fetchone()
        out['maxCritId'] = r[0] or 0
        return out
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def new_crit_incidents(db_path, after_id):
    if not after_id:
        return []
    uri = 'file:' + db_path.replace('\\', '/') + '?mode=ro'
    conn = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2)
        conn.execute('PRAGMA query_only=1')
        return conn.execute("SELECT id, source, message FROM incidents WHERE severity='crit' AND id > ? "
                            "AND status IN ('open','ack') ORDER BY id LIMIT 5", (after_id,)).fetchall()
    except Exception:
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _short(text, n=70):
    text = ' '.join(str(text or '').split())
    return text if len(text) <= n else text[:n - 1] + '…'


def _fmt_ago(ms):
    if not ms:
        return ''
    sec = max(0, int(time.time() - ms / 1000))
    if sec < 60:
        return '방금'
    if sec < 3600:
        return f'{sec // 60}분 전'
    if sec < 86400:
        return f'{sec // 3600}시간 전'
    return f'{sec // 86400}일 전'


class Tray:
    def __init__(self, install_dir, backend_url, web_url, dashboard_url, notify):
        self.install_dir = install_dir
        self.db_path = os.path.join(install_dir, 'infrasight.db')
        self.status_path = os.path.join(install_dir, 'run', 'status.json')
        self.logs_dir = os.path.join(install_dir, 'logs')
        self.backend_url, self.web_url, self.dashboard_url = backend_url, web_url, dashboard_url
        self.notify_enabled = notify
        self.snap = {}
        self.state = 'down'
        self.last_crit_id = None
        self.stop_event = threading.Event()
        self.icons = {s: make_icon(s) for s in COLORS}
        self.icon = pystray.Icon('InfraSightServerTray', self.icons['down'], APP_NAME, menu=pystray.Menu(self._menu_items))

    # ---- 상태 수집 (읽기만) ----
    def refresh(self):
        snap = {'at': datetime.now()}
        snap['backend'] = http_ok(self.backend_url)
        snap['web'] = http_ok(self.web_url)
        snap['status'], snap['statusAge'] = read_status_json(self.status_path)
        snap['db'] = read_db(self.db_path)
        try:
            du = shutil.disk_usage(os.path.splitdrive(self.install_dir)[0] + '\\')
            snap['diskFreeGB'], snap['diskFreePct'] = du.free / 1e9, du.free * 100 / du.total
        except Exception:
            snap['diskFreeGB'] = snap['diskFreePct'] = None
        try:
            snap['dbMB'] = os.path.getsize(self.db_path) / 1e6
        except Exception:
            snap['dbMB'] = None
        db = snap['db'] or {}
        sev = db.get('sev') or {}
        if not snap['backend'][0] and not snap['web'][0]:
            state = 'down'
        elif not snap['backend'][0] or not snap['web'][0] or sev.get('crit'):
            state = 'crit'
        elif sev.get('warn'):
            state = 'warn'
        else:
            state = 'ok'
        # 새 위험 장애 알림 (아이콘 시작 이후 생긴 것만)
        if db:
            if self.last_crit_id is None:
                self.last_crit_id = db.get('maxCritId') or 0
            elif (db.get('maxCritId') or 0) > self.last_crit_id:
                news = new_crit_incidents(self.db_path, self.last_crit_id)
                self.last_crit_id = db.get('maxCritId') or self.last_crit_id
                if news and self.notify_enabled:
                    msg = '\n'.join(_short(f'{s}: {m}', 90) for _i, s, m in news[:3])
                    if len(news) > 3:
                        msg += f'\n외 {len(news) - 3}건'
                    self._notify(f'InfraSight 위험 장애 {len(news)}건', msg)
        if state == 'down' and self.state != 'down' and self.snap and self.notify_enabled:
            self._notify('InfraSight 서버 응답 없음', '웹(8443)과 백엔드(5057)가 모두 응답하지 않습니다.')
        if self.snap and self.state == 'down' and state != 'down' and self.notify_enabled:
            self._notify('InfraSight 서버 복구', '서버가 다시 응답합니다.')
        self.snap, self.state = snap, state
        self.icon.icon = self.icons[state]
        self.icon.title = self._tooltip()[:127]
        try:
            self.icon.update_menu()
        except Exception:
            pass

    def _notify(self, title, msg):
        try:
            self.icon.notify(msg[:250], title[:60])
        except Exception:
            pass

    def _tooltip(self):
        db = (self.snap or {}).get('db') or {}
        sev = db.get('sev') or {}
        parts = [f'{APP_NAME}: {LABELS[self.state]}']
        if db:
            parts.append(f"장애 위험 {sev.get('crit', 0)} · 주의 {sev.get('warn', 0)}")
        return '\n'.join(parts)

    # ---- 메뉴 ----
    def _menu_items(self):
        s = self.snap or {}
        I = pystray.MenuItem
        items = [I(f'{APP_NAME}: {LABELS[self.state]}', None, enabled=False), pystray.Menu.SEPARATOR]
        b_ok, b_ms = s.get('backend', (False, None))
        w_ok, w_ms = s.get('web', (False, None))
        items.append(I(f"웹 (8443): {'응답 ' + str(w_ms) + 'ms' if w_ok else '응답 없음'}", None, enabled=False))
        items.append(I(f"백엔드 (5057): {'응답 ' + str(b_ms) + 'ms' if b_ok else '응답 없음'}", None, enabled=False))
        st, age = s.get('status'), s.get('statusAge')
        if st:
            sup = '감시 중' if age is not None and age < STATUS_STALE_SEC else f'상태 갱신 없음 ({int(age or 0) // 60}분)'
            be, cd = st.get('backend') or {}, st.get('caddy') or {}
            items.append(I(f"서버 감시(supervisor): {sup}", None, enabled=False))
            items.append(I(f"재시작 기록: 백엔드 {be.get('totalRestarts', 0)}회 · 웹 {cd.get('totalRestarts', 0)}회", None, enabled=False))
        db = s.get('db')
        items.append(pystray.Menu.SEPARATOR)
        if db:
            sev = db.get('sev') or {}
            items.append(I(f"열린 장애: 위험 {sev.get('crit', 0)} · 주의 {sev.get('warn', 0)}", None, enabled=False))
            items.append(I(f"장비 {db.get('devices', 0)}대 (응답 없음 {db.get('down', 0)}대)", None, enabled=False))
            items.append(I(f"PC 에이전트 {db.get('pcTotal', 0)}대 (최근 10분 보고 {db.get('pcRecent', 0)}대)", None, enabled=False))
            top = db.get('top') or []
            if top:
                sub = [I(f"[{SEV_KO.get(sv, sv)}] {_short(src + ': ' + msg, 80)} · {_fmt_ago(at)}", None, enabled=False)
                       for _id, sv, src, msg, at in top]
                items.append(I(f'열린 장애 보기 ({len(top)}건{"+" if len(top) >= 8 else ""})', pystray.Menu(*sub)))
        else:
            items.append(I('DB 정보를 읽지 못했습니다', None, enabled=False))
        if s.get('diskFreeGB') is not None:
            items.append(I(f"디스크 여유 {s['diskFreeGB']:.0f}GB ({s['diskFreePct']:.0f}%)"
                           + (f" · DB {s['dbMB']:.0f}MB" if s.get('dbMB') is not None else ''), None, enabled=False))
        if s.get('at'):
            items.append(I(f"마지막 확인 {s['at']:%H:%M:%S} (30초마다)", None, enabled=False))
        items += [pystray.Menu.SEPARATOR,
                  I('대시보드 열기', self._open_dashboard, default=True),
                  I('로그 폴더 열기', self._open_logs),
                  I('지금 새로고침', lambda: threading.Thread(target=self.refresh, daemon=True).start()),
                  I('새 위험 장애 알림 팝업', self._toggle_notify, checked=lambda _i: self.notify_enabled),
                  pystray.Menu.SEPARATOR,
                  I(f'아이콘 닫기 (서버는 계속 실행됩니다) · v{VERSION}', self._quit)]
        return items

    def _open_dashboard(self, *_):
        webbrowser.open(self.dashboard_url)

    def _open_logs(self, *_):
        try:
            os.startfile(self.logs_dir)
        except Exception:
            pass

    def _toggle_notify(self, *_):
        self.notify_enabled = not self.notify_enabled

    def _quit(self, *_):
        self.stop_event.set()
        self.icon.stop()

    def _loop(self):
        while not self.stop_event.is_set():
            try:
                self.refresh()
            except Exception:
                pass
            self.stop_event.wait(POLL_SEC)

    def run(self):
        def setup(icon):
            icon.visible = True
            threading.Thread(target=self._loop, daemon=True).start()
        self.icon.run(setup=setup)


def single_instance():
    """같은 사용자 화면에 아이콘이 두 개 뜨지 않게 (이미 떠 있으면 False)."""
    if os.name != 'nt':
        return True
    handle = ctypes.windll.kernel32.CreateMutexW(None, False, 'Local\\InfraSightServerTray')
    single_instance.handle = handle   # 프로세스가 끝날 때까지 유지
    return ctypes.windll.kernel32.GetLastError() != 183   # ERROR_ALREADY_EXISTS


def main():
    ap = argparse.ArgumentParser(description='InfraSight 서버 상태 아이콘')
    ap.add_argument('--install-dir', default=r'C:\InfraSight')
    ap.add_argument('--backend-url', default='http://127.0.0.1:5057/status')
    ap.add_argument('--web-url', default='https://localhost:8443/status')
    ap.add_argument('--dashboard-url', default='https://localhost:8443/')
    ap.add_argument('--no-notify', action='store_true')
    ap.add_argument('--once', action='store_true', help='한 번 상태를 읽어 출력하고 끝 (점검용, 아이콘 없음)')
    args = ap.parse_args()
    if args.once:
        t = Tray.__new__(Tray)
        snap = {'backend': http_ok(args.backend_url), 'web': http_ok(args.web_url),
                'status': read_status_json(os.path.join(args.install_dir, 'run', 'status.json'))[0],
                'db': read_db(os.path.join(args.install_dir, 'infrasight.db'))}
        print(json.dumps(snap, ensure_ascii=False, default=str, indent=1))
        return
    if not single_instance():
        return
    Tray(args.install_dir, args.backend_url, args.web_url, args.dashboard_url, not args.no_notify).run()


if __name__ == '__main__':
    main()
