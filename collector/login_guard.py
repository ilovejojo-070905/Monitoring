"""의심 로그인 대응 (제로 트러스트 2단계, 2026-12-20).

login_watch.py는 수상한 로그인을 알리기만 한다. 이 모듈은 그 다음을 맡는다:

- 로그인 승인 대기: 처음 보는 위치/근무 시간 외 로그인인데 2FA가 없는 계정이면, 비밀번호가 맞아도
  로그인시키지 않고 이미 로그인한 관리자가 승인할 때까지 기다리게 한다. (2FA 계정은 로그인 때 인증
  코드로 이미 한 번 더 확인했으므로 그대로 통과.) 두 화면에 같은 4자리 번호가 보여서, 관리자가
  "지금 전화한 그 사람"의 요청인지 구분할 수 있다. 서버 PC 자신(루프백)은 대기시키지 않는다 --
  승인해 줄 관리자가 아무도 로그인해 있지 않을 때의 복구 경로.
- 세션 목록/종료: 로그인마다 번호(sid)를 주고 DB에 적어 둔다. 쿠키는 복사할 수 있어서, 서버가
  "이 세션은 끝났다"를 기억해야 실제로 끊을 수 있다.
- 세션 도중 위치(IP) 변경: 로그인한 쿠키가 다른 PC에서 쓰이면 알리거나 끊는다.
- 세션 최대 시간(2026-12-29): 로그인한 지 정해진 시간(보안 정책, 기본 12시간)이 지나면 쓰는 중이어도
  끊는다. 쿠키에 적힌 시각이 아니라 여기 DB에 적힌 로그인 시각(created_at)으로 판단한다.

승인 대기는 10분짜리라 메모리에만 둔다(서버를 다시 시작하면 다시 로그인하면 된다).
세션은 서버를 다시 시작해도 이어지므로 DB(login_sessions)에 둔다.
"""
import secrets
import threading
import time

import storage
import validation

PENDING_TTL = 600            # 승인 대기 유효 시간(초)
DENY_TTL = 1800              # 거절된 계정+위치는 이 시간 동안 다시 요청할 수 없다
MAX_PENDING = 100
TOUCH_SEC = 60               # last_seen을 DB에 쓰는 간격 -- 화면이 1초마다 요청하므로 매번 쓰지 않는다
KEEP_SEC = 86400             # 끝났거나 오래 쓰지 않은 세션 기록 보관

_LOCK = threading.Lock()
_PENDING = {}                # id -> dict
_DENIED = {}                 # (username, ip) -> 만료 시각
_CACHE = {}                  # sid -> {'ip', 'ended', 'written', 'seen', 'ips'}


def reset_memory():
    with _LOCK:
        _PENDING.clear()
        _DENIED.clear()
        _CACHE.clear()


def same_place(a, b):
    """127.0.0.1과 ::1은 같은 서버 PC다."""
    return a == b or (validation.is_loopback(a) and validation.is_loopback(b))


def client_name(ua):
    """User-Agent를 'Chrome · Windows'처럼 짧게. 판단에는 쓰지 않고 화면에 보여주기만 한다."""
    ua = ua or ''
    browser = next((n for k, n in (('Edg', 'Edge'), ('Whale', 'Whale'), ('OPR', 'Opera'), ('Firefox', 'Firefox'),
                                   ('Chrome', 'Chrome'), ('Safari', 'Safari')) if k in ua), None)
    system = next((n for k, n in (('Windows', 'Windows'), ('Android', 'Android'), ('iPhone', 'iPhone'), ('iPad', 'iPad'),
                                  ('Mac OS', 'Mac'), ('Linux', 'Linux')) if k in ua), None)
    return ' · '.join(x for x in (browser, system) if x) or '알 수 없음'


# ------------------------------------------------------------- 로그인 승인 대기
def _expire(now):
    for k in [k for k, p in _PENDING.items() if now - p['created'] > PENDING_TTL]:
        del _PENDING[k]
    for k in [k for k, t in _DENIED.items() if t <= now]:
        del _DENIED[k]


def is_denied(username, ip, now=None):
    with _LOCK:
        _expire(now or time.time())
        return (username, ip) in _DENIED


def request_approval(user_id, username, role, sv, ip, ua, reasons, now=None):
    now = now or time.time()
    with _LOCK:
        _expire(now)
        # 같은 계정+위치에서 다시 시도하면 앞 요청을 대신한다 -- 목록이 같은 사람의 요청으로 차지 않게
        for k in [k for k, p in _PENDING.items() if p['username'] == username and p['ip'] == ip]:
            del _PENDING[k]
        while len(_PENDING) >= MAX_PENDING:
            del _PENDING[min(_PENDING, key=lambda k: _PENDING[k]['created'])]
        used = {p['code'] for p in _PENDING.values()}
        code = next(c for c in iter(lambda: f'{secrets.randbelow(9000) + 1000}', None) if c not in used)
        rid = secrets.token_hex(16)
        _PENDING[rid] = {'id': rid, 'code': code, 'userId': user_id, 'username': username, 'role': role, 'sv': sv, 'ip': ip,
                         'client': client_name(ua), 'reasons': reasons, 'created': now, 'status': 'pending', 'by': None}
        return dict(_PENDING[rid])


def list_pending(now=None):
    with _LOCK:
        _expire(now or time.time())
        return [{**{k: p[k] for k in ('id', 'code', 'username', 'role', 'ip', 'client', 'reasons')}, 'createdAt': int(p['created'] * 1000)}
                for p in sorted(_PENDING.values(), key=lambda p: -p['created']) if p['status'] == 'pending']


def pending_count():
    return len(list_pending())


def decide(rid, approve, by, now=None):
    """-> 결정한 요청. 이미 사라졌거나 다른 관리자가 먼저 결정했으면 None."""
    now = now or time.time()
    with _LOCK:
        _expire(now)
        p = _PENDING.get(rid)
        if not p or p['status'] != 'pending':
            return None
        p['status'], p['by'] = ('approved' if approve else 'denied'), by
        if not approve:
            _DENIED[(p['username'], p['ip'])] = now + DENY_TTL
        return dict(p)


def poll(rid, ip, now=None):
    """기다리는 화면이 부른다 -> (상태, 요청). 승인/거절은 한 번만 꺼낼 수 있다(쿠키를 복사해 두 번 로그인하지 못하게)."""
    with _LOCK:
        _expire(now or time.time())
        p = _PENDING.get(rid or '')
        if not p or not same_place(p['ip'], ip):
            return 'expired', None
        if p['status'] != 'pending':
            del _PENDING[rid]
        return p['status'], dict(p)


# ------------------------------------------------------------- 세션
def start_session(username, role, sv, ip, ua, method):
    sid, now = secrets.token_hex(16), int(time.time() * 1000)
    conn = storage.get_db()
    try:
        conn.execute('DELETE FROM login_sessions WHERE last_seen<?', (now - KEEP_SEC * 1000,))
        conn.execute('INSERT INTO login_sessions(sid,username,role,sv,ip,client,method,created_at,last_seen) VALUES (?,?,?,?,?,?,?,?,?)',
                     (sid, username, role, sv, ip, client_name(ua), method, now, now))
        conn.commit()
    finally:
        conn.close()
    with _LOCK:
        for k in [k for k, c in _CACHE.items() if c['seen'] < now - KEEP_SEC * 1000]:
            del _CACHE[k]
        _CACHE[sid] = {'ip': ip, 'ended': None, 'written': now, 'seen': now, 'ips': {ip}, 'created': now}
    return sid


def check_session(sid, ip, max_age_sec=0):
    """요청마다 부른다 -> 'ok' / 'moved'(처음 보는 다른 위치) / 끝난 이유('ended_by_admin', 'ip_changed', 'max_age') / 'unknown'.
    max_age_sec(0 = 제한 없음)가 지난 세션은 여기서 끝내고 감사 로그를 한 번 남긴다."""
    if not sid:
        return 'unknown'
    with _LOCK:
        c = _CACHE.get(sid)
    if c is None:
        conn = storage.get_db()
        row = conn.execute('SELECT ip, ended_reason, last_seen, created_at FROM login_sessions WHERE sid=?', (sid,)).fetchone()
        conn.close()
        if not row:
            return 'unknown'
        c = {'ip': row['ip'], 'ended': row['ended_reason'], 'written': row['last_seen'], 'seen': row['last_seen'], 'ips': {row['ip']},
             'created': row['created_at']}
        with _LOCK:
            c = _CACHE.setdefault(sid, c)
    if c['ended']:
        return c['ended']
    now = int(time.time() * 1000)
    if max_age_sec and c.get('created') and now - c['created'] > max_age_sec * 1000:
        ended = end_session(sid, 'max_age')
        if ended:
            storage.write_audit(ended['username'], 'SESSION_MAX_AGE', details=f'로그인 후 {max_age_sec // 3600}시간 지남', source_ip=ip)
        return 'max_age'
    c['seen'] = now
    if now - c['written'] >= TOUCH_SEC * 1000:
        c['written'] = now
        _execute('UPDATE login_sessions SET last_seen=? WHERE sid=?', (now, sid))
    return 'ok' if any(same_place(ip, x) for x in c['ips']) else 'moved'


def accept_move(sid, ip):
    """끊지 않는 설정일 때: 새 위치를 기억해 같은 내용을 요청마다 다시 처리하지 않는다.
    -> 이전 위치. 동시에 온 다른 요청이 먼저 처리했으면 None."""
    with _LOCK:
        c = _CACHE[sid]
        if ip in c['ips']:
            return None
        before, c['ip'] = c['ip'], ip
        c['ips'] = {*c['ips'], ip}
    _execute('UPDATE login_sessions SET ip=? WHERE sid=?', (ip, sid))
    return before


def end_session(sid, reason):
    """-> 끝낸 세션, 없거나 이미 끝났으면 None."""
    conn = storage.get_db()
    try:
        row = conn.execute('SELECT * FROM login_sessions WHERE sid=? AND ended_reason IS NULL', (sid,)).fetchone()
        if row:
            conn.execute('UPDATE login_sessions SET ended_reason=? WHERE sid=?', (reason, sid))
            conn.commit()
    finally:
        conn.close()
    with _LOCK:
        if sid in _CACHE:
            _CACHE[sid]['ended'] = _CACHE[sid]['ended'] or reason
    return dict(row) if row else None


def list_sessions(idle_sec, max_age_sec=0):
    """지금 쓸 수 있는 세션만: 끝나지 않았고, 로그아웃/비밀번호 변경(session_version)으로 무효가 되지 않았고,
    유휴 시간(idle_sec)과 최대 시간(max_age_sec, 0 = 제한 없음)이 지나지 않은 것."""
    now = int(time.time() * 1000)
    conn = storage.get_db()
    rows = conn.execute('''SELECT s.* FROM login_sessions s JOIN users u ON u.username=s.username AND u.session_version=s.sv
                           WHERE s.ended_reason IS NULL AND u.is_active=1''').fetchall()
    conn.close()
    out = []
    with _LOCK:
        for r in rows:
            c = _CACHE.get(r['sid'])
            seen = max(r['last_seen'], c['seen'] if c else 0)
            if now - seen <= idle_sec * 1000 and not (max_age_sec and now - r['created_at'] > max_age_sec * 1000):
                out.append({'id': r['sid'], 'username': r['username'], 'role': r['role'], 'ip': r['ip'], 'client': r['client'],
                            'method': r['method'], 'createdAt': r['created_at'], 'lastSeen': seen,
                            'expiresAt': r['created_at'] + max_age_sec * 1000 if max_age_sec else None})
    return sorted(out, key=lambda s: -s['lastSeen'])


def _execute(sql, args):
    conn = storage.get_db()
    try:
        conn.execute(sql, args)
        conn.commit()
    finally:
        conn.close()
