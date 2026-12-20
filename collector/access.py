"""최소 권한 (제로 트러스트 3단계, 2026-12-20): 장비별 권한 · 임시 권한 · 계정 정기 점검.

1) 담당 장비: 운영자 계정마다 "이 그룹/장비만" 바꿀 수 있게 정한다(users.device_scope). 조회는 막지 않는다.
   제한된 운영자는 담당 장비에 대한 작업만 되고, 전체에 영향을 주는 설정(알림 채널, 사용자, 전역 임계치 등)은
   모두 막힌다 -- server.py의 require_role()이 "담당 장비 작업이라고 확인된 것만" 통과시킨다(새 기능을 추가할 때
   깜빡해도 열리지 않게).
2) 임시 권한: 평소에는 낮은 권한으로 쓰다가 필요할 때 이유를 적어 요청하면 관리자가 승인한 시간 동안만 올라간다.
   요청한 그 로그인(세션)에만 주고, 시간이 지나면 저절로 돌아간다.
3) 계정 정기 점검: 안 쓰는 계정, 2FA 없는 계정 등을 모아 보여주고 관리자가 유지/중지를 정한다.
"""
import json
import time

import storage
from collector import login_watch

# ------------------------------------------------------------- 1) 담당 장비
# 제한된 운영자에게도 허용하는, 장비를 바꾸지 않는 작업(PC 에이전트에 "지금 점검" 요청)
SCOPE_FREE_ENDPOINTS = {'api_pc_agent_request_check', 'api_pc_agent_request_check_bulk'}


def parse_scope(raw):
    """DB 값 -> None(모든 장비) 또는 {'groups': [...], 'devices': [...]}. 읽을 수 없으면 아무 장비도 허용하지 않는다."""
    if not raw:
        return None
    try:
        s = json.loads(raw)
        return {'groups': list(s['groups']), 'devices': list(s['devices'])}
    except Exception:
        return {'groups': [], 'devices': []}


def normalize_scope(body):
    """화면에서 온 값 -> 저장할 JSON 문자열, 모든 장비면 None."""
    if body is None:
        return None
    if not isinstance(body, dict):
        raise ValueError('담당 장비 형식이 올바르지 않습니다')
    groups, devices = body.get('groups') or [], body.get('devices') or []
    if not all(isinstance(x, list) and len(x) <= 2000 and all(isinstance(v, str) for v in x) for x in (groups, devices)):
        raise ValueError('담당 장비 형식이 올바르지 않습니다')
    known = storage.load_devices()
    ids = {d['id'] for d in known}
    names = {g['name'] for g in storage.load_device_groups()} | {(d['fields'] or {}).get('group') for d in known}
    if any(d not in ids for d in devices) or any(g not in names for g in groups):
        raise ValueError('없는 장비나 그룹이 들어 있습니다. 화면을 새로고침한 뒤 다시 골라주세요')
    if not groups and not devices:
        raise ValueError('담당할 그룹이나 장비를 하나 이상 골라주세요')
    return json.dumps({'groups': sorted(set(groups)), 'devices': sorted(set(devices))}, ensure_ascii=False)


def describe_scope(scope):
    if scope is None:
        return '모든 장비'
    names = {d['id']: d['name'] for d in storage.load_devices()}
    return ', '.join([f'그룹 {g}' for g in scope['groups']] + [names.get(d, d) for d in scope['devices']]) or '없음'


def in_scope(scope, device):
    if scope is None:
        return True
    return bool(device) and (device['id'] in scope['devices'] or ((device.get('fields') or {}).get('group') or None) in scope['groups'])


def user_scope(username):
    """관리자는 제한하지 않는다."""
    user = storage.get_user_by_username(username)
    return parse_scope(user['device_scope']) if user and user['role'] != 'ADMIN' else None


def refusal(username, endpoint, view_args):
    """제한된 운영자의 변경 요청을 막을 이유, 괜찮으면 None."""
    scope = user_scope(username)
    if scope is None or endpoint in SCOPE_FREE_ENDPOINTS:
        return None
    args = view_args or {}
    if 'device_id' in args:
        device_id = args['device_id']
    elif 'incident_id' in args:
        rows = _query('SELECT device_id FROM incidents WHERE id=?', (args['incident_id'],))
        device_id = rows[0]['device_id'] if rows else None
    else:
        return '담당 장비만 관리하도록 제한된 계정이라 전체에 영향을 주는 설정은 바꿀 수 없습니다'
    if in_scope(scope, storage.load_device(device_id) if device_id else None):
        return None
    return '담당 장비가 아니어서 할 수 없습니다. 관리자에게 담당 장비 추가를 요청해주세요'


def rename_group(old, new):
    """그룹 이름이 바뀌면 담당 그룹도 따라간다. new=None이면(그룹 삭제) 뺀다 -- 나중에 같은 이름으로 만든 그룹에
    예전 권한이 되살아나지 않게."""
    for u in storage.list_users():
        s = parse_scope(u['device_scope'])
        if s and old in s['groups']:
            s['groups'] = sorted({new if g == old else g for g in s['groups']} - {None})
            storage.set_device_scope(u['id'], json.dumps(s, ensure_ascii=False))


# ------------------------------------------------------------- DB
def _query(sql, args=()):
    conn = storage.get_db()
    try:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]
    finally:
        conn.close()


def _run(sql, args=()):
    conn = storage.get_db()
    try:
        cur = conn.execute(sql, args)
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


# ------------------------------------------------------------- 2) 임시 권한
MINUTES = (30, 60, 120, 240)
REQUEST_TTL_MS = 30 * 60 * 1000
# 임시 관리자가 계정을 만들거나 보안 설정을 바꿔 권한을 계속 갖게 되는 일을 막는다: 이 주소들의 변경은 원래 권한으로 판단한다.
PERSISTENT_PATHS = ('/api/users', '/api/tokens', '/api/security/', '/api/backup/', '/api/system/restore', '/api/system/backup',
                    '/api/audit-log', '/api/access/', '/api/auth/', '/api/pc-agents/rotate-key', '/api/settings/')


def active_grant(sid, now_ms=None):
    """요청마다 부른다 -> 이 로그인에 살아 있는 임시 권한, 없으면 None."""
    rows = _query("SELECT * FROM elevations WHERE sid=? AND status='active' AND expires_at>?", (sid, now_ms or int(time.time() * 1000)))
    return rows[0] if rows else None


def request_elevation(username, sid, from_role, to_role, minutes, reason, ip, now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    reason = str(reason or '').strip()
    if to_role not in storage.ROLE_RANK or storage.ROLE_RANK[to_role] <= storage.ROLE_RANK.get(from_role, 99):
        raise ValueError('지금 권한보다 높은 권한만 요청할 수 있습니다')
    if minutes not in MINUTES:
        raise ValueError('사용 시간이 올바르지 않습니다')
    if not 2 <= len(reason) <= 200:
        raise ValueError('필요한 이유를 적어주세요 (200자 이하)')
    tick(now_ms)
    conn = storage.get_db()
    try:
        conn.execute('BEGIN IMMEDIATE')
        if conn.execute("SELECT 1 FROM elevations WHERE username=? AND status IN ('pending','active')", (username,)).fetchone():
            raise ValueError('이미 요청했거나 사용 중인 임시 권한이 있습니다')
        cur = conn.execute("INSERT INTO elevations(username,sid,from_role,to_role,minutes,reason,ip,status,created_at) "
                           "VALUES (?,?,?,?,?,?,?,'pending',?)", (username, sid, from_role, to_role, minutes, reason, ip, now_ms))
        conn.commit()
        eid = cur.lastrowid
    finally:
        conn.close()
    login_watch.on_elevation_requested(username, to_role, minutes, reason)
    return eid


def get_elevation(eid):
    rows = _query('SELECT * FROM elevations WHERE id=?', (eid,))
    return rows[0] if rows else None


def decide(eid, approve, by, now_ms=None):
    """-> 처리한 요청, 이미 처리됐거나 시간이 지났으면 None."""
    now_ms = now_ms or int(time.time() * 1000)
    tick(now_ms)
    n = _run("UPDATE elevations SET status=?, decided_by=?, decided_at=?, expires_at=CASE WHEN ? THEN ?+minutes*60000 END "
             "WHERE id=? AND status='pending'", ('active' if approve else 'denied', by, now_ms, 1 if approve else 0, now_ms, eid))
    return get_elevation(eid) if n else None


def end(eid, by, now_ms=None):
    """요청 취소 또는 사용 중인 임시 권한 끝내기."""
    now_ms = now_ms or int(time.time() * 1000)
    return _run("UPDATE elevations SET status='ended', ended_by=?, ended_at=? WHERE id=? AND status IN ('pending','active')", (by, now_ms, eid)) == 1


def tick(now_ms=None):
    """1분마다: 시간이 끝난 임시 권한을 기록으로 남긴다(권한 자체는 active_grant가 시각으로 이미 끊는다)."""
    now_ms = now_ms or int(time.time() * 1000)
    for e in _query("SELECT * FROM elevations WHERE (status='active' AND expires_at<=?) OR (status='pending' AND created_at<=?)",
                    (now_ms, now_ms - REQUEST_TTL_MS)):
        if _run("UPDATE elevations SET status='expired', ended_at=? WHERE id=? AND status=?", (now_ms, e['id'], e['status'])):
            storage.write_audit(e['username'], 'ELEVATION_EXPIRED', target=e['to_role'],
                                details='사용 시간이 끝남' if e['status'] == 'active' else '승인 없이 시간이 지남')


def _public(e):
    return {'id': e['id'], 'username': e['username'], 'fromRole': e['from_role'], 'toRole': e['to_role'], 'minutes': e['minutes'],
            'reason': e['reason'], 'ip': e['ip'], 'status': e['status'], 'createdAt': e['created_at'], 'decidedBy': e['decided_by'],
            'decidedAt': e['decided_at'], 'expiresAt': e['expires_at'], 'endedBy': e['ended_by'], 'endedAt': e['ended_at']}


def list_elevations(username=None, now_ms=None):
    """username을 주면 본인 것만."""
    tick(now_ms)
    where, args = ('WHERE username=?', (username,)) if username else ('', ())
    return [_public(e) for e in _query(f"SELECT * FROM elevations {where} ORDER BY (status='pending') DESC, (status='active') DESC, id DESC LIMIT 20", args)]


def pending_count():
    return _query("SELECT COUNT(*) n FROM elevations WHERE status='pending' AND created_at>?", (int(time.time() * 1000) - REQUEST_TTL_MS,))[0]['n']


# ------------------------------------------------------------- 3) 계정 정기 점검
REVIEW_KEY = 'account_review'
REVIEW_DEFAULTS = {'intervalDays': 90, 'idleDays': 90, 'autoDisable': False}
REVIEW_CHOICES = {'intervalDays': (0, 30, 90, 180, 365), 'idleDays': (30, 60, 90, 180)}
REVIEW_EVENT = 'ACCOUNT_REVIEW'
DAY_MS = 86400000


def _review_state():
    try:
        saved = json.loads(storage.get_setting(REVIEW_KEY) or '{}')
    except Exception:
        saved = {}
    return saved if isinstance(saved, dict) else {}


def review_settings():
    saved = _review_state()
    return {k: saved.get(k, v) for k, v in REVIEW_DEFAULTS.items()}


def save_review_settings(body):
    if not isinstance(body, dict):
        raise ValueError('설정 형식이 올바르지 않습니다')
    s = _review_state()
    for k, allowed in REVIEW_CHOICES.items():
        if k in body:
            if body[k] not in allowed:
                raise ValueError('계정 점검 설정 값이 올바르지 않습니다')
            s[k] = body[k]
    if 'autoDisable' in body:
        s['autoDisable'] = bool(body['autoDisable'])
    storage.set_setting(REVIEW_KEY, json.dumps(s, ensure_ascii=False))
    return review_settings()


def _accounts(now_ms, idle_days):
    """활성 계정마다 마지막 사용 시각과 눈여겨볼 점."""
    used = {r['username']: r['t'] for r in _query('SELECT username, MAX(last_seen) t FROM login_sessions GROUP BY username')}
    tokens = {}
    for t in _query('SELECT user_id, expires_at, last_used_at FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)', (now_ms,)):
        tokens.setdefault(t['user_id'], []).append(t)
    out = []
    for u in storage.list_users():
        if not u['is_active']:
            continue
        mine = tokens.get(u['id'], [])
        # 로그인한 채로 오래 쓰는 관리자도 있어 마지막 로그인 시각만으로는 안 쓰는 계정인지 알 수 없다
        last = max([x for x in (u['last_login_at'], used.get(u['username']), *(t['last_used_at'] for t in mine)) if x], default=None)
        idle = now_ms - (last or u['created_at']) >= idle_days * DAY_MS
        notes = []
        if idle:
            notes.append(f'{idle_days}일 넘게 쓰지 않음' if last else f'만든 지 {idle_days}일이 넘도록 쓴 적 없음')
        elif not last:
            notes.append('아직 쓴 적 없음')
        if u['role'] in ('ADMIN', 'OPERATOR') and not u['totp_enabled']:
            notes.append('2단계 인증 없음')
        if any(not t['expires_at'] for t in mine):
            notes.append('만료 없는 API 토큰 있음')
        out.append({'id': u['id'], 'username': u['username'], 'role': u['role'], 'createdAt': u['created_at'], 'lastUsedAt': last,
                    'idle': idle, 'notes': notes, 'tokens': len(mine), 'totp': bool(u['totp_enabled'])})
    return out


def review_overview(now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    state, s = _review_state(), review_settings()
    last = state.get('last')
    base = (last or {}).get('at') or state.get('startedAt')
    due = base + s['intervalDays'] * DAY_MS if base and s['intervalDays'] else None
    return {'settings': s, 'last': last, 'dueAt': due, 'overdue': bool(due) and now_ms >= due, 'accounts': _accounts(now_ms, s['idleDays'])}


def submit_review(decisions, by, now_ms=None):
    """decisions: {계정 id(str): 'keep'|'disable'} -- 활성 계정 전부를 정해야 끝난다. -> 중지한 계정 이름들"""
    now_ms = now_ms or int(time.time() * 1000)
    if not isinstance(decisions, dict):
        raise ValueError('점검 내용 형식이 올바르지 않습니다')
    accounts = review_overview(now_ms)['accounts']
    if {str(a['id']) for a in accounts} != set(decisions) or any(v not in ('keep', 'disable') for v in decisions.values()):
        raise ValueError('그 사이 계정 목록이 바뀌었습니다. 새로고침한 뒤 모든 계정을 다시 정해주세요')
    off = [a for a in accounts if decisions[str(a['id'])] == 'disable']
    if any(a['username'] == by for a in off):
        raise ValueError('지금 쓰고 있는 자기 계정은 중지할 수 없습니다')
    for a in off:
        storage.set_user_active(a['id'], False)
    state = _review_state()
    state['last'] = {'at': now_ms, 'by': by, 'total': len(accounts), 'disabled': [a['username'] for a in off]}
    storage.set_setting(REVIEW_KEY, json.dumps(state, ensure_ascii=False))
    if storage.has_open_incident('account-review', REVIEW_EVENT):
        storage.add_incident('info', login_watch.SOURCE, login_watch.CATEGORY, f'[보안] 계정 점검을 마쳤습니다 ({by})',
                             device_id='account-review', event_type=REVIEW_EVENT, _no_alert=True)
    return [a['username'] for a in off]


def review_tick(now_ms=None):
    """1시간마다: 점검할 때가 되면 한 번 알리고, 켜져 있으면 안 쓰는 계정을 중지한다(관리자 계정은 자동으로 중지하지 않는다)."""
    now_ms = now_ms or int(time.time() * 1000)
    state = _review_state()
    if not state.get('startedAt'):
        state['startedAt'] = now_ms
        storage.set_setting(REVIEW_KEY, json.dumps(state, ensure_ascii=False))
    o = review_overview(now_ms)
    if o['settings']['autoDisable']:
        for a in o['accounts']:
            if a['idle'] and a['role'] != 'ADMIN':
                storage.set_user_active(a['id'], False)
                storage.write_audit('system', 'ACCOUNT_AUTO_DISABLED', target=a['username'], details=a['notes'][0])
                storage.add_incident('warn', login_watch.SOURCE, login_watch.CATEGORY,
                                     f"[보안] {a['username']} 계정을 자동으로 중지했습니다 -- {a['notes'][0]}. 다시 쓰려면 사용자 관리에서 활성화하세요")
    if o['overdue'] and not storage.has_open_incident('account-review', REVIEW_EVENT):
        storage.add_incident('warn', login_watch.SOURCE, login_watch.CATEGORY,
                             '[보안] 계정을 점검할 때가 되었습니다 -- 사용자 관리 화면에서 계속 쓸 계정인지 확인해주세요',
                             device_id='account-review', event_type=REVIEW_EVENT)
