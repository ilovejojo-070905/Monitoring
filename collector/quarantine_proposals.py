"""위험 PC 격리 제안 (제로 트러스트 2단계, 2026-12-20).

PC 보안 점검이 "위험"인 채로 정한 시간이 지나도 해결되지 않으면 격리를 제안한다. 포트를 끄는 것은 언제나
관리자가 화면에서 이유와 포트를 보고 승인한 뒤다 -- 이 모듈은 스스로 포트를 끄지 않는다.

흐름: watching(위험 발견, 고칠 시간을 줌) -> open(제안) -> approving -> approved / dismissed(보류) / resolved(해결됨)
- 제안하기 직전에 그 PC에 "지금 점검"을 요청해 새 결과로 한 번 더 확인한다(점검은 6시간마다라 이미 고쳤을 수 있다).
- 꺼져 있는 PC는 제안하지 않는다. 지금 위험하지도 않고, 어느 포트에 있는지도 알 수 없다.
- 격리를 푼 뒤에는 차단 전의 옛 결과로 다시 제안하지 않고 새로 점검한 결과를 기다린다.
- 랜섬웨어 의심(PC 위험 감시, 2026-12-31)은 기다리거나 다시 점검하지 않고 바로 제안한다. 위험 감시 화면에서 "확인"하면 사라진다.
- 보류하면 같은 이유로는 정한 기간 동안 다시 제안하지 않는다. 다른 위험이 새로 생기면 다시 제안한다.
"""
import json
import threading
import time

import storage
from collector import netsec, pc_agents, pc_security, pc_watch

SETTING_KEY = 'quarantine_proposals'
KINDS = {'ransom': '랜섬웨어 의심(바로 제안)', 'av': '백신 꺼짐', 'fw': '방화벽 전체 꺼짐', 'forbidden': '금지 프로그램'}
GRACE_CHOICES = (0, 1, 4, 24)
DEFAULTS = {'enabled': True, 'graceHours': 1, 'kinds': list(KINDS)}
SNOOZE_DAYS = {'1d': 1, '7d': 7, 'forever': None}
EVENT_TYPE = 'QUARANTINE_PROPOSAL'
ONLINE_MS = 10 * 60 * 1000          # 이 안에 보고한 PC만 새로 제안한다
CONFIRM_MS = 15 * 60 * 1000         # 제안하려면 점검 결과가 이보다 새것이어야 한다
STALE_MS = 24 * 3600 * 1000
APPROVING_MS = 5 * 60 * 1000        # 승인 처리 도중 서버가 꺼졌다면 이 시간 뒤 다시 제안 상태로
ALERTS_PER_TICK = 3
PLANS_PER_TICK = 20                 # 포트 위치 찾기는 무거우므로 나눠서

_TICK_LOCK = threading.Lock()


# ------------------------------------------------------------- 설정
def get_settings():
    try:
        saved = json.loads(storage.get_setting(SETTING_KEY) or '{}')
    except Exception:
        saved = {}
    if not isinstance(saved, dict):
        return dict(DEFAULTS)
    s = {**DEFAULTS, **{k: v for k, v in saved.items() if k in DEFAULTS}}
    if 'kinds' in saved and saved.get('v', 1) < 2:          # 랜섬웨어 항목이 없던 때 저장한 설정
        s['kinds'] = ['ransom', *s['kinds']]
    return s


def normalize_settings(body):
    if not isinstance(body, dict):
        raise ValueError('설정 형식이 올바르지 않습니다')
    s = get_settings()
    if 'enabled' in body:
        s['enabled'] = bool(body['enabled'])
    if 'graceHours' in body:
        if body['graceHours'] not in GRACE_CHOICES:
            raise ValueError('기다리는 시간 값이 올바르지 않습니다')
        s['graceHours'] = body['graceHours']
    if 'kinds' in body:
        kinds = body['kinds']
        if not isinstance(kinds, list) or any(k not in KINDS for k in kinds):
            raise ValueError('위험 항목 값이 올바르지 않습니다')
        if s['enabled'] and not kinds:
            raise ValueError('격리를 제안할 위험 항목을 하나 이상 골라주세요')
        s['kinds'] = [k for k in KINDS if k in kinds]
    return s


def set_settings(s):
    storage.set_setting(SETTING_KEY, json.dumps({**s, 'v': 2}))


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


def get(pid):
    rows = _query('SELECT * FROM quarantine_proposals WHERE id=?', (pid,))
    return rows[0] if rows else None


def open_count():
    return _query("SELECT COUNT(*) n FROM quarantine_proposals WHERE status='open'")[0]['n']


# ------------------------------------------------------------- 판정
def _dangers(sec_row, kinds, policy, now_ms):
    """-> [(key, 설명)] 지금 기준으로 다시 판정한 위험 항목."""
    try:
        posture = json.loads(sec_row['posture'] or '{}')
    except ValueError:
        return []
    result = pc_security.assess(posture, policy, collected_at=sec_row['ts'], now_ms=now_ms)
    return [(f['key'], f['title'] + (f" ({f['detail']})" if f.get('detail') else '')) for f in result['findings']
            if f['level'] == 'crit' and f['key'] in kinds]


def current_dangers(pc_id, now_ms=None):
    row, kinds = storage.load_pc_security(pc_id), get_settings()['kinds']
    return _ransom(pc_watch.ransom_alarms().get(pc_id), kinds) + (_dangers(row, kinds, pc_security.get_policy(), now_ms or int(time.time() * 1000)) if row else [])


def _ransom(alarm, kinds):
    return [('ransom', t) for t in dict.fromkeys(alarm['titles'])] if alarm and 'ransom' in kinds else []


def _close_incident(p, why):
    device_id = 'pc:' + p['pc_id']
    if storage.has_open_incident(device_id, EVENT_TYPE):
        storage.add_incident('info', netsec.SOURCE, netsec.CATEGORY, f"[보안] {p['label']} PC 격리 제안 종료 -- {why}",
                             device_id=device_id, event_type=EVENT_TYPE, _no_alert=True)


def _finish(p, status, by, now_ms, why, snooze_until=None, quarantine_id=None):
    _run('UPDATE quarantine_proposals SET status=?, decided_by=?, decided_at=?, snooze_until=?, quarantine_id=? WHERE id=?',
         (status, by, now_ms, snooze_until, quarantine_id, p['id']))
    _close_incident(p, why)


def tick(now_ms=None):
    """5분마다. -> 새로 제안한 수"""
    now_ms = now_ms or int(time.time() * 1000)
    with _TICK_LOCK:
        return _tick(now_ms)


def _tick(now_ms):
    s = get_settings()
    _run("UPDATE quarantine_proposals SET status='open', decided_by=NULL WHERE status='approving' AND decided_at<?", (now_ms - APPROVING_MS,))
    active = {p['pc_id']: p for p in _query("SELECT * FROM quarantine_proposals WHERE status IN ('watching','open','approving')")}
    if not s['enabled']:
        for p in active.values():
            if p['status'] == 'watching':
                _run('DELETE FROM quarantine_proposals WHERE id=?', (p['id'],))
            elif p['status'] == 'open':
                _finish(p, 'resolved', None, now_ms, '격리 제안을 사용하지 않음')
        return 0
    released = {r['mac']: r['at'] for r in _query("SELECT mac, MAX(released_at) at FROM quarantine WHERE status='released' GROUP BY mac")}
    snoozed, snoozed_at = {}, {}
    for p in _query("SELECT * FROM quarantine_proposals WHERE status='dismissed' AND (snooze_until IS NULL OR snooze_until>?)", (now_ms,)):
        snoozed.setdefault(p['pc_id'], set()).update(json.loads(p['keys']))
        snoozed_at[p['pc_id']] = max(snoozed_at.get(p['pc_id'], 0), p['decided_at'] or 0)
    alarms = pc_watch.ransom_alarms()
    policy = pc_security.get_policy()
    sec = {r['pc_id']: r for r in storage.list_pc_security()}
    pcs = {pc['id']: pc for pc in storage.list_pc_agents()}
    server_macs = netsec.server_macs()
    opened = []
    for pc_id, pc in pcs.items():
        cur, row, alarm = active.get(pc_id), sec.get(pc_id), alarms.get(pc_id)
        if not (row or alarm or cur) or (cur and cur['status'] == 'approving') or netsec._norm(pc.get('mac')) in server_macs:
            continue
        urgent = _ransom(alarm, s['kinds'])
        dangers = urgent + (_dangers(row, s['kinds'], policy, now_ms) if row else [])
        if not dangers:
            if cur:
                _drop(cur, now_ms, '위험이 해결됨')
            continue
        if pc.get('mac') and storage.quarantine_active_for(mac=netsec._norm(pc['mac'])):
            if cur:
                _drop(cur, now_ms, '이미 격리됨')
            continue
        freed = released.get(netsec._norm(pc.get('mac'))) or 0
        if not cur and (row['ts'] if row else 0) <= freed and not (urgent and alarm['ts'] > freed):
            # 격리를 풀어준 직후: 차단 전의 옛 결과로 다시 제안하지 않고 새로 점검한다
            if not pc_agents.check_pending(pc_id, now_ms):
                pc_agents.request_check(pc_id, now_ms)
            continue
        keys = {k for k, _ in dangers}
        if keys <= snoozed.get(pc_id, set()) and not (urgent and alarm['ts'] > snoozed_at.get(pc_id, 0)):   # 랜섬웨어 의심이 또 생기면 보류 중이라도 제안
            if cur:
                _drop(cur, now_ms, '보류한 위험만 남음')
            continue
        rep, seen, _ = pc_agents.latest(pc)
        online = bool(seen) and now_ms - seen <= ONLINE_MS
        label = (rep or {}).get('hostname') or pc.get('hostname') or pc_id
        values = (pc.get('mac'), label, json.dumps(sorted(keys)), json.dumps([t for _, t in dangers], ensure_ascii=False))
        if not cur:
            if not online or now_ms - (alarm['ts'] if urgent else row['ts']) > STALE_MS:
                continue
            _run("INSERT INTO quarantine_proposals(pc_id,mac,label,keys,reasons,status,since) VALUES (?,?,?,?,?,'watching',?)", (pc_id, *values, now_ms))
            cur = _query("SELECT * FROM quarantine_proposals WHERE pc_id=? AND status='watching'", (pc_id,))[0]
        else:
            _run('UPDATE quarantine_proposals SET mac=?, label=?, keys=?, reasons=? WHERE id=?', (*values, cur['id']))
        if cur['status'] != 'watching' or not online or (not urgent and now_ms - cur['since'] < s['graceHours'] * 3600 * 1000):
            continue
        if not urgent and now_ms - row['ts'] > CONFIRM_MS:
            if not pc_agents.check_pending(pc_id, now_ms):
                pc_agents.request_check(pc_id, now_ms)
            continue
        if _run("UPDATE quarantine_proposals SET status='open', created_at=? WHERE id=? AND status='watching'", (now_ms, cur['id'])):
            opened.append((pc_id, label, [t for _, t in dangers]))
    for pc_id, p in active.items():
        if pc_id not in pcs:
            _drop(p, now_ms, 'PC가 목록에서 삭제됨')
    _refresh_plans(now_ms)
    _notify(opened)
    return len(opened)


def _drop(p, now_ms, why):
    if p['status'] == 'watching':
        _run('DELETE FROM quarantine_proposals WHERE id=?', (p['id'],))
    else:
        _finish(p, 'resolved', None, now_ms, why)


def _refresh_plans(now_ms):
    for p in _query("SELECT * FROM quarantine_proposals WHERE status='open' ORDER BY plan_at IS NOT NULL, plan_at LIMIT ?", (PLANS_PER_TICK,)):
        plan = error = None
        try:
            plan = netsec.quarantine_plan(p['mac'])
        except netsec.QuarantineError as e:
            error = str(e)
        except Exception as e:
            error = f'연결 위치를 확인하지 못했습니다 ({type(e).__name__})'
        _run('UPDATE quarantine_proposals SET plan=?, plan_error=?, plan_at=? WHERE id=?',
             (json.dumps(plan, ensure_ascii=False) if plan else None, error, now_ms, p['id']))


def _notify(opened):
    for i, (pc_id, label, reasons) in enumerate(opened):
        storage.add_incident('warn', netsec.SOURCE, netsec.CATEGORY,
                             f"[보안] {label} PC 격리를 제안합니다 -- {', '.join(reasons)}. 네트워크 보안 화면에서 승인하거나 보류해주세요",
                             device_id='pc:' + pc_id, event_type=EVENT_TYPE, _no_alert=i >= ALERTS_PER_TICK)
    if len(opened) > ALERTS_PER_TICK:
        storage.add_incident('warn', netsec.SOURCE, netsec.CATEGORY,
                             f'[보안] 격리 제안이 한꺼번에 {len(opened)}건 생겼습니다 -- 네트워크 보안 화면에서 확인해주세요')


# ------------------------------------------------------------- 관리자 결정
def claim(pid, by, now_ms=None):
    """승인 처리를 시작한다. 두 관리자가 동시에 눌러도 한 사람만 True."""
    return _run("UPDATE quarantine_proposals SET status='approving', decided_by=?, decided_at=? WHERE id=? AND status='open'",
                (by, now_ms or int(time.time() * 1000), pid)) == 1


def unclaim(pid):
    _run("UPDATE quarantine_proposals SET status='open', decided_by=NULL, decided_at=NULL WHERE id=? AND status='approving'", (pid,))


def approved(p, by, quarantine_id):
    _finish(p, 'approved', by, int(time.time() * 1000), f'격리 승인 ({by})', quarantine_id=quarantine_id)


def resolved(p):
    _finish(p, 'resolved', None, int(time.time() * 1000), '위험이 해결됨')


def dismiss(pid, by, period, now_ms=None):
    """-> 보류한 제안, 이미 처리됐으면 None."""
    if period not in SNOOZE_DAYS:
        raise ValueError('보류 기간이 올바르지 않습니다')
    now_ms = now_ms or int(time.time() * 1000)
    if not claim(pid, by, now_ms):
        return None
    p, days = get(pid), SNOOZE_DAYS[period]
    _finish(p, 'dismissed', by, now_ms, f'보류 ({by})', snooze_until=now_ms + days * 86400000 if days else None)
    return p


def undo_dismiss(pid, now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    p = get(pid)
    if p and _run("UPDATE quarantine_proposals SET snooze_until=? WHERE id=? AND status='dismissed' AND (snooze_until IS NULL OR snooze_until>?)",
                  (now_ms, pid, now_ms)):
        return p
    return None


def overview(now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    out = []
    pcs = {pc['id']: pc for pc in storage.list_pc_agents()}
    for p in _query("SELECT * FROM quarantine_proposals WHERE status IN ('open','approving') ORDER BY created_at DESC LIMIT 200"):
        pc = pcs.get(p['pc_id'])
        rep, seen, ip = pc_agents.latest(pc) if pc else (None, None, None)
        out.append({'id': p['id'], 'pcId': p['pc_id'], 'label': p['label'], 'mac': p['mac'], 'ip': ip, 'user': (rep or {}).get('user') or (pc or {}).get('username'),
                    'reasons': json.loads(p['reasons']), 'since': p['since'], 'createdAt': p['created_at'], 'status': p['status'],
                    'online': bool(seen) and now_ms - seen <= ONLINE_MS, 'plan': json.loads(p['plan']) if p['plan'] else None, 'planError': p['plan_error']})
    history = [{'id': p['id'], 'label': p['label'], 'reasons': json.loads(p['reasons']), 'status': p['status'], 'by': p['decided_by'],
                'decidedAt': p['decided_at'], 'snoozeUntil': p['snooze_until'],
                'snoozing': p['status'] == 'dismissed' and (p['snooze_until'] is None or p['snooze_until'] > now_ms)}
               for p in _query("SELECT * FROM quarantine_proposals WHERE status IN ('approved','dismissed','resolved') ORDER BY decided_at DESC LIMIT 20")]
    watching = _query("SELECT COUNT(*) n FROM quarantine_proposals WHERE status='watching'")[0]['n']
    return {'items': out, 'watching': watching, 'history': history, 'settings': get_settings(), 'kinds': KINDS}
