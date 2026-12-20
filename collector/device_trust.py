"""중요 작업은 안전한 PC에서만 (제로 트러스트 2단계, 2026-12-20).

비밀번호와 인증 코드가 맞아도, 백신이 꺼졌거나 관리되지 않는 PC라면 그 화면에서 하는 장비 삭제·포트 차단
같은 작업은 믿기 어렵다. 요청이 온 IP의 PC를 PC 에이전트 보고에서 찾아 보안 점검 결과로 판단한다.
server.py의 require_step_up(중요 작업 재확인)이 본인 확인보다 먼저 부른다 -- 조회는 막지 않는다.

- PC는 서버가 본 접속 주소로만 찾는다. 에이전트가 스스로 적어 보낸 IP는 다른 PC가 흉내낼 수 있다.
- 서버 PC 자신(루프백, 이 PC에 붙은 주소)은 언제나 허용 -- 관리 PC가 모두 막혔을 때의 복구 경로.
- 점검 결과는 에이전트가 몇 시간마다 보낸다. 막힐 때마다 "지금 점검"을 요청해 두므로, 고친 뒤 1~2분
  지나 다시 시도하면 새 결과로 판단한다.
"""
import json
import threading
import time

import psutil

import storage
import validation

SETTING_KEY = 'security_device_trust'
DEFAULTS = {
    'mode': 'alert',        # off / alert(알리기만) / block(막기)
    'level': 'crit',        # 이 판정부터 안전하지 않은 PC로 본다: crit(위험만) / warn(주의도)
    'unknown': 'block',     # 상태를 모르는 PC(에이전트 없음, 보고 끊김, 점검 결과 없음): block(안전하지 않음) / allow
}
CHOICES = {'mode': ('off', 'alert', 'block'), 'level': ('crit', 'warn'), 'unknown': ('block', 'allow')}
POSTURE_MAX_AGE_MS = 24 * 3600 * 1000     # 이보다 오래된 점검 결과는 모르는 것으로 본다
LABELS = {'server': '서버 PC', 'good': '안전', 'warn': '주의', 'crit': '위험', 'unknown': '확인 안 됨'}
_RANK = {'good': 0, 'warn': 1, 'unknown': 2, 'crit': 3}

_LOCK = threading.Lock()
_OWN = {'at': 0, 'ips': frozenset()}


def get_settings():
    try:
        saved = json.loads(storage.get_setting(SETTING_KEY) or '{}')
    except Exception:
        saved = {}
    s = dict(DEFAULTS)
    if isinstance(saved, dict):
        s.update({k: v for k, v in saved.items() if k in CHOICES and v in CHOICES[k]})
    return s


def normalize_settings(body):
    s = get_settings()
    if body is None:
        return s
    if not isinstance(body, dict):
        raise ValueError('안전한 PC 설정 형식이 올바르지 않습니다')
    for k, allowed in CHOICES.items():
        if k in body:
            if body[k] not in allowed:
                raise ValueError('안전한 PC 설정 값이 올바르지 않습니다')
            s[k] = body[k]
    return s


def set_settings(s):
    storage.set_setting(SETTING_KEY, json.dumps(s))


def _own_addresses():
    now = time.time()
    with _LOCK:
        if now - _OWN['at'] < 60:
            return _OWN['ips']
    ips = frozenset(a.address.split('%')[0] for addrs in psutil.net_if_addrs().values() for a in addrs if a.address)
    with _LOCK:
        _OWN.update(at=now, ips=ips)
    return ips


def is_server_pc(ip):
    ip = (ip or '').split('%')[0]
    return validation.is_loopback(ip) or (ip[7:] if ip.lower().startswith('::ffff:') else ip) in _own_addresses()


def evaluate(ip, now_ms=None):
    """-> {'state': server/good/warn/crit/unknown, 'name', 'pcIds', 'reasons': [...]}"""
    if is_server_pc(ip):
        return {'state': 'server', 'name': None, 'pcIds': [], 'reasons': []}
    from collector import pc_agents
    now_ms = now_ms or int(time.time() * 1000)
    found = [_evaluate_pc(pc_id, now_ms) for pc_id in pc_agents.pcs_at(ip, now_ms)]
    found = [f for f in found if f]
    if not found:
        return {'state': 'unknown', 'name': None, 'pcIds': [], 'reasons': ['PC 에이전트가 없거나 보고가 끊겼습니다']}
    # 공유기 뒤처럼 여러 PC가 같은 주소로 보이면 누구인지 알 수 없으므로 가장 나쁜 쪽으로 판단한다
    worst = max(found, key=lambda f: _RANK[f['state']])
    return {**worst, 'pcIds': [i for f in found for i in f['pcIds']]}


def _evaluate_pc(pc_id, now_ms):
    from collector import pc_security
    pc = storage.load_pc_agent(pc_id)
    if not pc:
        return None
    out = {'name': pc.get('hostname') or pc_id, 'pcIds': [pc_id]}
    row = storage.load_pc_security(pc_id)
    if not row:
        return {**out, 'state': 'unknown', 'reasons': ['보안 점검 결과가 아직 없습니다 (에이전트를 새 버전으로 업데이트해주세요)']}
    if now_ms - row['ts'] > POSTURE_MAX_AGE_MS:
        return {**out, 'state': 'unknown', 'reasons': ['보안 점검 결과가 하루 넘게 갱신되지 않았습니다']}
    try:
        posture = json.loads(row['posture'] or '{}')
    except ValueError:
        posture = {}
    result = pc_security.assess(posture, collected_at=row['ts'], now_ms=now_ms)
    state = result['status']
    return {**out, 'state': state, 'reasons': [f['title'] for f in result['findings'] if f['level'] in ('crit', 'warn')]
            or ([] if state == 'good' else ['보안 상태를 읽지 못했습니다'])}


def is_trusted(ev, s):
    if ev['state'] in ('server', 'good'):
        return True
    if ev['state'] == 'unknown':
        return s['unknown'] == 'allow'
    return ev['state'] == 'warn' and s['level'] == 'crit'


def explain(ev):
    why = ', '.join(ev['reasons'][:4])
    if ev['state'] == 'unknown':
        who = f"이 PC({ev['name']})" if ev['name'] else '이 PC'
        return f'{who}의 보안 상태를 확인할 수 없습니다: {why}'
    return f"이 PC({ev['name']})는 보안 점검 결과가 \"{LABELS[ev['state']]}\"입니다: {why}"


def request_recheck(ev):
    from collector import pc_agents
    for pc_id in ev['pcIds']:
        if not pc_agents.check_pending(pc_id):
            pc_agents.request_check(pc_id)
