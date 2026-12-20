"""네트워크 보안 (제로 트러스트 C/D/E, 2026-12-18).

D. 미등록 기기 탐지 -- 스위치 MAC 표(5분마다 SNMP로 수집)에 처음 보이는 기기를 기록하고,
   허용 목록에 없으면 이벤트/장애(SECURITY)로 알린다. 처음 켠 뒤 학습 기간(기본 24시간)
   동안 보인 기기는 "기존 기기"로 자동 허용해 알림 폭탄을 막는다. PC 에이전트가 설치된 PC,
   등록된 네트워크 장비, InfraSight 서버 자신은 자동 허용.
C. 격리 -- 기기가 꽂힌 스위치 포트를 찾아(PC 찾기와 같은 방법) 그 포트를 끈다(shutdown).
   다른 기기도 같이 끊기는 포트(업링크, 허브/무선AP/비관리 스위치 아래)나 InfraSight
   서버·등록 장비가 연결된 포트는 거부한다. 해제하면 포트를 다시 켠다. 실제 포트 제어는
   장비 화면의 포트 차단과 같은 SSH/Telnet 경로(device_control)라 장비에 SSH 계정이 있어야 한다.
E. SNMP 보안 점검 -- 등록 장비가 평문 SNMP(v1/v2c, 기본 community)나 약한 SNMPv3
   설정을 쓰는지 판정하고, 벤더별 SNMPv3 설정 예시를 보여준다.
"""
import json
import threading
import time

import storage
from collector import state

SOURCE = 'InfraSight 보안'
CATEGORY = 'SECURITY'
EVT_UNKNOWN = 'NAC_UNKNOWN'
EVT_QUARANTINE = 'QUARANTINE'
SETTING_KEY = 'nac_settings'
DEFAULTS = {'enabled': True, 'alert': True, 'learnHours': 24, 'learnUntil': None}
MAX_ALERTS_PER_CYCLE = 5

_LOCK = threading.Lock()


# ---------------------------------------------------------------- 설정
def get_settings():
    try:
        saved = json.loads(storage.get_setting(SETTING_KEY) or '{}')
    except Exception:
        saved = {}
    s = dict(DEFAULTS)
    if isinstance(saved, dict):
        s.update({k: v for k, v in saved.items() if k in DEFAULTS})
    return s


def set_settings(s):
    storage.set_setting(SETTING_KEY, json.dumps(s))


def normalize_settings(body, current):
    if not isinstance(body, dict):
        raise ValueError('설정 형식이 올바르지 않습니다')
    s = dict(current)
    if 'enabled' in body:
        s['enabled'] = bool(body['enabled'])
    if 'alert' in body:
        s['alert'] = bool(body['alert'])
    if 'learnHours' in body:
        try:
            h = int(body['learnHours'])
        except (TypeError, ValueError):
            raise ValueError('학습 기간은 숫자(시간)로 입력해주세요')
        if not 0 <= h <= 24 * 30:
            raise ValueError('학습 기간은 0~720시간 사이여야 합니다')
        s['learnHours'] = h
    return s


def learning_state(now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    s = get_settings()
    until = s.get('learnUntil')
    return {'learning': bool(until) and now_ms < until, 'learnUntil': until, 'started': until is not None}


# ---------------------------------------------------------------- 공통
def _norm(mac):
    from collector.pc_locator import normalize_mac
    return normalize_mac(mac)


def _is_multicast(mac):
    try:
        return int(mac[:2], 16) & 1 == 1
    except ValueError:
        return True


def server_macs():
    out = set()
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == psutil.AF_LINK:
                    m = _norm(a.address)
                    if m and m != '00:00:00:00:00:00':
                        out.add(m)
    except Exception:
        pass
    return out


def _known_identities():
    """MAC -> 자동 허용 이유 (PC 에이전트 / 등록 장비 / 서버 자신)."""
    known = {}
    for pc in storage.list_pc_agents():
        m = _norm(pc.get('mac'))
        if m:
            known[m] = f"PC 에이전트: {pc.get('hostname') or pc['id']}"
    dev_ips = {d['ip']: d['name'] for d in storage.load_devices() if d.get('ip')}
    for mac, ip in storage.latest_ip_by_mac().items():
        if ip in dev_ips:
            known.setdefault(mac, f'등록 장비: {dev_ips[ip]}')
    for m in server_macs():
        known[m] = 'InfraSight 서버'
    return known


def _switch_name(device_id):
    ent = state.LIVE.get(device_id) or {}
    if ent.get('name'):
        return ent['name']
    d = storage.load_device(device_id) if device_id else None
    return d['name'] if d else (device_id or '-')


# ---------------------------------------------------------------- D. 미등록 기기
def observe(device_id, entries, now_ms=None):
    """snmp_collector가 이 스위치의 MAC 표를 저장한 직후 부른다. 새로 미등록으로 잡힌 MAC 목록을 돌려준다."""
    try:
        return _observe(device_id, entries, now_ms)
    except Exception as e:
        try:
            from applog import app_logger
            app_logger.warning('미등록 기기 탐지 처리 실패: %s: %s', type(e).__name__, e)
        except Exception:
            pass
        return []


def _observe(device_id, entries, now_ms=None):
    s = get_settings()
    if not s['enabled'] or not entries:
        return []
    now_ms = now_ms or int(time.time() * 1000)
    with _LOCK:
        if s.get('learnUntil') is None:
            s['learnUntil'] = now_ms + int(s['learnHours']) * 3600 * 1000
            set_settings(s)
        learning = now_ms < s['learnUntil']
        port_count = {}
        clean = []
        for e in entries:
            mac = _norm(e.get('mac'))
            if not mac or _is_multicast(mac):
                continue
            key = str(e.get('ifIndex'))
            port_count[key] = port_count.get(key, 0) + 1
            clean.append((mac, e))
        existing = storage.nac_load_all()
        known = None
        rows, fresh = [], []
        for mac, e in clean:
            loc = {'device_id': device_id, 'if_index': e.get('ifIndex'), 'if_name': e.get('ifName'),
                   'vlan_id': e.get('vlanId'), 'port_mac_count': port_count[str(e.get('ifIndex'))]}
            cur = existing.get(mac)
            if cur is None:
                if known is None:
                    known = _known_identities()
                if mac in known:
                    status, note, by = 'approved', known[mac], 'auto'
                elif learning:
                    status, note, by = 'approved', '초기 학습 기간에 발견', 'auto'
                else:
                    status, note, by = 'new', None, None
                rows.append(dict(loc, mac=mac, status=status, note=note, decided_by=by, new=True))
                existing[mac] = dict(loc, mac=mac, status=status)
                if status == 'new':
                    fresh.append(dict(loc, mac=mac))
            else:
                same = cur.get('device_id') == device_id and str(cur.get('if_index')) == str(e.get('ifIndex'))
                better = (cur.get('port_mac_count') or 10 ** 6) > loc['port_mac_count']
                rows.append(dict(loc, mac=mac, move=same or better))
        storage.nac_observe(rows, now_ms)
    if fresh and s['alert']:
        _alert_new(fresh)
    return [f['mac'] for f in fresh]


def _alert_new(fresh):
    ips = storage.latest_ip_by_mac()
    if len(fresh) > MAX_ALERTS_PER_CYCLE:
        sw = _switch_name(fresh[0]['device_id'])
        storage.add_incident('warn', SOURCE, CATEGORY,
                             f'[보안] 미등록 기기 {len(fresh)}대가 새로 연결됐습니다 ({sw} 등) -- 네트워크 보안 화면에서 확인하세요')
        return
    for f in fresh:
        ip = ips.get(f['mac'])
        storage.add_incident('warn', SOURCE, CATEGORY,
                             f"[보안] 미등록 기기 연결: {f['mac']}{f' ({ip})' if ip else ''} -- "
                             f"{_switch_name(f['device_id'])} {f.get('if_name') or f.get('if_index') or '-'}"
                             f"{' VLAN ' + str(f['vlan_id']) if f.get('vlan_id') else ''}",
                             device_id='mac:' + f['mac'], event_type=EVT_UNKNOWN)


def _close_unknown_incident(mac, why):
    if storage.has_open_incident('mac:' + mac, EVT_UNKNOWN):
        storage.add_incident('info', SOURCE, CATEGORY, f'[보안] {mac} {why}', device_id='mac:' + mac,
                             event_type=EVT_UNKNOWN, _no_alert=True)


def approve(mac, by, note=None):
    mac = _norm(mac)
    if not mac:
        raise ValueError('MAC 주소 형식이 올바르지 않습니다')
    row = storage.nac_get(mac)
    if not row:
        raise LookupError('목록에 없는 기기입니다')
    if row['status'] == 'quarantined':
        raise ValueError('격리 중인 기기입니다. 먼저 격리를 해제해주세요')
    storage.nac_set_status(mac, 'approved', by, (note or '').strip()[:200] or row.get('note'))
    _close_unknown_incident(mac, '허용됨')
    return mac


def approve_all_new(by):
    macs = storage.nac_approve_all_new(by, '일괄 허용')
    for m in macs:
        _close_unknown_incident(m, '허용됨 (일괄)')
    return macs


def forget(mac):
    mac = _norm(mac)
    if not mac:
        raise ValueError('MAC 주소 형식이 올바르지 않습니다')
    if storage.quarantine_active_for(mac=mac):
        raise ValueError('격리 중인 기기는 지울 수 없습니다. 먼저 격리를 해제해주세요')
    ok = storage.nac_delete(mac)
    if ok:
        _close_unknown_incident(mac, '목록에서 삭제됨')
    return ok


def restart_learning(now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    s = get_settings()
    s['learnUntil'] = now_ms + int(s['learnHours']) * 3600 * 1000
    set_settings(s)
    return s


def list_devices():
    rows = list(storage.nac_load_all().values())
    ips = storage.latest_ip_by_mac()
    pcs = {}
    for pc in storage.list_pc_agents():
        m = _norm(pc.get('mac'))
        if m:
            pcs[m] = pc
    active_q = {q['mac']: q for q in storage.quarantine_list(500) if q['status'] == 'active'}
    names = {}
    items = []
    counts = {'new': 0, 'approved': 0, 'quarantined': 0}
    for r in rows:
        did = r.get('device_id')
        if did not in names:
            names[did] = _switch_name(did) if did else '-'
        pc = pcs.get(r['mac'])
        status = 'quarantined' if r['mac'] in active_q else r['status']
        counts[status] = counts.get(status, 0) + 1
        items.append({'mac': r['mac'], 'status': status, 'ip': ips.get(r['mac']),
                      'pcName': pc.get('hostname') if pc else None, 'pcId': pc['id'] if pc else None,
                      'switchId': did, 'switchName': names[did], 'ifName': r.get('if_name') or r.get('if_index'),
                      'vlan': r.get('vlan_id'), 'portMacCount': r.get('port_mac_count'),
                      'firstSeen': r.get('first_seen'), 'lastSeen': r.get('last_seen'), 'note': r.get('note'),
                      'decidedBy': r.get('decided_by'), 'decidedAt': r.get('decided_at'),
                      'quarantineId': active_q[r['mac']]['id'] if r['mac'] in active_q else None})
    rank = {'quarantined': 0, 'new': 1, 'approved': 2}
    items.sort(key=lambda x: (rank.get(x['status'], 3), -(x['lastSeen'] or 0)))
    s = get_settings()
    return {'counts': counts, 'devices': items, 'settings': s, **learning_state()}


# ---------------------------------------------------------------- C. 격리
class QuarantineError(Exception):
    pass


def _is_wireless(report):
    """PC 에이전트 보고가 무선으로 연결됐다고 하는지. 무선 상세(wifi)는 못 읽을 때가 있어 어댑터 이름도 본다."""
    net = (report or {}).get('net') or {}
    name = str(net.get('adapter') or '').lower()
    return bool(net.get('wifi')) or any(w in name for w in ('wi-fi', 'wifi', 'wlan', 'wireless', '무선'))


def quarantine_plan(target_mac, requester_ip=None):
    """격리하면 어느 스위치의 어느 포트가 꺼지는지, 같이 끊기는 기기는 없는지 미리 계산한다.
    requester_ip: 격리를 누른 관리자의 위치 -- 자기 PC를 끊어 스스로 해제할 수 없게 되는 것을 막는다."""
    from collector import pc_locator
    mac = _norm(target_mac)
    if not mac:
        raise QuarantineError('MAC 주소 형식이 올바르지 않습니다')
    if storage.quarantine_active_for(mac=mac):
        raise QuarantineError('이미 격리 중인 기기입니다')
    if mac in server_macs():
        raise QuarantineError('InfraSight 서버 자신은 격리할 수 없습니다')
    from collector import pc_agents
    pc = pc_agents.find_pc(mac=mac)
    if pc:
        report, _, pc_ip = pc_agents.latest(pc)
        if requester_ip and (pc_ip == requester_ip or pc['id'] in pc_agents.pcs_at(requester_ip)):
            raise QuarantineError('지금 이 화면을 쓰고 있는 PC입니다. 격리하면 해제할 수 없게 되므로 다른 PC나 서버 PC에서 해주세요')
        if _is_wireless(report):
            raise QuarantineError('무선(Wi-Fi)으로 연결된 PC입니다. 스위치 포트를 끄면 무선AP가 꺼져 다른 사용자도 모두 끊기므로 포트로는 격리할 수 없습니다. '
                                  '사용자에게 연락하거나 무선AP에서 이 기기를 차단해주세요')
    res = pc_locator.locate(mac, do_ping=False)
    access, sw = res.get('access'), res.get('switch')
    if not access or not sw:
        raise QuarantineError('이 기기가 연결된 스위치 포트를 찾지 못했습니다. 스위치 MAC 표(SNMP 수집)에 이 기기가 보여야 격리할 수 있습니다')
    if_name = access.get('ifName')
    if not access.get('known') or not if_name:
        raise QuarantineError('포트 이름을 확인하지 못해 격리할 수 없습니다 (스위치 인터페이스 정보가 아직 수집되지 않음)')
    if res.get('behindUnmanaged'):
        raise QuarantineError(f"이 기기는 {sw['name']} {if_name} 포트에 다른 기기 {access.get('portMacCount') or '여러'}대와 함께 "
                              '(업링크·허브·무선AP·비관리 스위치 아래) 연결돼 있어, 포트를 끄면 다른 기기도 모두 끊깁니다. 격리할 수 없습니다')
    others = [m['mac'] for m in res.get('otherMacsOnPort') or []]
    srv = server_macs()
    if any(m in srv for m in others):
        raise QuarantineError('이 포트에는 InfraSight 서버도 연결돼 있어 끌 수 없습니다')
    dev_ips = {d['ip'] for d in storage.load_devices() if d.get('ip')}
    ips = storage.latest_ip_by_mac()
    if ips.get(mac) in dev_ips:
        raise QuarantineError('등록된 네트워크 장비는 격리할 수 없습니다')
    if any(ips.get(m) in dev_ips for m in others):
        raise QuarantineError('이 포트에 등록된 네트워크 장비도 연결돼 있어 끌 수 없습니다')
    if storage.quarantine_active_for(device_id=sw['id'], if_name=if_name):
        raise QuarantineError('이 포트는 이미 다른 격리로 꺼져 있습니다')
    return {'mac': mac, 'ip': res.get('ip'), 'hostname': (pc or {}).get('hostname') or res.get('hostname'),
            'deviceId': sw['id'], 'deviceName': sw['name'], 'ifIndex': access.get('ifIndex'), 'ifName': if_name,
            'vlan': access.get('vlan'), 'otherMacs': others}


def record_quarantine(plan, reason, by):
    label = plan.get('hostname') or plan.get('ip') or plan['mac']
    qid = storage.quarantine_add(plan['mac'], label, plan['deviceId'], plan.get('ifIndex'), plan['ifName'], reason, by)
    if storage.nac_get(plan['mac']):
        storage.nac_set_status(plan['mac'], 'quarantined', by)
    else:
        storage.nac_observe([{'mac': plan['mac'], 'status': 'quarantined', 'device_id': plan['deviceId'],
                              'if_index': plan.get('ifIndex'), 'if_name': plan['ifName'], 'vlan_id': plan.get('vlan'),
                              'decided_by': by, 'new': True}], int(time.time() * 1000))
    _close_unknown_incident(plan['mac'], '격리됨')
    storage.add_incident('warn', SOURCE, CATEGORY,
                         f"[보안] {label}({plan['mac']}) 격리 -- {plan['deviceName']} {plan['ifName']} 포트 차단"
                         f"{' / 사유: ' + reason if reason else ''} ({by})",
                         device_id='mac:' + plan['mac'], event_type=EVT_QUARANTINE)
    return qid


def record_release(q, by, approve_after=False):
    storage.quarantine_release(q['id'], by)
    storage.nac_set_status(q['mac'], 'approved' if approve_after else 'new', by)
    storage.add_incident('info', SOURCE, CATEGORY,
                         f"[보안] {q.get('label') or q['mac']}({q['mac']}) 격리 해제 -- {_switch_name(q['device_id'])} "
                         f"{q['if_name']} 포트 다시 켬 ({by})",
                         device_id='mac:' + q['mac'], event_type=EVT_QUARANTINE)


def quarantine_list():
    items = []
    for q in storage.quarantine_list(100):
        items.append({'id': q['id'], 'mac': q['mac'], 'label': q.get('label'), 'deviceId': q['device_id'],
                      'deviceName': _switch_name(q['device_id']), 'ifName': q['if_name'], 'reason': q.get('reason'),
                      'status': q['status'], 'createdBy': q.get('created_by'), 'createdAt': q.get('created_at'),
                      'releasedBy': q.get('released_by'), 'releasedAt': q.get('released_at')})
    return items


# ---------------------------------------------------------------- E. SNMP 보안
DEFAULT_COMMUNITIES = {'public', 'private', 'community', 'snmp', 'admin', 'manager', 'cisco', 'hp', 'aruba', ''}
WEAK_AUTH = {'MD5'}
WEAK_PRIV = {'DES'}

V3_EXAMPLES = {
    'cisco': ('Cisco IOS / IOS-XE', [
        'snmp-server view INFRASIGHT iso included',
        'snmp-server group INFRASIGHT v3 priv read INFRASIGHT',
        'snmp-server user infrasight INFRASIGHT v3 auth sha <인증비밀번호> priv aes 128 <암호화비밀번호>',
        '! v3 동작 확인 후 평문 community 제거: no snmp-server community <기존community>',
    ]),
    'cisco-nxos': ('Cisco NX-OS', [
        'snmp-server user infrasight network-operator auth sha <인증비밀번호> priv aes-128 <암호화비밀번호>',
        '! v3 동작 확인 후: no snmp-server community <기존community>',
    ]),
    'hp': ('HP/Aruba ProCurve (2530 등 AOS-S)', [
        'snmpv3 enable',
        'snmpv3 user infrasight auth sha <인증비밀번호> priv aes <암호화비밀번호>',
        'snmpv3 group operatorauth user infrasight sec-model ver3',
        '; v3 동작 확인 후 평문 차단: snmpv3 only',
    ]),
    'aruba-cx': ('Aruba CX (AOS-CX)', [
        'snmpv3 user infrasight auth sha auth-pass plaintext <인증비밀번호> priv aes priv-pass plaintext <암호화비밀번호>',
        '! 관리 VRF를 쓰면: snmp-server vrf mgmt',
        '! v3 동작 확인 후: no snmp-server community <기존community>',
    ]),
    'juniper': ('Juniper Junos', [
        'set snmp v3 usm local-engine user infrasight authentication-sha authentication-password <인증비밀번호>',
        'set snmp v3 usm local-engine user infrasight privacy-aes128 privacy-password <암호화비밀번호>',
        'set snmp v3 vacm security-to-group security-model usm security-name infrasight group INFRASIGHT',
        'set snmp v3 vacm access group INFRASIGHT default-context-prefix security-model usm security-level privacy read-view ALL',
        'set snmp view ALL oid .1 include',
        'commit',
    ]),
    'hp-comware': ('HPE Comware', [
        'snmp-agent sys-info version v3',
        'snmp-agent group v3 INFRASIGHT privacy',
        'snmp-agent usm-user v3 infrasight INFRASIGHT simple authentication-mode sha <인증비밀번호> privacy-mode aes128 <암호화비밀번호>',
    ]),
    'ruckus-icx': ('Ruckus ICX', [
        'snmp-server group INFRASIGHT v3 priv read all',
        'snmp-server user infrasight INFRASIGHT v3 auth sha <인증비밀번호> priv aes <암호화비밀번호>',
    ]),
}


def snmp_assess(version, community, auth_proto, priv_proto):
    findings = []
    if version in ('v1', 'v2c'):
        if (community or '').strip().lower() in DEFAULT_COMMUNITIES:
            findings.append({'level': 'crit', 'title': '기본/추측하기 쉬운 community 사용',
                             'detail': '누구나 장비 정보를 읽을 수 있습니다 -- SNMPv3로 바꾸거나 최소한 community를 바꾸세요'})
        findings.append({'level': 'warn', 'title': f'평문 SNMP ({version})',
                         'detail': 'community와 수집 데이터가 암호화 없이 오갑니다 -- SNMPv3(인증+암호화) 권장'})
        level = 'noAuthNoPriv'
    else:
        if not auth_proto:
            level = 'noAuthNoPriv'
            findings.append({'level': 'warn', 'title': 'SNMPv3 인증 없음 (noAuthNoPriv)', 'detail': '인증+암호화(authPriv)로 바꾸세요'})
        elif not priv_proto:
            level = 'authNoPriv'
            findings.append({'level': 'warn', 'title': 'SNMPv3 암호화 없음 (authNoPriv)', 'detail': '수집 데이터가 암호화되지 않습니다 -- authPriv 권장'})
        else:
            level = 'authPriv'
        if auth_proto in WEAK_AUTH:
            findings.append({'level': 'info', 'title': 'MD5 인증 (약한 알고리즘)', 'detail': '장비가 지원하면 SHA 이상으로'})
        if priv_proto in WEAK_PRIV:
            findings.append({'level': 'warn', 'title': 'DES 암호화 (약한 알고리즘)', 'detail': '장비가 지원하면 AES로'})
    status = 'crit' if any(f['level'] == 'crit' for f in findings) else \
        'warn' if any(f['level'] == 'warn' for f in findings) else 'good'
    return status, level, findings


def snmp_overview():
    from collector import snmp_profiles
    items = []
    counts = {'good': 0, 'warn': 0, 'crit': 0, 'total': 0}
    for d in storage.load_devices():
        if d.get('mode') != 'snmp':
            continue
        f = d.get('fields') or {}
        version = f.get('snmpVersion') or 'v2c'
        community = (storage.get_credential(d['id'], 'snmp_community') or f.get('community') or 'public') if version != 'v3' else None
        auth = storage.get_credential(d['id'], 'snmpv3_auth_protocol') if version == 'v3' else None
        priv = storage.get_credential(d['id'], 'snmpv3_priv_protocol') if version == 'v3' else None
        status, level, findings = snmp_assess(version, community, auth, priv)
        ent = state.LIVE.get(d['id']) or {}
        try:
            profile = snmp_profiles.resolve_profile_name(d.get('vendor_profile'), ent.get('sysDescr'))
        except Exception:
            profile = 'generic'
        counts[status] += 1
        counts['total'] += 1
        items.append({'id': d['id'], 'name': d['name'], 'ip': d.get('ip'), 'version': version, 'secLevel': level,
                      'authProtocol': auth, 'privProtocol': priv, 'status': status, 'findings': findings,
                      'reachable': ent.get('reachable'), 'profile': profile})
    rank = {'crit': 0, 'warn': 1, 'good': 2}
    items.sort(key=lambda x: (rank[x['status']], (x['name'] or '').lower()))
    examples = {k: {'title': v[0], 'lines': v[1]} for k, v in V3_EXAMPLES.items()}
    return {'counts': counts, 'devices': items, 'examples': examples}
