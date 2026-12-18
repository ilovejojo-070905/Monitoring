"""PC 그룹 -- 부서·위치별로 PC를 묶는다 (500대 규모 운영, 2026-12-18).

배정 방식:
- 자동: 그룹마다 IP 대역(CIDR)과 PC 이름 패턴(* ? 와일드카드, 대소문자 무시)을 정해 두면
  PC의 현재 IP/이름으로 맞는 그룹에 들어간다. 여러 그룹이 맞으면 목록 순서(sort, 이름)가 앞인 쪽.
  IP가 바뀌면(층 이동 등) 다음 보고부터 자동으로 따라간다.
- 직접: PC별로 그룹을 정하면(pc_agents.group_id > 0) 자동 규칙보다 우선. 0은 직접 "그룹 없음".

그룹마다 알림 받을 이메일을 정할 수 있다 -- 그 그룹 PC의 장애(보안 위반 등)는 전체 알림 채널과
함께 그룹 담당자 메일로도 나가고, 메시지 앞에 [그룹 이름]이 붙는다 (storage.add_incident).
"""
import fnmatch
import ipaddress
import re
import threading

import storage

MAX_GROUPS = 200
MAX_RULES = 50
_EMAIL_RE = re.compile(r'^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$')
_PATTERN_RE = re.compile(r'^[A-Za-z0-9._\-*?\[\]!]{1,64}$')

_LOCK = threading.Lock()
_CACHE = None   # [{id, name, nets, patterns, ...}] -- 그룹이 바뀔 때만 다시 읽는다


def _split(text):
    if isinstance(text, list):
        items = text
    else:
        items = re.split(r'[\s,;]+', str(text or ''))
    out = []
    for it in items:
        it = str(it).strip()
        if it and it not in out:
            out.append(it)
    return out


def normalize(data):
    """화면 입력 -> 저장할 값. 잘못된 값이면 ValueError(한국어 메시지)."""
    name = str((data or {}).get('name') or '').strip()
    if not name or len(name) > 40:
        raise ValueError('그룹 이름은 1~40자로 입력해주세요')
    cidrs = []
    for c in _split(data.get('cidrs')):
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError:
            raise ValueError(f'IP 대역 형식이 올바르지 않습니다: {c} (예: 192.168.10.0/24)')
        if str(net) not in cidrs:
            cidrs.append(str(net))
    patterns = []
    for p in _split(data.get('hostPatterns')):
        if not _PATTERN_RE.match(p):
            raise ValueError(f'PC 이름 패턴이 올바르지 않습니다: {p} (예: SALES-*, *-3F-??)')
        if p.lower() not in [x.lower() for x in patterns]:
            patterns.append(p)
    if len(cidrs) + len(patterns) > MAX_RULES:
        raise ValueError(f'IP 대역과 이름 패턴은 합쳐서 {MAX_RULES}개까지입니다')
    emails = []
    for e in _split(data.get('alertEmails')):
        if not _EMAIL_RE.match(e):
            raise ValueError(f'이메일 주소가 올바르지 않습니다: {e}')
        if e.lower() not in [x.lower() for x in emails]:
            emails.append(e)
    if len(emails) > 20:
        raise ValueError('알림 이메일은 20개까지입니다')
    sev = data.get('alertMinSeverity') or 'warn'
    if sev not in ('warn', 'crit'):
        raise ValueError('알림 기준은 warn 또는 crit')
    try:
        sort = int(data.get('sort') or 0)
    except (TypeError, ValueError):
        sort = 0
    tray = data.get('tray')
    tray = None if tray in (None, '', 'inherit') else (1 if tray in (True, 1, '1', 'on', 'true') else 0)
    return {'tray': tray, 'name': name, 'cidrs': '\n'.join(cidrs), 'host_patterns': '\n'.join(patterns),
            'alert_emails': '\n'.join(emails), 'alert_min_severity': sev,
            'note': str(data.get('note') or '').strip()[:200], 'sort': max(-1000, min(1000, sort))}


def invalidate():
    global _CACHE
    with _LOCK:
        _CACHE = None


def _compiled():
    global _CACHE
    with _LOCK:
        if _CACHE is not None:
            return _CACHE
    groups = []
    for g in storage.pc_group_list():
        nets = []
        for c in _split(g.get('cidrs')):
            try:
                nets.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                pass
        groups.append({'id': g['id'], 'name': g['name'], 'nets': nets,
                       'patterns': [p.lower() for p in _split(g.get('host_patterns'))],
                       'emails': _split(g.get('alert_emails')), 'minSeverity': g.get('alert_min_severity') or 'warn',
                       'tray': g.get('tray'), 'row': g})
    with _LOCK:
        _CACHE = groups
    return groups


def public(g):
    row = g['row']
    return {'id': g['id'], 'name': g['name'], 'cidrs': _split(row.get('cidrs')), 'hostPatterns': _split(row.get('host_patterns')),
            'alertEmails': g['emails'], 'alertMinSeverity': g['minSeverity'], 'note': row.get('note') or '',
            'sort': row.get('sort') or 0, 'tray': None if g.get('tray') is None else bool(g['tray'])}


def match_rules(groups, ip, hostname):
    """자동 규칙으로 맞는 첫 그룹 (없으면 None)."""
    addr = None
    if ip:
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            addr = None
    host = (hostname or '').lower()
    for g in groups:
        if addr is not None and any(addr.version == n.version and addr in n for n in g['nets']):
            return g
        if host and any(fnmatch.fnmatchcase(host, p) for p in g['patterns']):
            return g
    return None


def resolve(group_id, ip, hostname, groups=None):
    """-> (그룹 또는 None, 직접 지정 여부)."""
    groups = _compiled() if groups is None else groups
    if group_id is not None:
        if group_id == 0:
            return None, True
        for g in groups:
            if g['id'] == group_id:
                return g, True
        # 지워진 그룹을 가리키면 자동 배정으로 본다
    return match_rules(groups, ip, hostname), False


def annotate(items):
    """PC 목록 항목(id, ip, hostname)에 group/groupId/groupManual을 붙인다 (제자리 수정)."""
    groups = _compiled()
    gid = {r['id']: r.get('group_id') for r in storage.list_pc_agents()}
    for it in items:
        g, manual = resolve(gid.get(it.get('id')), it.get('ip'), it.get('hostname'), groups)
        it['groupId'] = g['id'] if g else None
        it['group'] = g['name'] if g else None
        it['groupManual'] = manual
    return items


def for_device_id(device_id):
    """'pc:<id>' 장애의 그룹 -> {'name','emails','minSeverity'} 또는 None."""
    if not device_id or not str(device_id).startswith('pc:'):
        return None
    groups = _compiled()
    if not groups:
        return None
    row = storage.load_pc_agent(str(device_id)[3:])
    if not row:
        return None
    ip, hostname = row.get('ip'), row.get('hostname')
    try:
        from collector import pc_agents
        rep, _ts, live_ip = pc_agents.latest(row)
        ip = live_ip or ip
        hostname = (rep or {}).get('hostname') or hostname
    except Exception:
        pass
    g, _manual = resolve(row.get('group_id'), ip, hostname, groups)
    return {'name': g['name'], 'emails': g['emails'], 'minSeverity': g['minSeverity']} if g else None


TRAY_SETTING = 'pc_tray_default'


def tray_default():
    """PC 상태 아이콘 기본값 (그룹이 "기본 따름"이거나 그룹 없는 PC). 처음에는 꺼짐."""
    return storage.get_setting(TRAY_SETTING) == '1'


def set_tray_default(enabled):
    storage.set_setting(TRAY_SETTING, '1' if enabled else '0')


def tray_for(group_id, ip, hostname, groups=None):
    """이 PC에 상태 아이콘을 띄울지: 그룹 설정(켬/끔)이 있으면 그것, 아니면 기본값."""
    g, _manual = resolve(group_id, ip, hostname, groups)
    if g and g.get('tray') is not None:
        return bool(g['tray'])
    return tray_default()


def overview(pc_items):
    """그룹 관리 화면용: 그룹 목록 + 그룹별 PC 수/켜진 수 (pc_items는 annotate된 PC 목록)."""
    groups = _compiled()
    stats = {g['id']: {'total': 0, 'online': 0, 'auto': 0, 'manual': 0} for g in groups}
    none = {'total': 0, 'online': 0}
    for it in pc_items:
        st = stats.get(it.get('groupId')) if it.get('groupId') else None
        tgt = st if st is not None else none
        tgt['total'] += 1
        tgt['online'] += 1 if it.get('online') else 0
        if st is not None:
            st['manual' if it.get('groupManual') else 'auto'] += 1
    return {'groups': [dict(public(g), **stats[g['id']]) for g in groups], 'ungrouped': none, 'trayDefault': tray_default()}


def preview(data, pc_items):
    """저장 전에 이 규칙이면 어떤 PC가 들어오는지 (직접 지정된 PC는 제외)."""
    norm = normalize(dict(data or {}, name=(data or {}).get('name') or '미리보기'))
    nets = [ipaddress.ip_network(c) for c in _split(norm['cidrs'])]
    tmp = [{'id': -1, 'name': norm['name'], 'nets': nets, 'patterns': [p.lower() for p in _split(norm['host_patterns'])]}]
    hits = [it for it in pc_items if not it.get('groupManual') and match_rules(tmp, it.get('ip'), it.get('hostname'))]
    return {'count': len(hits), 'sample': [it.get('hostname') for it in hits[:10]]}
