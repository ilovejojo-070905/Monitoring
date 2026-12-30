"""네트워크 장비 설정 보안 점검 (제로 트러스트, 2026-12-30).

"설정 자동 백업"이 이미 받아 둔 설정(running-config)을 읽어 위험한 설정을 찾는다. 장비에 접속하거나 장비를 바꾸지 않는다.
- 결과에는 정해진 문구만 넣는다. 설정에 들어 있는 비밀번호/community/계정 이름은 절대 결과에 넣지 않는다.
- 설정에 드러나지 않는 기본값은 확실한 것만 판정한다(ArubaOS-Switch는 no telnet-server가 없으면 Telnet이 켜진 상태).
"""
import re
import time

import storage
from collector import device_control, netsec, snmp_profiles, state

DAY_MS = 86400000
STALE_DAYS = 7
KIND_LABEL = {'cisco': 'Cisco IOS', 'cisco-nxos': 'Cisco NX-OS', 'hp': 'ArubaOS-Switch', 'aruba-cx': 'Aruba CX',
              'hp-comware': 'HPE Comware', 'juniper': 'Juniper Junos', 'ruckus-icx': 'Ruckus ICX'}
_CACHE = {}

FIX = {
    'cisco': {
        'telnet': ['ip domain-name <도메인>', 'crypto key generate rsa modulus 2048', 'ip ssh version 2', '! SSH로 접속되는지 확인한 뒤',
                   'line vty 0 15', ' transport input ssh'],
        'snmprw': ['no snmp-server community <기존 community>', 'snmp-server community <새 community> RO'],
        'acl': ['access-list 10 permit <InfraSight 서버 IP>', 'access-list 10 permit <관리 PC IP>', 'line vty 0 15', ' access-class 10 in'],
        'web': ['no ip http server'], 'plainpw': ['service password-encryption', 'enable secret <새 비밀번호>', 'no enable password'],
        'noauth': ['line vty 0 15', ' login local'], 'idle': ['line vty 0 15', ' exec-timeout 10 0'],
        'ntp': ['ntp server <시각 서버 IP>'], 'syslog': ['logging host <InfraSight 서버 IP>']},
    'cisco-nxos': {
        'telnet': ['feature ssh', '! SSH로 접속되는지 확인한 뒤', 'no feature telnet'],
        'snmprw': ['no snmp-server community <기존 community>', 'snmp-server community <새 community> group network-operator'],
        'acl': ['ip access-list MGMT', ' permit tcp <InfraSight 서버 IP>/32 any', ' permit tcp <관리 PC IP>/32 any', 'line vty', ' access-class MGMT in'],
        'ntp': ['ntp server <시각 서버 IP>'], 'syslog': ['logging server <InfraSight 서버 IP>']},
    'hp': {
        'telnet': ['crypto key generate ssh rsa bits 2048', 'ip ssh', '; SSH로 접속되는지 확인한 뒤', 'no telnet-server'],
        'snmprw': ['no snmp-server community "<기존 community>"', 'snmp-server community "<새 community>" operator restricted'],
        'acl': ['ip authorized-managers <InfraSight 서버 IP> 255.255.255.255 access manager',
                'ip authorized-managers <관리 PC IP> 255.255.255.255 access manager'],
        'web': ['no web-management'], 'noauth': ['password manager'],
        'ntp': ['timesync sntp', 'sntp unicast', 'sntp server priority 1 <시각 서버 IP>'], 'syslog': ['logging <InfraSight 서버 IP>']},
    'aruba-cx': {
        'telnet': ['! SSH로 접속되는지 확인한 뒤', 'no telnet server vrf <VRF 이름>'],
        'snmprw': ['no snmp-server community <기존 community>', 'snmp-server community <새 community>'],
        'acl': ['access-list ip MGMT', ' 10 permit tcp <InfraSight 서버 IP> any eq 22', ' ! 다른 관리 통신도 빠짐없이 허용한 뒤 적용하세요',
                'apply access-list ip MGMT control-plane vrf <VRF 이름>'],
        'ntp': ['ntp server <시각 서버 IP>', 'ntp enable'], 'syslog': ['logging <InfraSight 서버 IP>']},
    'hp-comware': {
        'telnet': ['public-key local create rsa', 'ssh server enable', 'local-user <관리자 계정>', ' service-type ssh', 'quit',
                   '# SSH로 접속되는지 확인한 뒤', 'undo telnet server enable'],
        'snmprw': ['undo snmp-agent community <기존 쓰기 community>'],
        'acl': ['acl number 2000', ' rule permit source <InfraSight 서버 IP> 0', ' rule permit source <관리 PC IP> 0', 'quit',
                'user-interface vty 0 15', ' acl 2000 inbound'],
        'web': ['undo ip http enable'], 'plainpw': ['local-user <관리자 계정>', ' password cipher <새 비밀번호>'],
        'noauth': ['user-interface vty 0 15', ' authentication-mode scheme'], 'idle': ['user-interface vty 0 15', ' idle-timeout 10 0'],
        'ntp': ['ntp-service unicast-server <시각 서버 IP>'], 'syslog': ['info-center loghost <InfraSight 서버 IP>']},
    'juniper': {
        'telnet': ['set system services ssh', '# SSH로 접속되는지 확인한 뒤', 'delete system services telnet', 'commit'],
        'snmprw': ['set snmp community <community> authorization read-only', 'commit'],
        'web': ['delete system services web-management http', 'commit'], 'rootssh': ['set system services ssh root-login deny', 'commit'],
        'ntp': ['set system ntp server <시각 서버 IP>', 'commit'], 'syslog': ['set system syslog host <InfraSight 서버 IP> any notice', 'commit']},
    'ruckus-icx': {
        'telnet': ['crypto key generate rsa modulus 2048', '! SSH로 접속되는지 확인한 뒤', 'no telnet server'],
        'snmprw': ['no snmp-server community <기존 community> rw', 'snmp-server community <새 community> ro'],
        'acl': ['access-list 10 permit host <InfraSight 서버 IP>', 'access-list 10 permit host <관리 PC IP>', 'ssh access-group 10'],
        'web': ['no web-management http'], 'ntp': ['ntp', ' server <시각 서버 IP>'], 'syslog': ['logging host <InfraSight 서버 IP>']},
}
# 규칙: (수준, 문제일 때 제목, 설명, 문제가 없을 때 이름)
RULES = {
    'telnet': ('crit', 'Telnet 접속 허용', '관리자 아이디와 비밀번호가 암호화되지 않고 지나갑니다. 중간에서 엿보면 그대로 알 수 있습니다.', 'Telnet 꺼짐'),
    'telnet?': ('warn', 'Telnet 허용 여부가 설정에 없음', '원격 접속 방식(transport input)을 정하지 않아 장비 기본값을 따릅니다. 오래된 장비는 Telnet이 허용됩니다.', ''),
    'snmprw': ('crit', '쓰기 가능한 SNMP community', 'community를 아는 사람은 장비 설정을 바꿀 수 있습니다. InfraSight는 읽기만 하므로 쓰기 권한이 필요 없습니다.', 'SNMP는 읽기 전용'),
    'defcomm': ('crit', '추측하기 쉬운 SNMP community', 'public처럼 널리 알려진 값입니다. 바꾼 뒤 InfraSight의 장비 편집에서도 같은 값으로 바꿔야 수집이 계속됩니다.', 'SNMP community가 기본값이 아님'),
    'noauth': ('crit', '비밀번호 없이 접속 가능', '원격 접속이나 관리자 계정에 비밀번호가 설정돼 있지 않습니다.', '접속할 때 비밀번호 필요'),
    'acl': ('warn', '접속할 수 있는 위치를 제한하지 않음', '네트워크 안 어디서나 장비 로그인을 시도할 수 있습니다. 관리 PC와 InfraSight 서버만 허용하는 것이 안전합니다.', '접속 위치 제한됨'),
    'web': ('warn', '암호화되지 않은 웹 관리 화면(HTTP)', '웹으로 로그인하면 비밀번호가 암호화되지 않고 지나갑니다. 쓰지 않으면 끄세요.', 'HTTP 웹 관리 꺼짐'),
    'plainpw': ('warn', '설정에 비밀번호가 보호되지 않은 채 저장됨', '설정 파일이나 백업을 본 사람이 비밀번호를 알 수 있습니다.', '비밀번호가 암호화되어 저장됨'),
    'rootssh': ('warn', 'root 계정으로 원격 접속 허용', '누가 접속했는지 구분할 수 없습니다. 개인 계정으로만 접속하게 하세요.', 'root 원격 접속 막힘'),
    'idle': ('warn', '접속 자동 종료가 꺼져 있음', '자리를 비워도 관리자 접속이 계속 남아 있습니다.', '사용하지 않으면 접속 종료'),
    'ntp': ('warn', '시각 동기화(NTP) 설정 없음', '장비 시각이 틀리면 로그의 시간이 맞지 않아 사고가 났을 때 순서를 추적할 수 없습니다.', '시각 동기화 설정됨'),
    'syslog': ('warn', '로그를 외부로 보내지 않음', '접속 이력과 설정 변경 기록이 InfraSight에 남지 않습니다.', '로그를 외부로 전송'),
}


def detect_kind(text, profile=None):
    """설정 내용으로 장비 종류를 알아낸다(SNMP 응답이 없어도 되게). 모르면 등록된 프로필."""
    def has(p):
        return re.search(p, text, re.M)
    if has(r'^## Last commit:|^system \{|^set system '):
        return 'juniper'
    if has(r'^; \S+ Configuration Editor'):
        return 'hp'
    if has(r'^!Version ArubaOS-CX'):
        return 'aruba-cx'
    if has(r'^\s*sysname ') and has(r'^#|^\s*(snmp-agent|user-interface|line vty|info-center)'):
        return 'hp-comware'
    if has(r'^feature \S+|^boot nxos ') and has(r'^version '):
        return 'cisco-nxos'
    if profile in KIND_LABEL:
        return profile
    if has(r'^line vty ') and has(r'^version \d'):
        return 'cisco'
    return None


def _blocks(text, header):
    """'line vty 0 4'처럼 시작하는 줄과 그 아래 들여쓴 줄들 -> [본문, ...]"""
    out, cur, base = [], None, 0
    for line in text.splitlines():
        indent = len(line) - len(line.lstrip())
        if re.match(header, line.strip()):
            cur, base = [], indent
            out.append(cur)
        elif cur is not None and line.strip() and indent > base:
            cur.append(line.strip())
        elif line.strip():
            cur = None
    return ['\n'.join(b) for b in out]


def _communities(kind, text):
    pat = {'juniper': r'^\s*(?:set snmp )?community\s+("[^"]*"|[^\s{;]+)',
           'hp-comware': r'^\s*snmp-agent community (?:read|write) (?:simple )?(\S+)'}.get(kind, r'^\s*snmp-server community (?:\d )?("[^"]*"|\S+)')
    return {m.strip('"').lower() for m in re.findall(pat, text, re.M)}


def _check(kind, text):
    """-> {규칙: 문제인지}. 여기에 없는 규칙은 이 장비 종류에서 확인하지 않는 것."""
    def has(p):
        return bool(re.search(p, text, re.M | re.I))
    r = {'defcomm': bool(_communities(kind, text) & netsec.DEFAULT_COMMUNITIES)}
    if kind in ('cisco', 'cisco-nxos'):
        vty = _blocks(text, r'line vty\b')
        if vty:
            r['acl'] = any('access-class' not in b for b in vty)
            r['idle'] = any(re.search(r'^exec-timeout 0( 0)?$', b, re.M) for b in vty)
        r['ntp'] = not has(r'^\s*s?ntp (server|peer) ')
        if kind == 'cisco':
            modes = [re.search(r'^transport input (.+)$', b, re.M) for b in vty]
            r['telnet'] = any(m and re.search(r'\b(telnet|all)\b', m.group(1)) for m in modes)
            if not r['telnet'] and any(m is None for m in modes):
                r['telnet?'] = True
                del r['telnet']
            r['noauth'] = any(re.search(r'^no login$', b, re.M) for b in vty)
            r['snmprw'] = has(r'^snmp-server community .*\bRW\b')
            r['web'] = has(r'^ip http server')
            r['plainpw'] = has(r'^\s*(enable |username \S+ (.* )?)?password (?![5-9] )\S') or (has(r'^enable password ') and not has(r'^enable secret '))
            r['syslog'] = not has(r'^logging (host |server )?\d+\.\d+|^logging host ')
        else:
            r['telnet'] = has(r'^feature telnet')
            r['snmprw'] = has(r'^snmp-server community \S+ (group network-admin|rw)')
            r['syslog'] = not has(r'^logging server ')
    elif kind == 'hp':
        r.update(telnet=not has(r'^no telnet-server'), snmprw=has(r'^snmp-server community .*\bunrestricted'),
                 acl=not has(r'^ip authorized-managers '), web=not has(r'^no web-management( plaintext)?\s*$'), noauth=not has(r'^password manager|^aaa authentication '),
                 ntp=not has(r'^s?ntp (server|unicast)'), syslog=not has(r'^logging (host )?"?\d+\.\d+'))
    elif kind == 'hp-comware':
        vty = _blocks(text, r'(user-interface|line) vty\b')
        r.update(telnet=has(r'^\s*telnet server enable'), snmprw=has(r'^\s*snmp-agent community write '), web=has(r'^\s*ip http enable'),
                 plainpw=has(r'^\s*(set authentication )?password simple '), ntp=not has(r'^\s*(ntp-service|sntp) '), syslog=not has(r'^\s*info-center loghost '))
        if vty:
            r['acl'] = any(not re.search(r'^acl ', b, re.M) for b in vty) and not has(r'^\s*(ssh|telnet) server acl ')
            r['noauth'] = any(re.search(r'^authentication-mode none', b, re.M) for b in vty)
            r['idle'] = any(re.search(r'^idle-timeout 0( 0)?$', b, re.M) for b in vty)
    elif kind == 'juniper':
        r.update(telnet=has(r'^\s*telnet;|^\s*telnet \{|^set system services telnet'),
                 snmprw=has(r'^\s*community\s+\S+\s*\{[^}]*authorization read-write|^set snmp community .*authorization read-write'),
                 web=has(r'web-management\s*\{[^}]*?\bhttp\b\s*[;{]|^set system services web-management http(\s|$)'),
                 rootssh=has(r'root-login allow'), ntp=not has(r'^\s*ntp \{|^set system ntp '), syslog=not has(r'^\s*host \S+ \{|^set system syslog host '))
    elif kind == 'aruba-cx':
        r.update(telnet=has(r'^telnet server'), snmprw=has(r'^\s*access-level rw|^snmp-server community .*\brw\b'),
                 acl=not has(r'^apply access-list ip \S+ control-plane'), ntp=not has(r'^ntp server '), syslog=not has(r'^logging \S+'))
    elif kind == 'ruckus-icx':
        r.update(telnet=has(r'^telnet server( enable)?\s*$'), snmprw=has(r'^snmp-server community .*\brw\b'), web=has(r'^web-management http\s*$'),
                 acl=not has(r'^(ssh|telnet) (access-group|client)|^(all|ip ssh|ip telnet)[- ]client'), ntp=not has(r'^ntp\b|^sntp server'), syslog=not has(r'^logging host '))
    return r


def audit_text(text, profile=None):
    """설정 한 개 -> (종류, 문제 목록, 문제 없는 항목 이름들)"""
    kind = detect_kind(text or '', profile)
    if not kind or len((text or '').strip()) < 100:
        return kind, None, []
    findings, passed = [], []
    for key, bad in _check(kind, text).items():
        level, title, detail, ok = RULES[key]
        if bad:
            base = 'telnet' if key == 'telnet?' else key
            fix = FIX[kind].get('snmprw' if key == 'defcomm' else base, [])
            findings.append({'key': base, 'level': level, 'title': title, 'detail': detail, 'fix': fix})
        else:
            passed.append(ok)
    order = list(RULES)
    findings.sort(key=lambda f: (f['level'] != 'crit', order.index(f['key'])))
    return kind, findings, passed


def overview(now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    latest, checked = storage.config_backup_heads()
    counts, items = {'good': 0, 'warn': 0, 'crit': 0, 'unknown': 0, 'total': 0}, []
    for d in storage.load_devices():
        if d.get('category') != 'net':
            continue
        try:
            profile = snmp_profiles.resolve_profile_name(d.get('vendor_profile'), (state.LIVE.get(d['id']) or {}).get('sysDescr'))
        except Exception:
            profile = 'generic'
        head, kind, findings, passed, note = latest.get(d['id']), None, None, [], None
        if head:
            key = (head['id'], profile)
            if (_CACHE.get(d['id']) or (None,))[0] != key:
                _CACHE[d['id']] = (key, audit_text((storage.get_config_backup(head['id']) or {}).get('content'), profile))
            kind, findings, passed = _CACHE[d['id']][1]
            if findings is None:
                note = '이 장비 종류의 점검 규칙이 아직 없습니다' if not kind else '받아 둔 설정이 너무 짧아 점검할 수 없습니다'
        else:
            note = '받아 둔 설정이 없습니다 -- 장비 등록 → 설정 자동 백업을 켜거나, 장비 상세에서 "지금 백업"을 누르세요'
        findings = [dict(f) for f in findings or []]
        access = device_control.LAST_ACCESS.get(d['id'])
        for f in findings:
            if f['key'] == 'telnet' and access and access['protocol'] == 'telnet':
                f['detail'] += ' InfraSight도 지금 이 장비에 Telnet으로 접속합니다' + (
                    f" (SSH 접속은 실패: {access['sshError']}). SSH가 되기 전에 Telnet을 끄면 설정 자동 백업이 멈춥니다." if access['sshError'] else '.')
        at = checked.get(d['id'])
        days = int((now_ms - at) / DAY_MS) if at else None
        if head and days is not None and days >= STALE_DAYS:
            findings.append({'key': 'stale', 'level': 'warn', 'title': f'{days}일째 설정을 새로 받지 못함',
                             'detail': '아래 결과는 예전 설정으로 점검한 것이라 지금과 다를 수 있습니다. 장비 상세의 설정 백업에서 실패 이유를 확인하세요.', 'fix': []})
        status = 'unknown' if note else 'crit' if any(f['level'] == 'crit' for f in findings) else 'warn' if findings else 'good'
        counts[status] += 1
        counts['total'] += 1
        items.append({'id': d['id'], 'name': d['name'], 'ip': d.get('ip'), 'kind': KIND_LABEL.get(kind), 'status': status, 'note': note,
                      'findings': findings, 'passed': passed, 'checkedAt': at, 'protocol': access['protocol'] if access else None})
    for gone in set(_CACHE) - {i['id'] for i in items}:
        _CACHE.pop(gone, None)
    rank = {'crit': 0, 'warn': 1, 'unknown': 2, 'good': 3}
    items.sort(key=lambda x: (rank[x['status']], (x['name'] or '').lower()))
    return {'counts': counts, 'devices': items}
