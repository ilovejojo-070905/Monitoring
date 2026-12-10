"""PC 찾기 (사용자 요청 2026-12-10, 1단계).

"일반 사용자 PC가 네트워크가 느려지거나 안 될 때 원인을 찾을 수 있게" -- PC에
아무것도 설치하지 않고, 이미 수집 중인 스위치 데이터로 PC의 IP/이름/MAC 하나에서
  1) 그 PC가 꽂힌 스위치와 포트를 찾고 (ARP: IP->MAC, 스위치 MAC 테이블: MAC->포트)
  2) 그 포트와 상위(업링크) 구간의 상태를 모아
  3) 네트워크 구간에 원인이 보이는지 판정한다.
PC 자체 상태(CPU 등)는 PC 에이전트(pc_agents)에서 붙인다 -- 여기 판정이 "네트워크
구간 정상"이면 PC 쪽을 보라고 안내만 한다.

500대 규모 가정: 조회는 사용자가 검색할 때 한 번씩만 일어나고(상시 계산 없음),
DB에는 장비별 ARP/MAC 표만 있다(PC별 저장 없음).
"""
import ipaddress
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

import storage
from collector import pc_agents, state

# 이 포트에서 학습된 MAC이 이보다 많으면 PC 한 대가 바로 꽂힌 포트가 아니라
# 업링크/허브/무선AP/비관리 스위치를 거친 포트로 본다.
ACCESS_PORT_MAX_MACS = 4
UTIL_WARN_PCT = 80
STALE_LOCATION_SEC = 30 * 60  # MAC 테이블 5분 주기의 6배


def _age_text(sec):
    sec = int(sec)
    if sec < 3600:
        return f'{sec // 60}분'
    if sec < 86400:
        return f'{sec // 3600}시간'
    return f'{sec // 86400}일'
SWITCH_CPU_WARN_PCT = 80

_MAC_RE = re.compile(r'^[0-9a-f]{12}$')


def normalize_mac(text):
    """'AA-BB-CC-DD-EE-FF', 'aabb.ccdd.eeff', 'aa:bb:..', 'AABBCCDDEEFF' -> 'aa:bb:cc:dd:ee:ff'."""
    s = re.sub(r'[^0-9a-fA-F]', '', text or '').lower()
    if not _MAC_RE.match(s):
        return None
    return ':'.join(s[i:i + 2] for i in range(0, 12, 2))


def classify_query(q):
    q = (q or '').strip()
    if not q:
        return 'empty', ''
    try:
        ipaddress.IPv4Address(q)
        return 'ip', q
    except ValueError:
        pass
    mac = normalize_mac(q)
    if mac and re.search(r'[:\-.]', q) or (mac and len(q) == 12):
        return 'mac', mac
    return 'name', q


def _with_timeout(fn, timeout, default=None):
    ex = ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(fn)
    try:
        return fut.result(timeout=timeout)
    except Exception:
        return default
    finally:
        ex.shutdown(wait=False)


def resolve_name(name):
    """이름 -> IPv4. 주소가 여러 개면(VPN/가상 어댑터 등 -- 실측: 서버 PC 이름이
    Tailscale 100.x 주소로 먼저 풀림) ARP에 있는 주소 > 사설 대역(10/172.16/192.168)
    > 나머지 순으로 고른다."""
    def all_v4():
        return list(dict.fromkeys(ai[4][0] for ai in socket.getaddrinfo(name, None, socket.AF_INET)))
    ips = _with_timeout(all_v4, 3.0, default=[]) or []
    if not ips:
        return None
    for ip in ips:
        try:
            if storage.find_arp_by_ip(ip):
                return ip
        except Exception:
            pass
    private = [ip for ip in ips if ipaddress.IPv4Address(ip).is_private and not ip.startswith('169.254.')
               and not ipaddress.IPv4Address(ip) in ipaddress.IPv4Network('100.64.0.0/10')]
    return (private or ips)[0]


def reverse_name(ip):
    r = _with_timeout(lambda: socket.gethostbyaddr(ip)[0], 2.0)
    return r if r and r != ip else None


def ping(ip, timeout_ms=800):
    """서버 PC에서 대상으로 ping 1회 -> (응답 여부, ms). Windows PC는 기본 방화벽이
    ping을 막는 경우가 많아 '응답 없음'이 곧 '꺼짐'은 아니다(화면에도 그렇게 안내)."""
    try:
        t0 = time.time()
        r = subprocess.run(['ping', '-n', '1', '-w', str(timeout_ms), ip], capture_output=True, text=True,
                           encoding='cp949', errors='replace', timeout=timeout_ms / 1000 + 3,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        ok = r.returncode == 0 and ('TTL=' in r.stdout.upper())
        m = re.search(r'[=<](\d+)\s*ms', r.stdout)
        return ok, (int(m.group(1)) if (ok and m) else (round((time.time() - t0) * 1000) if ok else None))
    except Exception:
        return False, None


def local_arp_lookup(ip):
    """서버 PC 자신의 ARP 캐시(같은 서브넷에 있는 PC만 나옴)."""
    try:
        out = subprocess.run(['arp', '-a', ip], capture_output=True, text=True, encoding='cp949', errors='replace',
                             timeout=5, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)).stdout
        m = re.search(re.escape(ip) + r'\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})', out)
        return normalize_mac(m.group(1)) if m else None
    except Exception:
        return None


def _iface(device_id, if_index):
    ent = state.LIVE.get(device_id) or {}
    for f in ent.get('interfaces') or []:
        if str(f.get('idx')) == str(if_index):
            return f
    return None


def _port_summary(device_id, if_index, if_name=None):
    f = _iface(device_id, if_index)
    ent = state.LIVE.get(device_id) or {}
    out = {'deviceId': device_id, 'deviceName': ent.get('name'), 'ifIndex': if_index,
           'ifName': (f or {}).get('name') or if_name or (f'ifIndex {if_index}' if if_index else '알 수 없음'),
           'known': f is not None}
    if f:
        out.update({k: f.get(k) for k in ('description', 'status', 'adminStatus', 'speedMbps', 'inMbps', 'outMbps',
                                           'utilInPct', 'utilOutPct', 'errRecent', 'inErrors', 'outErrors',
                                           'inDiscards', 'outDiscards')})
    return out


def port_at(device_id, if_index, at_ms):
    """그 시각(±15분 안에서 가장 가까운) 포트 이력 -> _port_summary와 같은 모양."""
    rows = storage.load_port_history(device_id, if_index, at_ms - 900000, at_ms + 900000)
    out = {'deviceId': device_id, 'ifIndex': if_index, 'ifName': f'ifIndex {if_index}', 'known': False}
    if not rows:
        return out
    r = min(rows, key=lambda x: abs(x['ts'] - at_ms))
    out.update(known=True, ts=r['ts'], status=r['status'], adminStatus=r['admin_status'], speedMbps=r['speed_mbps'],
               inMbps=r['in_mbps'], outMbps=r['out_mbps'], utilInPct=r['util_in'], utilOutPct=r['util_out'],
               errRecent=r['err_recent'])
    return out


def port_window(device_id, if_index, at_ms=None, hours=2):
    """차트용 포트 이력: 지나간 시점이면 그 전후 hours, 지금이면 최근 hours*2."""
    now_ms = int(time.time() * 1000)
    since, until = ((at_ms - hours * 3600000, at_ms + hours * 3600000) if at_ms else (now_ms - hours * 2 * 3600000, now_ms))
    return [{'ts': r['ts'], 'util': max(r['util_in'] or 0, r['util_out'] or 0) if (r['util_in'] is not None or r['util_out'] is not None) else None,
             'mbps': (r['in_mbps'] or 0) + (r['out_mbps'] or 0), 'err': r['err_recent'], 'up': r['status'] == 'up'}
            for r in storage.load_port_history(device_id, if_index, since, until)]


def _uplink_port_hints(device_id):
    """LLDP로 알게 된, 이 장비가 다른 등록 장비와 연결된 포트 후보.
    이 장비의 링크 local_port는 LLDP 로컬 포트 번호(보통 ifIndex 또는 브리지 포트
    번호), 상대 장비가 본 remote_port는 이 장비의 포트 ID(보통 포트 이름)."""
    nums, names, neighbors = set(), set(), {}
    for l in storage.load_device_links():
        if l.get('link_type') != 'lldp':
            continue
        if l['from_device_id'] == device_id and l.get('local_port'):
            nums.add(str(l['local_port']))
            neighbors.setdefault(l['to_device_id'], set()).add(('num', str(l['local_port'])))
        if l['to_device_id'] == device_id and l.get('remote_port'):
            names.add(str(l['remote_port']).strip().lower())
            neighbors.setdefault(l['from_device_id'], set()).add(('name', str(l['remote_port']).strip().lower()))
    return nums, names, neighbors


def _is_uplink(device_id, f, hints):
    nums, names, _ = hints
    if not f:
        return False
    return str(f.get('idx')) in nums or str(f.get('name') or '').strip().lower() in names


def _find_uplinks(device_id):
    """이 스위치의 상위/옆 장비 연결 포트들 -> [(이웃 장비 id, 포트 요약)]."""
    hints = _uplink_port_hints(device_id)
    _, _, neighbors = hints
    ent = state.LIVE.get(device_id) or {}
    result = []
    for nb_id, keys in neighbors.items():
        port = None
        for f in ent.get('interfaces') or []:
            nm = str(f.get('name') or '').strip().lower()
            if ('num', str(f.get('idx'))) in keys or ('name', nm) in keys:
                port = _port_summary(device_id, f.get('idx'))
                break
        nb = state.LIVE.get(nb_id) or {}
        result.append({'neighborId': nb_id, 'neighborName': nb.get('name') or nb_id, 'port': port})
    return result


def choose_access_location(locations, uplink_check=None):
    """같은 MAC을 여러 스위치가 학습했을 때 실제로 PC가 꽂힌 포트 고르기:
    업링크로 알려진 포트는 빼고, 그 포트의 학습 MAC 수가 가장 적은 곳.
    전부 업링크면(관리 안 되는 스위치/AP 아래) MAC 수가 가장 적은 곳을 고르고
    behind_unmanaged=True. -> (선택된 location 또는 None, behind_unmanaged)"""
    if not locations:
        return None, False
    uplink_check = uplink_check or (lambda loc: False)
    candidates = [l for l in locations if not uplink_check(l)]
    pool = candidates or locations
    best = min(pool, key=lambda l: (l.get('port_mac_count') or 0, -(l.get('last_seen') or 0)))
    behind = (not candidates) or (best.get('port_mac_count') or 0) > ACCESS_PORT_MAX_MACS
    return best, behind


def assess(access_port, switch_entity, uplinks, behind_unmanaged, found_mac, found_location, location_age_sec=None):
    """판정 -> [{level: crit|warn|info|ok, title, detail}] (심각한 것 먼저)."""
    findings = []
    def add(level, title, detail='', data_issue=False):
        # data_issue: 장애가 아니라 "판단할 데이터가 없음/오래됨" -- 결론(원인 추정)에서는 뺀다.
        findings.append({'level': level, 'title': title, 'detail': detail, 'dataIssue': data_issue})
    if not found_mac:
        add('warn', 'IP에 해당하는 MAC 주소를 찾지 못했습니다',
            '게이트웨이(L3 스위치/라우터)가 SNMP로 등록돼 있어야 IP로 찾을 수 있습니다. 또는 PC가 꺼져 있거나 '
            '한동안 통신이 없었을 수 있습니다. MAC 주소를 알면 MAC으로 검색해 보세요.', data_issue=True)
        return findings
    if not found_location:
        add('warn', '등록된 스위치의 MAC 테이블에서 이 PC를 찾지 못했습니다',
            'PC가 꺼져 있거나 5분 이상 통신이 없었을 수 있고, 등록되지 않은 스위치나 무선(AP)에 연결됐을 수도 '
            '있습니다. MAC 테이블은 5분마다 갱신됩니다.', data_issue=True)
        return findings
    sw = switch_entity or {}
    # 위치 정보 신선도 -- MAC 테이블은 5분마다 갱신되므로 그보다 한참 오래됐으면
    # 스위치 수집이 안 되고 있거나 PC가 그 뒤로 통신이 없었다는 뜻(실측: 사무실
    # 스위치가 모두 꺼져 있을 때 몇 주 전 위치로 "정상" 판정이 나왔음).
    stale = location_age_sec is not None and location_age_sec > STALE_LOCATION_SEC
    if stale:
        add('warn', f'연결 위치가 {_age_text(location_age_sec)} 전 기록입니다',
            '그 뒤로 스위치에서 이 PC가 보이지 않았습니다. PC가 꺼져 있거나 다른 곳으로 옮겨졌을 수 있고, '
            '스위치 수집이 멈춰 있을 수도 있습니다(스위치 상태 확인).', data_issue=True)
    if sw and (sw.get('reachable') is False or sw.get('status') == 'crit'):
        add('crit', f"PC가 연결된 스위치({sw.get('name')})가 응답하지 않습니다", '스위치 자체 장애 또는 관리망 문제입니다.')
    p = access_port or {}
    if p.get('known'):
        if p.get('adminStatus') == 'down':
            add('crit', '포트가 비활성화(shutdown)되어 있습니다', '포트맵에서 활성화(no shutdown)하면 연결됩니다.')
        elif p.get('status') == 'down':
            add('crit', '포트 링크가 끊겨 있습니다', '케이블이 빠졌거나 PC가 꺼져 있습니다(MAC은 최근 기록).')
        spd = p.get('speedMbps')
        if p.get('status') == 'up' and spd and spd <= 100:
            add('warn', f'링크 속도가 {spd}Mbps로 낮게 연결돼 있습니다',
                '1Gbps가 정상인 환경이라면 케이블(4쌍 중 일부 불량, 구형 케이블), 랜카드, 자동 협상 문제를 의심하세요.')
        err = p.get('errRecent')
        if err:
            add('warn', f'최근 5분 동안 에러/드랍이 {err}개 늘었습니다',
                '케이블·커넥터 불량, 랜카드 문제, 속도/이중(duplex) 불일치를 의심하세요.')
        util = max(p.get('utilInPct') or 0, p.get('utilOutPct') or 0)
        if util >= UTIL_WARN_PCT:
            add('warn', f'이 포트 사용률이 {util:.0f}%로 포화 상태입니다',
                '이 PC가 대역폭을 많이 쓰고 있습니다(대용량 다운로드/동기화 등).')
    if behind_unmanaged:
        add('info', f"이 포트에 여러 장비(MAC {p.get('portMacCount') or '?'}개)가 연결돼 있습니다",
            '중간에 허브·무선AP·관리되지 않는 스위치가 있는 구간입니다. 그 장비 자체가 원인일 수 있습니다.')
    cpu = sw.get('cpu')
    if isinstance(cpu, (int, float)) and cpu >= SWITCH_CPU_WARN_PCT:
        add('warn', f"스위치 CPU 사용률이 {cpu:.0f}%로 높습니다", '스위치 부하로 같은 스위치의 모든 사용자가 느릴 수 있습니다.')
    for u in uplinks or []:
        up = u.get('port') or {}
        if not up.get('known'):
            continue
        if up.get('status') == 'down':
            add('crit', f"상위 연결({u.get('neighborName')} 방향 {up.get('ifName')})이 끊겨 있습니다", '')
            continue
        uutil = max(up.get('utilInPct') or 0, up.get('utilOutPct') or 0)
        if uutil >= UTIL_WARN_PCT:
            add('warn', f"상위 연결({u.get('neighborName')} 방향 {up.get('ifName')}) 사용률이 {uutil:.0f}%입니다",
                '같은 스위치를 쓰는 사용자 모두가 느려질 수 있는 상위 구간 혼잡입니다.')
        if up.get('errRecent'):
            add('warn', f"상위 연결({u.get('neighborName')} 방향 {up.get('ifName')})에서 최근 5분 에러/드랍 {up.get('errRecent')}개",
                '스위치 간 케이블/광모듈 문제를 의심하세요.')
    if not p.get('known'):
        add('info', '연결 포트의 현재 상태를 받지 못해 네트워크 구간을 판정할 수 없습니다',
            '스위치가 SNMP로 응답하고 있는지, 수집이 막 시작된 상태인지 확인해주세요.', data_issue=True)
    elif not [f for f in findings if f['level'] in ('crit', 'warn')]:
        add('ok', '네트워크 구간(연결 포트 · 스위치 · 상위 연결)에서는 문제가 보이지 않습니다',
            'PC 자체(CPU·메모리·디스크·백신 검사 등), 사용 중인 서버, 인터넷 쪽을 확인해 보세요. '
            '이 PC에 PC 에이전트를 설치하면 PC 상태도 이 화면에서 함께 볼 수 있습니다.')
    order = {'crit': 0, 'warn': 1, 'info': 2, 'ok': 3}
    findings.sort(key=lambda f: order[f['level']])
    return findings


def locate(query, do_ping=True, at_ms=None):
    kind, value = classify_query(query)
    # 3단계: at_ms가 2분보다 과거면 "지나간 시점 조회" -- 연결 위치(MAC 테이블)는 현재 기준,
    # 포트/상위 연결/PC 상태는 그 시각의 5분 이력으로 판정한다.
    hist_mode = bool(at_ms) and at_ms < time.time() * 1000 - 120000
    if hist_mode:
        do_ping = False
    res = {'query': query, 'queryType': kind, 'ip': None, 'mac': None, 'hostname': None, 'at': at_ms if hist_mode else None,
           'macSource': None, 'ping': None, 'arpSeen': [], 'locations': [], 'access': None,
           'switch': None, 'uplinks': [], 'otherMacsOnPort': [], 'behindUnmanaged': False, 'findings': []}
    if kind == 'empty':
        res['error'] = 'IP, PC 이름 또는 MAC 주소를 입력해주세요.'
        return res
    ip = mac = None
    if kind == 'ip':
        ip = value
    elif kind == 'mac':
        mac = value
    else:
        res['hostname'] = value
        # 2단계: PC 에이전트가 설치된 PC면 DNS가 안 돼도 에이전트가 알려준 IP/MAC으로 찾는다.
        pc_by_name = pc_agents.find_pc(hostname=value)
        ip = resolve_name(value)
        if not ip and pc_by_name:
            _, _, ip = pc_agents.latest(pc_by_name)
            mac = pc_by_name.get('mac')
        if not ip and not mac:
            res['error'] = f'"{value}" 이름을 IP로 바꾸지 못했습니다(DNS/NetBIOS 조회 실패). IP나 MAC으로 검색해 보세요.'
            return res
    if ip and do_ping:
        ok, ms = ping(ip)
        res['ping'] = {'ok': ok, 'ms': ms}
    if ip:
        res['ip'] = ip
    if ip and not mac:
        arp = storage.find_arp_by_ip(ip)
        res['arpSeen'] = [{'deviceName': a['device_name'], 'mac': a['mac'], 'ifName': a.get('if_name'), 'lastSeen': a['last_seen']} for a in arp]
        if arp:
            mac, res['macSource'] = arp[0]['mac'], f"{arp[0]['device_name']}의 ARP"
        else:
            mac = local_arp_lookup(ip)
            if mac:
                res['macSource'] = 'InfraSight 서버의 ARP(같은 서브넷)'
    if mac and not ip:
        arp = storage.find_arp_by_mac(mac)
        res['arpSeen'] = [{'deviceName': a['device_name'], 'ip': a['ip'], 'ifName': a.get('if_name'), 'lastSeen': a['last_seen']} for a in arp]
        if arp:
            res['ip'] = arp[0]['ip']
    if not mac and ip:
        # ARP로 못 찾아도 PC 에이전트가 설치된 PC면 에이전트가 알려준 MAC으로 스위치 위치를 찾는다.
        pc_guess = pc_agents.find_pc(ip=ip)
        if pc_guess and pc_guess.get('mac'):
            mac, res['macSource'] = pc_guess['mac'], 'PC 에이전트 보고'
    res['mac'] = mac
    if res['ip'] and not res['hostname']:
        res['hostname'] = reverse_name(res['ip'])

    locations = storage.find_mac_locations(mac) if mac else []
    res['locations'] = [{'deviceId': l['device_id'], 'deviceName': l['device_name'], 'ifIndex': l['if_index'],
                         'ifName': l['if_name'], 'vlan': l['vlan_id'], 'portMacCount': l['port_mac_count'],
                         'lastSeen': l['last_seen']} for l in locations]
    hint_cache = {}

    def uplink_check(loc):
        did = loc['device_id']
        if did not in hint_cache:
            hint_cache[did] = _uplink_port_hints(did)
        return _is_uplink(did, _iface(did, loc['if_index']) or {'idx': loc['if_index'], 'name': loc['if_name']}, hint_cache[did])

    best, behind = choose_access_location(locations, uplink_check)
    access = None
    sw_ent = None
    uplinks = []
    if best:
        access = _port_summary(best['device_id'], best['if_index'], best['if_name'])
        access['vlan'] = best['vlan_id']
        access['portMacCount'] = best['port_mac_count']
        access['lastSeen'] = best['last_seen']
        sw_ent = state.LIVE.get(best['device_id']) or {}
        res['switch'] = {'id': best['device_id'], 'name': sw_ent.get('name') or best['device_name'], 'ip': sw_ent.get('ip'),
                         'reachable': sw_ent.get('reachable'), 'status': sw_ent.get('status'), 'cpu': sw_ent.get('cpu')}
        uplinks = _find_uplinks(best['device_id'])
        if hist_mode:
            hp = port_at(best['device_id'], best['if_index'], at_ms)
            for k in ('vlan', 'portMacCount', 'lastSeen'):
                hp[k] = access[k]
            hp['ifName'], hp['description'] = access['ifName'], access.get('description')
            access = hp
            sw_ent = {'name': sw_ent.get('name')}   # 그 시각의 스위치 응답 여부는 기록이 없음
            for u in uplinks:
                if u.get('port'):
                    name = u['port']['ifName']
                    u['port'] = port_at(best['device_id'], u['port']['ifIndex'], at_ms)
                    u['port']['ifName'] = name
        res['history'] = {
            'accessPort': port_window(best['device_id'], best['if_index'], at_ms if hist_mode else None),
            'uplinks': [{'neighborName': u['neighborName'], 'points': port_window(best['device_id'], u['port']['ifIndex'], at_ms if hist_mode else None)}
                        for u in uplinks if u.get('port')]}
        res['uplinks'] = uplinks
        res['otherMacsOnPort'] = [m for m in storage.list_macs_on_port(best['device_id'], best['if_index'], limit=20) if m['mac'] != mac]
    res['access'] = access
    res['behindUnmanaged'] = behind
    age = (time.time() - best['last_seen'] / 1000) if best and best.get('last_seen') and not hist_mode else None
    net_findings = assess(access, sw_ent, uplinks, behind, bool(mac), bool(best), age)
    for f in net_findings:
        f['source'] = 'net'

    # 2단계: PC 에이전트 상태 합치기
    pc_row = pc_agents.find_pc(ip=res['ip'], mac=mac, hostname=res['hostname'])
    res['pc'] = (pc_agents.pc_detail_at(pc_row, at_ms) if hist_mode else pc_agents.pc_detail(pc_row)) if pc_row else None
    pc_findings = res['pc']['findings'] if res['pc'] else []
    if res['pc'] and not res['ip']:
        res['ip'] = res['pc']['summary'].get('ip')
    if res['pc']:
        # 네트워크 "정상" 문구의 "PC 에이전트를 설치하면" 안내는 PC 정보가 있으면 빼고 다시 씀
        for f in net_findings:
            if f['level'] == 'ok':
                f['detail'] = '연결 포트·스위치·상위 연결 모두 기준 이내입니다.'
    res['findings'] = net_findings + pc_findings
    res['verdict'] = overall_verdict(net_findings, pc_findings, has_pc=bool(res['pc']))
    return res


def overall_verdict(net_findings, pc_findings, has_pc):
    """한 줄 결론: 어느 구간이 원인으로 보이는지."""
    bad = lambda fs: [f for f in fs if f['level'] in ('crit', 'warn') and not f.get('dataIssue')]
    n, p = bad(net_findings), bad(pc_findings)
    net_unknown = any(f.get('dataIssue') for f in net_findings)
    if n and p:
        return {'area': 'both', 'text': '네트워크 구간과 PC 자체 모두에서 문제가 보입니다 -- 아래 항목을 차례로 확인하세요.'}
    if n:
        return {'area': 'net', 'text': '원인 추정: 네트워크 구간 (' + n[0]['title'] + ')'}
    if p:
        return {'area': 'pc', 'text': '원인 추정: PC 자체 (' + p[0]['title'] + ')' + (' -- 네트워크 구간은 스위치 데이터가 없어 판정하지 못했습니다' if net_unknown else '')}
    if net_unknown:
        return {'area': 'unknown', 'text': ('PC 상태는 정상입니다. ' if has_pc else '') + '네트워크 구간은 스위치 데이터가 없거나 오래돼 판정하지 못했습니다 (아래 항목 참고).'}
    if not has_pc:
        return {'area': 'unknown', 'text': '네트워크 구간에는 문제가 보이지 않습니다. PC 상태를 보려면 이 PC에 PC 에이전트를 설치하세요.'}
    return {'area': 'none', 'text': 'PC와 네트워크 구간 모두 정상 범위입니다 -- 사용 중인 서버나 인터넷(외부 사이트) 쪽을 확인하세요.'}
