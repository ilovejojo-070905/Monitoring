"""토플로지 1단계(2026-12-21): 토플로지 맵에 그릴 "실제 연결"을 찾는다.

예전 지도는 모든 장비를 InfraSight 아이콘 하나에 이은 별 모양이었다(감시 관계일
뿐 케이블 연결이 아님). 여기서는 이미 모으고 있는 자료만으로 연결을 찾는다 --
장비에 새로 묻거나 설정을 바꾸는 일은 없다.

1. LLDP/CDP (collector/lldp.py가 5분마다 저장한 device_links): 장비가 직접
   알려준 연결이라 가장 정확하다.
2. MAC 표로 추정: 스위치는 자기 포트 MAC으로 이웃에게만 가는 제어 프레임(CDP,
   LLDP, STP 등)을 보낸다. 그래서 스위치 A의 포트 p에 스위치 B의 MAC(B가 알려준
   자기 MAC, 또는 ARP로 본 B 관리 IP의 MAC과 앞 5바이트가 같은 MAC)이 보이면
   "A의 p 포트는 B 쪽으로 이어진다"고 본다. 같은 MAC이 여러 스위치에 보이면
   그 MAC이 보인 포트에 MAC 수가 가장 적은 쪽(가장 가까운 쪽)을 고른다.
   양쪽 다 서로를 봤으면 confirmed(양쪽 확인).
3. 서버·DB·설비 장비: 장비 IP의 MAC(ARP)이 MAC 4개 이하인 스위치 포트(스위치끼리
   잇는 포트가 아닌 곳)에 보이면 그 스위치에 연결된 것으로 본다. 여러 대가 물린
   포트(미등록 스위치·허브 너머)면 확실하지 않아 잇지 않는다.

토플로지 2단계(2026-12-21): 스위치마다 그 아래에 물린 단말(PC·프린터 등) 수와
PC 에이전트 PC의 보안 상태 요약(compute_switch_pcs). 장애가 나면 몇 대가 영향을
받는지 지도에서 바로 보이게 하려는 것. 역시 이미 모은 MAC 표만 쓴다.

결과는 60초 동안 재사용한다(/api/state가 몇 초마다 불리므로).
"""
import re
import threading
import time

CACHE_SEC = 60
STALE_MS = 24 * 3600 * 1000      # 하루 넘게 다시 확인되지 않은 연결은 흐리게
ENDPOINT_MAX_MACS = 4            # 서버를 스위치에 바로 이을 때 그 포트에 보이는 MAC 수 상한
PC_FRESH_MS = 24 * 3600 * 1000   # 단말 수는 하루 안에 MAC 표에서 본 것만 센다

_lock = threading.Lock()
_cache = {'at': 0.0, 'links': [], 'pcs': {}}


def _norm_mac(m):
    """'AA-BB-..', 'aa:bb:..', 'aabb.ccdd.eeff' -> 'aa:bb:cc:dd:ee:ff' (아니면 None)."""
    s = re.sub(r'[^0-9a-f]', '', str(m or '').lower())
    return ':'.join(s[i:i + 2] for i in range(0, 12, 2)) if len(s) == 12 else None


def _block(mac):
    """앞 5바이트(40비트). 한 장비의 포트 MAC들은 보통 이 범위 안에서 이어진 번호다."""
    return mac[:14] if mac else None


def _ident_macs(ident):
    """장비가 알려준 자기 MAC들: LLDP chassis MAC + 표준 SNMP로 읽은 브리지/인터페이스 MAC."""
    ident = ident or {}
    out = set()
    for raw in [ident.get('chassis_mac')] + str(ident.get('own_macs') or '').split(','):
        m = _norm_mac(raw)
        if m:
            out.add(m)
    return out


# 게이트웨이 이중화 가상 MAC(2026-12-27): 포트 상세 MAC 목록에서 "게이트웨이 가상 주소"로 표시.
_VIRTUAL_GW = ((re.compile(r'^00:00:0c:07:ac:'), 'HSRP'), (re.compile(r'^00:00:0c:9f:f'), 'HSRP'),
               (re.compile(r'^00:00:5e:00:0[12]:'), 'VRRP'), (re.compile(r'^00:07:b4:00:'), 'GLBP'))


def virtual_gateway_kind(mac):
    m = _norm_mac(mac)
    return next((kind for rx, kind in _VIRTUAL_GW if m and rx.match(m)), None)


_PORT_SUFFIX_RE = re.compile(r'\s+interface$', re.I)
_JUNOS_UNIT_RE = re.compile(r'^((?:ge|xe|et|mge|fe)-\d+/\d+/\d+)\.\d+$')


def lldp_port_name(p):
    """LLDP가 알려준 포트 이름 정리: HPE Comware는 포트 설명 "GigabitEthernet1/0/3 Interface"를
    보내서(2026-12-28 현장) 포트맵 포트 이름(GigabitEthernet1/0/3)과 맞지 않았다."""
    return _PORT_SUFFIX_RE.sub('', str(p or '').strip())


def phys_port_name(p):
    """Junos 논리 단위(ge-0/0/0.0) -> 실제 포트(ge-0/0/0). 지도·포트맵 표시용."""
    m = _JUNOS_UNIT_RE.match(str(p or ''))
    return m.group(1) if m else (p or '')


def drop_relayed_lldp(rows):
    """한 포트에 LLDP 이웃이 여럿이고 그중 하나는 서로 확인(양쪽 다 봄)됐으면, 한쪽만 본 나머지는
    가운데 스위치가 LLDP를 그대로 넘겨준 것(그 너머 장비)이라 뺀다.
    2026-12-28 현장: Arbua 1번 포트에 HPE(서로 확인)와 cisco(한쪽만)가 함께 보여 Arbua-cisco 직결로
    잘못 그려졌다(실제는 cisco 23 - HPE 1, HPE 3 - Arbua 1)."""
    pairs = {(r.get('from_device_id'), r.get('to_device_id')) for r in rows}
    two_way = {p for p in pairs if (p[1], p[0]) in pairs}
    by_port = {}
    for r in rows:
        by_port.setdefault((r.get('from_device_id'), r.get('local_port') or ''), set()).add(r.get('to_device_id'))
    out = []
    for r in rows:
        a, b, lp = r.get('from_device_id'), r.get('to_device_id'), r.get('local_port') or ''
        if lp and (a, b) not in two_way and any((a, c) in two_way for c in by_port.get((a, lp), ()) if c != b):
            continue
        out.append(r)
    return out


def net_mac_owners(net_devices, mac_ip, identities):
    """MAC -> 네트워크 장비 id. 장비가 알려준 자기 MAC(LLDP/표준 SNMP)과 장비 관리 IP의 ARP MAC.
    두 장비가 같은 MAC을 가지면(가상 MAC 등) 헷갈리므로 넣지 않는다. 정확히 같은 MAC만(범위 추정 안 함)."""
    ip_mac = {}
    for mac, ip in (mac_ip or {}).items():
        m = _norm_mac(mac)
        if m and ip:
            ip_mac[ip] = m
    owners = {}
    for d in net_devices:
        own = _ident_macs(identities.get(d['id']))
        if d.get('ip') in ip_mac:
            own.add(ip_mac[d['ip']])
        for m in own:
            if virtual_gateway_kind(m):
                continue
            owners[m] = d['id'] if owners.get(m, d['id']) == d['id'] else None
    return {m: did for m, did in owners.items() if did}


def compute_links(devices, mac_rows, arp_rows, lldp_rows, identities, now_ms=None):
    """자료만 받아 연결 목록을 만든다(시험하기 쉽게 DB를 직접 읽지 않음).

    반환: [{a, b, aPort, bPort, source: 'lldp'|'mac', confirmed, endpoint, lastSeen, stale}]
    a/b는 장비 id, aPort는 a 쪽 포트 이름(모르면 '')."""
    now_ms = now_ms if now_ms is not None else int(time.time() * 1000)
    dev = {d['id']: d for d in devices}
    net_ids = {d['id'] for d in devices if d.get('category') == 'net'}

    # 장비 IP -> MAC (ARP, 가장 최근 것)
    ip_mac = {}
    for r in sorted(arp_rows, key=lambda r: r.get('last_seen') or 0):
        m = _norm_mac(r.get('mac'))
        if m and r.get('ip'):
            ip_mac[r['ip']] = m

    def own_macs(did):
        out = _ident_macs(identities.get(did))
        ip = (dev.get(did) or {}).get('ip')
        if ip and ip in ip_mac:
            out.add(ip_mac[ip])
        return out

    # 스위치 MAC 범위 -> 장비 (두 장비가 같은 범위를 가지면 헷갈리므로 둘 다 쓰지 않음)
    block_owner = {}
    for did in net_ids:
        for m in own_macs(did):
            b = _block(m)
            if b in block_owner and block_owner[b] != did:
                block_owner[b] = None
            else:
                block_owner.setdefault(b, did)

    # 포트별 MAC 수
    port_count = {}
    rows = []
    for r in mac_rows:
        m = _norm_mac(r.get('mac'))
        if not m or r.get('device_id') not in net_ids:
            continue
        key = (r['device_id'], str(r.get('if_name') or ''))
        port_count[key] = port_count.get(key, 0) + 1
        rows.append((r['device_id'], key[1], m, r.get('last_seen') or 0))

    # LLDP로 양쪽 다 확인된 포트(2026-12-29): 그 포트에 보이는 다른 스위치 MAC은 LLDP 상대 너머라
    # MAC 추정 후보에서 뺀다. 현장: Arbua 1번(HPE와 LLDP 양쪽 확인)에 cisco MAC이 보여 MAC 수만으로
    # Arbua-cisco 직결로 추정됐다(실제는 cisco 23 - HPE 1, HPE 3 - Arbua 1).
    lldp_named = drop_relayed_lldp([dict(r, local_port=lldp_port_name(r.get('local_port')))
                                    for r in lldp_rows])
    lldp_pairs = {(r.get('from_device_id'), r.get('to_device_id')) for r in lldp_named}
    lldp_port_peers = {}
    for r in lldp_named:
        a, b, lp = r.get('from_device_id'), r.get('to_device_id'), r.get('local_port') or ''
        if lp and (b, a) in lldp_pairs:
            lldp_port_peers.setdefault((a, lp), set()).add(b)

    # 1) MAC 표로 스위치끼리 연결 추정
    by_mac = {}
    for a, port, m, seen in rows:
        owner = block_owner.get(_block(m))
        if owner and owner != a:
            lp = lldp_port_peers.get((a, port))
            if lp and owner not in lp:
                continue
            by_mac.setdefault(m, []).append((port_count[(a, port)], -seen, a, port, owner, seen))
    seen_from = {}   # (a, b) -> {port: [가장 가까운 횟수], lastSeen}
    for m, cands in by_mac.items():
        cands.sort()
        _, _, a, port, owner, seen = cands[0]
        ev = seen_from.setdefault((a, owner), {'ports': {}, 'lastSeen': 0})
        ev['ports'][port] = ev['ports'].get(port, 0) + 1
        ev['lastSeen'] = max(ev['lastSeen'], seen)

    def best_port(ev):
        return max(ev['ports'].items(), key=lambda kv: (kv[1], -port_count.get(kv[0], 0)))[0] if ev else ''

    links = {}
    for (a, b), ev in seen_from.items():
        pair = tuple(sorted((a, b)))
        if pair in links:
            continue
        rev = seen_from.get((b, a))
        x, y = pair
        ex, ey = (ev, rev) if a == x else (rev, ev)
        last = max(ev['lastSeen'], rev['lastSeen'] if rev else 0)
        ap, bp = best_port(ex), best_port(ey)
        links[pair] = {'a': x, 'b': y, 'aPort': ap, 'bPort': bp, 'pairs': [{'aPort': ap, 'bPort': bp}], 'source': 'mac',
                       'confirmed': rev is not None, 'endpoint': False, 'lastSeen': last}

    # 2) LLDP/CDP -- 같은 두 장비면 MAC 추정보다 우선
    # 이중화(2026-12-27): 두 장비 사이 케이블이 여러 개면(스택 1번·2번에서 하나씩, STP가 한쪽을 막는
    # 구성 등) LLDP가 포트마다 한 줄씩 알려 준다. 지도에는 선 하나만 그리되(aPort/bPort = 대표 포트),
    # pairs에 모든 포트 짝을 담아 포트맵에서 대기 포트까지 연결 포트로 표시한다.
    lldp_rows = drop_relayed_lldp([dict(r, local_port=lldp_port_name(r.get('local_port')),
                                        remote_port=lldp_port_name(r.get('remote_port'))) for r in lldp_rows])
    lldp_seen = {}
    for r in sorted(lldp_rows, key=lambda r: (str(r.get('local_port') or ''), str(r.get('remote_port') or ''))):
        a, b = r.get('from_device_id'), r.get('to_device_id')
        if a not in dev or b not in dev or a == b:
            continue
        lldp_seen.setdefault((a, b), []).append(r)
    for (a, b) in lldp_seen:
        x, y = pair = tuple(sorted((a, b)))
        if (links.get(pair) or {}).get('source') == 'lldp':
            continue
        xy_rows, yx_rows = lldp_seen.get((x, y)) or [], lldp_seen.get((y, x)) or []
        xy, yx = (xy_rows or [{}])[0], (yx_rows or [{}])[0]
        # 각 장비 쪽 포트: 그 장비가 직접 알려준 값(local_port)이 먼저, 없으면 상대가 본 값(remote_port)
        x_port = xy.get('local_port') or yx.get('remote_port') or ''
        y_port = yx.get('local_port') or xy.get('remote_port') or ''
        pairs = []
        for xp, yp in ([(r.get('local_port') or '', r.get('remote_port') or '') for r in xy_rows]
                       + [(r.get('remote_port') or '', r.get('local_port') or '') for r in yx_rows]):
            if (xp or yp) and {'aPort': xp, 'bPort': yp} not in pairs:
                pairs.append({'aPort': xp, 'bPort': yp})
        links[pair] = {'a': x, 'b': y, 'aPort': x_port, 'bPort': y_port, 'pairs': pairs, 'source': 'lldp',
                       'confirmed': bool(xy_rows) and bool(yx_rows), 'endpoint': False,
                       'lastSeen': max([r.get('discovered_at') or 0 for r in xy_rows + yx_rows] or [0])}

    # 스위치끼리 잇는 포트(여기 보이는 MAC은 그 너머 장비라 서버 연결 판단에서 뺀다)
    trunk = set()
    for l in links.values():
        for p in l.get('pairs') or [{'aPort': l['aPort'], 'bPort': l['bPort']}]:
            if p['aPort']:
                trunk.add((l['a'], p['aPort']))
            if p['bPort']:
                trunk.add((l['b'], p['bPort']))

    # 지도·포트맵에는 실제 포트 이름으로(Junos ge-0/0/0.0 -> ge-0/0/0). trunk는 위에서 원래 이름으로 이미 만듦.
    for l in links.values():
        l['aPort'], l['bPort'] = phys_port_name(l['aPort']), phys_port_name(l['bPort'])
        if l.get('pairs'):
            l['pairs'] = [{'aPort': phys_port_name(p['aPort']), 'bPort': phys_port_name(p['bPort'])} for p in l['pairs']]

    # 3) 서버·DB·설비 장비를 스위치에
    for did, d in dev.items():
        if did in net_ids:
            continue
        macs = own_macs(did)
        if not macs:
            continue
        cands = [(port_count[(a, port)], -seen, a, port, seen) for a, port, m, seen in rows
                 if m in macs and (a, port) not in trunk and port_count[(a, port)] <= ENDPOINT_MAX_MACS]
        if not cands:
            continue
        cands.sort()
        _, _, a, port, seen = cands[0]
        pair = tuple(sorted((a, did)))
        if pair in links:
            continue
        links[pair] = {'a': a, 'b': did, 'aPort': port, 'bPort': '', 'source': 'mac',
                       'confirmed': False, 'endpoint': True, 'lastSeen': seen}

    out = []
    for l in links.values():
        l['stale'] = bool(l['lastSeen']) and now_ms - l['lastSeen'] > STALE_MS
        out.append(l)
    out.sort(key=lambda l: (l['a'], l['b']))
    return out


def compute_switch_pcs(devices, mac_rows, arp_rows, links, identities, pcs, pc_status, now_ms=None):
    """스위치별로 그 아래(스위치끼리 잇는 포트가 아닌 포트)에서 본 단말 수와 PC 에이전트 요약.

    같은 MAC이 여러 스위치에 보이면(상위 스위치는 하위 스위치 너머의 MAC도 배운다) 그 MAC이
    보인 포트에 MAC 수가 가장 적은 쪽(가장 가까운 쪽) 하나에만 센다. 등록된 장비(스위치·서버)
    자신의 MAC은 빼고, 하루 넘게 안 보인 MAC도 뺀다.
    pcs: [{id, mac, ip, online}], pc_status: {pc_id: 'crit'|'warn'|'good'}
    반환: {switch_id: {endpoints, ports, agents, online, crit, warn}}"""
    now_ms = now_ms if now_ms is not None else int(time.time() * 1000)
    net_ids = {d['id'] for d in devices if d.get('category') == 'net'}
    ip_mac = {}
    for r in sorted(arp_rows, key=lambda r: r.get('last_seen') or 0):
        m = _norm_mac(r.get('mac'))
        if m and r.get('ip'):
            ip_mac[r['ip']] = m
    device_macs, switch_blocks = set(), set()
    for d in devices:
        own = {ip_mac[d['ip']]} if d.get('ip') in ip_mac else set()
        own |= _ident_macs(identities.get(d['id']))
        device_macs |= own
        if d['id'] in net_ids:
            switch_blocks |= {_block(x) for x in own}
    trunk = set()
    for l in links:
        if l.get('endpoint'):
            continue
        for side, port in (('a', 'aPort'), ('b', 'bPort')):
            if l.get(port):
                trunk.add((l[side], l[port]))
    port_count, rows = {}, []
    for r in mac_rows:
        m = _norm_mac(r.get('mac'))
        seen = r.get('last_seen') or 0
        if not m or r.get('device_id') not in net_ids or now_ms - seen > PC_FRESH_MS:
            continue
        key = (r['device_id'], str(r.get('if_name') or ''))
        port_count[key] = port_count.get(key, 0) + 1
        if key in trunk or m in device_macs or _block(m) in switch_blocks:
            continue
        rows.append((key, m, seen))
    best = {}
    for key, m, seen in rows:
        cand = (port_count[key], -seen, key)
        if m not in best or cand < best[m]:
            best[m] = cand
    out = {}
    for m, (_, _, (sw, port)) in best.items():
        o = out.setdefault(sw, {'endpoints': 0, 'ports': set(), 'agents': 0, 'online': 0, 'crit': 0, 'warn': 0})
        o['endpoints'] += 1
        o['ports'].add(port)
    for pc in pcs:
        macs = {x for x in (_norm_mac(pc.get('mac')), ip_mac.get(pc.get('ip'))) if x}
        sw = next((best[x][2][0] for x in macs if x in best), None)
        if not sw:
            continue
        o = out[sw]
        o['agents'] += 1
        o['online'] += 1 if pc.get('online') else 0
        st = pc_status.get(pc.get('id'))
        if st in ('crit', 'warn'):
            o[st] += 1
    for o in out.values():
        o['ports'] = len(o['ports'])
    return out


def classify_port_macs(device_id, entries, devices, mac_rows, links, owners):
    """포트맵 "직접 연결만"(2026-12-29 현장 "포트맵에서 스위치 맥, ip 여러개가 보이는데 물리적인 연결된
    장비만 볼수 있게"): 스위치 MAC 표는 "이 포트에 꽂힌 장비"가 아니라 "이 포트 쪽에서 들어온 모든
    장비"라서, 스위치끼리 잇는 포트에는 상대 스위치 너머의 장비가 모두 쌓인다. 각 MAC에 그 포트 너머에
    있는지(beyond)를 붙여 화면이 기본으로 숨기고 "전체 보기"로만 펼치게 한다(지우지 않음).

    - 스위치끼리 잇는 포트(LLDP 또는 MAC 표 추정 연결): 연결된 상대 스위치 자신의 MAC만 직접, 나머지는
      beyond={'via': [상대 장비 id...]}.
    - 다른 네트워크 장비의 MAC인데 이 포트로 그 장비와 이어진 연결이 없으면(그 장비는 다른 스위치에 더
      가깝게 붙어 있음) beyond={}.
    - 그 밖의 MAC: 같은 MAC이 다른 스위치의 (스위치끼리 잇지 않는) 포트에서 MAC 수가 더 적게(더 가깝게)
      보이면 beyond={'dev': 그 장비 id, 'port': 그 포트}. 같으면 어느 쪽인지 모르므로 숨기지 않는다.
    entries를 직접 고친다. owners: net_mac_owners() 결과."""
    net_ids = {d['id'] for d in devices if d.get('category') == 'net'}
    trunk, linked = {}, {}
    for l in links or []:
        if l.get('endpoint'):
            continue
        for p in l.get('pairs') or [{'aPort': l.get('aPort'), 'bPort': l.get('bPort')}]:
            for me, peer, port in ((l['a'], l['b'], p.get('aPort')), (l['b'], l['a'], p.get('bPort'))):
                port = phys_port_name(port or '')
                linked.setdefault(me, {}).setdefault(peer, set()).add(port)
                if port:
                    trunk.setdefault((me, port), set()).add(peer)
    port_count, rows = {}, []
    for r in mac_rows or []:
        m = _norm_mac(r.get('mac'))
        if not m or r.get('device_id') not in net_ids:
            continue
        key = (r['device_id'], phys_port_name(str(r.get('if_name') or '')))
        port_count[key] = port_count.get(key, 0) + 1
        rows.append((key, m))
    best = {}
    for key, m in rows:
        if key in trunk:
            continue
        cand = (port_count[key], key)
        if m not in best or cand < best[m]:
            best[m] = cand
    for e in entries:
        m = _norm_mac(e.get('mac'))
        key = (device_id, phys_port_name(str(e.get('if_name') or '')))
        peers = trunk.get(key)
        owner = (owners or {}).get(m) if m else None
        if owner and owner != device_id:
            sides = linked.get(device_id, {}).get(owner)
            # 이 포트로 이어진 연결이 있거나, 이쪽 포트를 모르는 연결이면서 이 포트가 다른 스위치로 가는
            # 포트도 아니면 직접 연결로 본다
            if sides is not None and (key[1] in sides or ('' in sides and not (peers or set()) - {owner})):
                continue
            e['beyond'] = {'via': sorted(peers)} if peers else {}
        elif peers:
            e['beyond'] = {'via': sorted(peers)}
        elif m in best:
            cnt, (bdev, bport) = best[m]
            if (bdev, bport) != key and cnt < port_count.get(key, 0):
                e['beyond'] = {'dev': bdev, 'port': bport}
    return entries


def classify_device_macs(device_id, entries, owners):
    """API용: 저장된 자료와 60초 재사용 연결 목록으로 classify_port_macs."""
    import storage
    devices, macs, _arps, _lldp, _ids = storage.load_topology_sources()
    return classify_port_macs(device_id, entries, devices, macs, discovered_links(), owners)


def _pc_inputs():
    import storage
    from collector import pc_agents
    now_ms = int(time.time() * 1000)
    pcs = []
    for row in storage.list_pc_agents():
        rep, ts, ip = pc_agents.latest(row)
        mac = ((rep or {}).get('net') or {}).get('mac') or row.get('mac')
        pcs.append({'id': row['id'], 'mac': mac, 'ip': ip or row.get('ip'),
                    'online': bool(ts and now_ms - ts <= pc_agents.ONLINE_WINDOW_SEC * 1000)})
    return pcs, storage.pc_security_statuses()


def summary(force=False):
    """{'links': [...], 'pcs': {switch_id: {...}}} -- 60초 재사용."""
    now = time.time()
    with _lock:
        if not force and now - _cache['at'] < CACHE_SEC:
            return {'links': _cache['links'], 'pcs': _cache['pcs']}
    import storage
    try:
        devices, macs, arps, lldp_rows, identities = storage.load_topology_sources()
        links = compute_links(devices, macs, arps, lldp_rows, identities)
    except Exception:
        return {'links': _cache['links'], 'pcs': _cache['pcs']}
    try:
        pcs, statuses = _pc_inputs()
        pc_summary = compute_switch_pcs(devices, macs, arps, links, identities, pcs, statuses)
    except Exception:
        pc_summary = _cache['pcs']
    with _lock:
        _cache.update(at=now, links=links, pcs=pc_summary)
    return {'links': links, 'pcs': pc_summary}


def discovered_links(force=False):
    return summary(force)['links']


def switch_pcs(force=False):
    return summary(force)['pcs']
