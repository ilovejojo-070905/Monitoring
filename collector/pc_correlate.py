"""여러 PC 동시 이상 분석 (PC 찾기 3단계, 2026-12-10).

한 PC만 보면 "이 PC가 느리다"까지만 알 수 있지만, 같은 스위치에 붙은 여러 PC가
같은 시간에 게이트웨이 응답이 나빠졌다면 원인은 PC가 아니라 그 스위치/상위 연결일
가능성이 크다. 반대로 서로 다른 스위치의 PC들이 한꺼번에 나빠졌다면 코어/게이트웨이/
인터넷 같은 공통 구간을 의심한다.

- PC -> 연결 스위치: PC 에이전트가 알려준 MAC을 스위치 MAC 테이블에서 찾아(1단계와
  같은 접속 포트 선택 규칙) 5분마다 다시 계산해 메모리에 둔다(500대 = 500번의 가벼운 조회).
- 판단 대상은 "지금 온라인인 PC" -- 게이트웨이 손실/지연(또는 최근 15분 안의 네트워크
  이상 기록)을 네트워크 증상으로, CPU·메모리·디스크 90% 이상을 PC 자체 증상으로 본다.
- 스케줄러가 5분마다 analyze()를 돌려 묶음(cluster)이 생기면 이벤트(인시던트)로 남긴다.
"""
import threading
import time

import storage
from collector import pc_agents, pc_locator, state

LOC_REFRESH_SEC = 300
CLUSTER_MIN_PCS = 3          # 같은 스위치에서 이 이상 동시에 이상이면 묶음
CLUSTER_MIN_RATIO = 0.3      # 그리고 그 스위치 온라인 PC의 30% 이상
COMMON_MIN_PCS = 5           # 서로 다른 스위치 3곳 이상에서 이만큼 동시에 이상이면 공통 구간
COMMON_MIN_SWITCHES = 3
RECENT_NET_EVENT_SEC = 900
ALERT_REPEAT_SEC = 3600

_LOCK = threading.Lock()
_LOC = {}            # pc_id -> {'switchId','switchName','ifName','at'}
_LOC_AT = 0
_ALERTED = {}        # cluster key -> ms
_CACHE = {'at': 0, 'data': None}


def refresh_locations(now_ms=None, force=False):
    global _LOC_AT
    now_ms = now_ms or int(time.time() * 1000)
    if not force and now_ms - _LOC_AT < LOC_REFRESH_SEC * 1000:
        return
    new = {}
    for r in storage.list_pc_agents():
        mac = r.get('mac')
        if not mac:
            continue
        locs = storage.find_mac_locations(mac)
        best, _ = pc_locator.choose_access_location(locs)
        if best:
            ent = state.LIVE.get(best['device_id']) or {}
            new[r['id']] = {'switchId': best['device_id'], 'switchName': ent.get('name') or best['device_name'],
                            'ifName': best.get('if_name'), 'at': now_ms}
    with _LOCK:
        _LOC.clear()
        _LOC.update(new)
        _LOC_AT = now_ms


def location_of(pc_id):
    with _LOCK:
        return dict(_LOC[pc_id]) if pc_id in _LOC else None


def symptoms(s, recent_net_event=False):
    """PC 요약 -> (네트워크 증상 목록, PC 자체 증상 목록)."""
    net, local = [], []
    if s.get('gwLoss'):
        net.append(f"게이트웨이 손실 {s['gwLoss']:.0f}%")
    elif s.get('gwMs') is not None and s['gwMs'] > pc_agents.GW_SLOW_MS:
        net.append(f"게이트웨이 {s['gwMs']:.0f}ms")
    elif recent_net_event:
        net.append('최근 15분 안에 게이트웨이 응답 이상 기록')
    if s.get('wireless') and s.get('wifiSignal') is not None and s['wifiSignal'] < pc_agents.WIFI_WEAK_PCT:
        local.append(f"무선 신호 {s['wifiSignal']:.0f}%")
    for key, label, warn in (('cpu', 'CPU', pc_agents.CPU_WARN), ('mem', '메모리', pc_agents.MEM_WARN),
                             ('diskBusy', '디스크', pc_agents.DISK_BUSY_WARN)):
        v = s.get(key)
        if v is not None and v >= warn:
            local.append(f'{label} {v:.0f}%')
    return net, local


def analyze(now_ms=None, summaries=None, recent_net_pcs=None):
    """-> {at, counts, clusters:[...], slowNow:[...]}. summaries/recent_net_pcs는 테스트용 주입."""
    now_ms = now_ms or int(time.time() * 1000)
    if summaries is None:
        refresh_locations(now_ms)
        summaries = pc_agents.list_summaries(now_ms)
    if recent_net_pcs is None:
        recent_net_pcs = _recent_network_event_pcs(now_ms)
    online = [s for s in summaries if s.get('online')]
    per_switch_online, per_switch_bad = {}, {}
    slow = []
    net_bad = []
    for s in online:
        loc = location_of(s['id'])
        sw = loc['switchId'] if loc else None
        per_switch_online[sw] = per_switch_online.get(sw, 0) + 1
        net, local = symptoms(s, s['id'] in recent_net_pcs)
        if net or local:
            slow.append({'id': s['id'], 'hostname': s.get('hostname'), 'user': s.get('user'), 'ip': s.get('ip'),
                         'switchName': loc['switchName'] if loc else None, 'ifName': loc['ifName'] if loc else None,
                         'network': net, 'local': local})
        if net:
            net_bad.append(s)
            per_switch_bad.setdefault(sw, []).append(s)
    clusters = []
    for sw, pcs in per_switch_bad.items():
        if sw is None:
            continue
        n_on = per_switch_online.get(sw, 0)
        if len(pcs) >= CLUSTER_MIN_PCS and len(pcs) >= CLUSTER_MIN_RATIO * n_on:
            name = (location_of(pcs[0]['id']) or {}).get('switchName') or sw
            clusters.append({'type': 'switch', 'key': f'switch:{sw}', 'switchId': sw, 'switchName': name,
                             'count': len(pcs), 'online': n_on, 'pcs': [p.get('hostname') for p in pcs][:20],
                             'text': f'{name}에 연결된 PC {len(pcs)}대(온라인 {n_on}대 중)가 동시에 게이트웨이 응답 이상 '
                                     f'-> PC가 아니라 이 스위치 또는 상위 연결을 의심하세요.'})
    switches_hit = {(location_of(s['id']) or {}).get('switchId') for s in net_bad}
    if len(net_bad) >= COMMON_MIN_PCS and len([x for x in switches_hit if x]) >= COMMON_MIN_SWITCHES:
        clusters.append({'type': 'common', 'key': 'common', 'count': len(net_bad), 'switches': len([x for x in switches_hit if x]),
                         'pcs': [p.get('hostname') for p in net_bad][:20],
                         'text': f'서로 다른 스위치 {len([x for x in switches_hit if x])}곳의 PC {len(net_bad)}대가 동시에 게이트웨이 응답 이상 '
                                 f'-> 코어 스위치·게이트웨이(라우터)·인터넷 회선 같은 공통 구간을 의심하세요.'})
    slow.sort(key=lambda x: (-len(x['network']), -len(x['local'])))
    return {'at': now_ms, 'clusters': clusters, 'slowNow': slow[:50],
            'counts': {'total': len(summaries), 'online': len(online), 'slow': len(slow), 'network': len(net_bad)}}


def _recent_network_event_pcs(now_ms):
    since = now_ms - RECENT_NET_EVENT_SEC * 1000
    conn = storage.get_db()
    try:
        rows = conn.execute("SELECT DISTINCT pc_id FROM pc_events WHERE type='network' AND ts>=?", (since,)).fetchall()
        return {r['pc_id'] for r in rows}
    finally:
        conn.close()


def cached_analyze(max_age_sec=60):
    now_ms = int(time.time() * 1000)
    with _LOCK:
        if _CACHE['data'] and now_ms - _CACHE['at'] < max_age_sec * 1000:
            return _CACHE['data']
    data = analyze(now_ms)
    with _LOCK:
        _CACHE.update(at=now_ms, data=data)
    return data


def run_alert_job():
    """스케줄러 5분 작업: 묶음이 생기면 이벤트로 남긴다(같은 묶음은 1시간에 한 번)."""
    data = analyze()
    with _LOCK:
        _CACHE.update(at=data['at'], data=data)
    now_ms = data['at']
    for c in data['clusters']:
        if now_ms - _ALERTED.get(c['key'], 0) < ALERT_REPEAT_SEC * 1000:
            continue
        _ALERTED[c['key']] = now_ms
        msg = c['text'] + ' (PC: ' + ', '.join(x for x in c['pcs'][:8] if x) + (' 외' if len(c['pcs']) > 8 else '') + ')'
        if c['type'] == 'switch':
            storage.add_incident('warn', c['switchName'], '사용자 PC', msg, device_id=c['switchId'], event_type='PC_CLUSTER_SLOW')
        else:
            storage.add_incident('warn', '사용자 PC', '사용자 PC', msg)
    return data
