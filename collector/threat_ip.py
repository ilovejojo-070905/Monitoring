"""악성 IP 대조 (제로 트러스트 위협 인텔리전스, 2026-12-30).

외부와 주고받은 통신의 상대 IP를 악성으로 알려진 IP 목록과 비교한다.
- 보는 곳: 스위치/라우터가 보내는 Flow(NetFlow/sFlow), 이 서버 PC가 직접 맺은 연결(1분마다), PC 에이전트 1.10.0+(PC 안에서 비교해 찾은 것만 보냄).
- 목록: 공개 목록(관리자가 켰을 때만 하루 한 번 내려받는다. 이 서버가 본 IP는 밖으로 보내지 않는다)과 직접 입력한 목록.
- 우리 쪽에서 보낸 통신이 있을 때만 알린다. 밖에서 들어오기만 한 것(인터넷에 열린 포트에 흔한 스캔)은 기록만 한다.
- 막지는 않는다. 차단은 방화벽에서 한다. IPv4만 본다.
"""
import hashlib
import ipaddress
import json
import threading
import time
import urllib.request
from functools import lru_cache

import storage

SETTING_KEY = 'threat_ip'
EVENT_TYPE = 'THREAT_IP'
DAY_MS = 86400000
UPDATE_MS = DAY_MS
RETRY_MS = 3600000          # 제공처 요청: 1시간에 한 번보다 자주 받지 않는다
STALE_MS = 7 * DAY_MS
KEEP_MS = 90 * DAY_MS
MAX_BYTES = 5_000_000
MAX_MANUAL = 5000
MAX_PENDING = 5000
MAX_ALERTS_PER_CYCLE = 5
# 앞에 있는 것이 우선(같은 IP가 여러 목록에 있을 때)
SOURCES = {
    'manual': {'name': '직접 입력한 목록', 'level': 'crit'},
    'drop': {'name': 'Spamhaus DROP', 'level': 'crit', 'url': 'https://www.spamhaus.org/drop/drop_v4.json', 'home': 'https://www.spamhaus.org/drop/terms/',
             'desc': '범죄 조직이 통째로 쓰는 IP 대역 (© The Spamhaus Project)', 'min': 200},
    'ipsum': {'name': 'IPsum', 'level': 'warn', 'url': 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/5.txt', 'home': 'https://github.com/stamparm/ipsum',
              'desc': '차단 목록 5곳 이상에 오른 IP', 'min': 200},
}
PUBLIC = ('drop', 'ipsum')
_LOCK = threading.Lock()
_JOB = {'running': False}
_RETRY_AT = 0
_INDEX = None               # {접두사 길이: {네트워크 정수: 목록 이름}}
_IGNORED = frozenset()
_AGENT_LIST = None          # PC 에이전트에 줄 목록 {'rev', 'nets'}
_PENDING = {}
_SERVER = {'at': None, 'connections': 0}


class ThreatError(Exception):
    pass


# ------------------------------------------------------------- 설정과 목록
def _state():
    try:
        s = json.loads(storage.get_setting(SETTING_KEY) or '{}')
    except ValueError:
        s = {}
    s = s if isinstance(s, dict) else {}
    return {'public': bool(s.get('public')), 'alert': s.get('alert') is not False, 'ignored': s.get('ignored') or {}, 'errors': s.get('errors') or {}}


def _save(**changes):
    with _LOCK:
        s = dict(_state(), **changes)
        storage.set_setting(SETTING_KEY, json.dumps(s, ensure_ascii=False))
    return s


def _network(text):
    """'1.2.3.4' 또는 '1.2.3.0/24' -> 네트워크. 사설/예약 대역과 너무 넓은 대역은 ValueError(내부 통신이 전부 걸리는 사고 방지)."""
    net = ipaddress.ip_network(text, strict=False)
    if net.version != 4:
        raise ValueError('IPv4 주소만 넣을 수 있습니다')
    if net.prefixlen < 8:
        raise ValueError('너무 넓은 대역입니다 (/8 이상만 가능)')
    if not net.is_global or net.is_multicast:
        raise ValueError('사설 IP나 예약된 대역은 넣을 수 없습니다')
    return net


def parse_public(source, text):
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if source == 'drop':
            try:
                line = json.loads(line).get('cidr') or ''
            except (ValueError, AttributeError):
                continue
        if not line or line[0] in '#;':
            continue
        try:
            out.add(str(_network(line.split()[0])))
        except ValueError:
            continue
    return sorted(out)


def parse_manual(text):
    """한 줄에 하나, # 뒤는 메모 -> [네트워크]. 틀린 줄이 있으면 줄 번호와 함께 ThreatError."""
    out = []
    for n, line in enumerate(str(text or '').splitlines(), 1):
        item = line.split('#')[0].strip()
        if not item:
            continue
        try:
            out.append(str(_network(item)))
        except ValueError as e:
            why = str(e) if '습니다' in str(e) or '가능' in str(e) else 'IP 주소 형식이 아닙니다 (예: 203.0.113.5 또는 198.51.100.0/24)'
            raise ThreatError(f'{n}번째 줄 "{item[:40]}": {why}')
    if len(out) > MAX_MANUAL:
        raise ThreatError(f'한 번에 {MAX_MANUAL:,}개까지 넣을 수 있습니다')
    return sorted(set(out))


def save_manual(text):
    nets = parse_manual(text)
    text = str(text or '').strip()
    if len(text) > 500_000:
        raise ThreatError('목록이 너무 깁니다')
    storage.threat_list_save('manual', nets, text, int(time.time() * 1000)) if nets else storage.threat_list_delete('manual')
    reload()
    return len(nets)


def _download(source):
    req = urllib.request.Request(SOURCES[source]['url'], headers={'User-Agent': 'threat-list-check'})
    with urllib.request.urlopen(req, timeout=20) as r:
        if not r.geturl().startswith('https://'):
            raise ThreatError('안전하지 않은 주소로 옮겨졌습니다')
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ThreatError('목록이 예상보다 큽니다')
    return data.decode('utf-8', 'replace')


def update(now_ms=None):
    """공개 목록을 내려받는다. 실패하거나 내용이 이상하면 그 목록은 예전 것을 그대로 쓴다."""
    now_ms = now_ms or int(time.time() * 1000)
    have, errors = {x['source']: x for x in storage.threat_list_heads()}, dict(_state()['errors'])
    for s in PUBLIC:
        if s in have and now_ms - have[s]['fetched_at'] < RETRY_MS:
            continue
        try:
            nets = parse_public(s, _download(s))
            if len(nets) < SOURCES[s]['min']:
                raise ThreatError('받은 내용이 목록 형식이 아닙니다')
            if not _state()['public']:          # 받는 동안 관리자가 껐다
                return
            storage.threat_list_save(s, nets, None, now_ms)
            errors.pop(s, None)
        except Exception as e:
            errors[s] = {'at': now_ms, 'why': str(e) if isinstance(e, ThreatError) else f'내려받지 못했습니다 ({getattr(e, "reason", None) or type(e).__name__})'}
    _save(errors=errors)
    reload()


def start():
    with _LOCK:
        if _JOB['running']:
            return False
        _JOB['running'] = True

    def work():
        try:
            update()
        except Exception:
            from applog import app_logger
            app_logger.exception('threat_ip update')
        finally:
            _JOB['running'] = False
    threading.Thread(target=work, name='threat-list', daemon=True).start()
    return True


def set_settings(public, alert):
    before = _state()
    _save(public=bool(public), alert=bool(alert), **({} if public else {'errors': {}}))
    if public and not before['public']:
        start()
    elif not public:
        for s in PUBLIC:
            storage.threat_list_delete(s)
        reload()


def set_ignored(ip, by, reason):
    """이 IP는 문제가 아니라고 표시(reason=None이면 되돌린다)."""
    try:
        ip = str(ipaddress.IPv4Address(str(ip).strip()))
    except ValueError:
        raise ThreatError('IP 주소가 올바르지 않습니다')
    ignored = {k: v for k, v in _state()['ignored'].items() if k != ip}
    if reason:
        ignored[ip] = {'by': by, 'reason': str(reason)[:200], 'at': int(time.time() * 1000)}
    _save(ignored=ignored)
    reload()
    _close_quiet(int(time.time() * 1000))
    return ip


# ------------------------------------------------------------- 대조
def reload():
    global _INDEX, _IGNORED, _AGENT_LIST
    _AGENT_LIST = None
    index = {}
    lists = storage.threat_lists()
    for s in reversed(list(SOURCES)):
        for n in lists.get(s, ()):
            addr, _, plen = n.partition('/')
            index.setdefault(int(plen or 32), {})[int(ipaddress.IPv4Address(addr))] = s
    _INDEX, _IGNORED = index, frozenset(_state()['ignored'])
    _match.cache_clear()


@lru_cache(maxsize=65536)
def _match(ip):
    try:
        v = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return None
    for order in SOURCES:
        for plen, nets in (_INDEX or {}).items():
            if nets.get(v >> (32 - plen) << (32 - plen)) == order:
                return order
    return None


def observe(src, dst, nbytes, ts, detail, via='flow'):
    """통신 하나(src가 dst로 보냄). 목록에 없으면 바로 끝난다."""
    if not _INDEX:
        return
    s = _match(dst)
    local, remote, sent = src, dst, True
    if not s:
        s = _match(src)
        local, remote, sent = dst, src, False
    if not s:
        return
    with _LOCK:
        p = _PENDING.get((local, remote))
        if p is None:
            if len(_PENDING) >= MAX_PENDING:
                return
            p = _PENDING[(local, remote)] = {'source': s, 'via': via, 'detail': detail, 'sent': False, 'bytes': 0, 'first': ts, 'last': ts}
        p['sent'] = p['sent'] or sent
        p['bytes'] += nbytes or 0
        p['last'] = max(p['last'], ts)
        if via != 'flow':         # 프로그램 이름을 아는 쪽이 더 쓸모 있다
            p['via'], p['detail'] = via, detail


def agent_list():
    """PC 에이전트가 PC 안에서 비교할 목록 {'rev', 'nets'}. 비어 있으면 rev=None. 예외로 둔 IP는 여기로 돌아와도 observe_pc에서 버려진다."""
    global _AGENT_LIST
    if _INDEX is None:
        reload()
    if _AGENT_LIST is None:
        nets = sorted({n for ns in storage.threat_lists().values() for n in ns})
        nets = [n[:-3] if n.endswith('/32') else n for n in nets]
        _AGENT_LIST = {'rev': hashlib.sha256('\n'.join(nets).encode()).hexdigest()[:16] if nets else None, 'nets': nets}
    return _AGENT_LIST


def _agents():
    """PC 안에서 악성 IP를 비교하고 있는 PC 수"""
    from collector import pc_watch
    return sum(1 for p in storage.list_pc_agents() if pc_watch.supported(p.get('agent_version'))) if pc_watch.get_settings()['threat'] else 0


def observe_pc(data, remote_ip, ts):
    """PC 에이전트가 찾은 통신. 서버의 목록으로 다시 맞춰 본다."""
    if not isinstance(data, dict):
        return
    local, remote = str(data.get('local') or remote_ip)[:45], str(data.get('remote') or '')[:45]
    try:
        ipaddress.IPv4Address(local)
    except ValueError:
        return
    a, b = (remote, local) if data.get('inbound') else (local, remote)
    observe(a, b, 0, ts, str(data.get('process') or '')[:100] or None, 'pc')


def check_server(now_ms):
    """이 서버 PC가 지금 맺고 있는 외부 연결."""
    import psutil
    conns = psutil.net_connections('tcp4')
    listening = {c.laddr.port for c in conns if c.status == 'LISTEN'}
    n = 0
    for c in conns:
        if not c.raddr or c.status not in ('ESTABLISHED', 'SYN_SENT') or c.raddr.ip.startswith('127.'):
            continue
        n += 1
        if not _match(c.raddr.ip):
            continue
        try:
            name = psutil.Process(c.pid).name() if c.pid else None
        except psutil.Error:
            name = None
        a, b = (c.raddr.ip, c.laddr.ip) if c.laddr.port in listening else (c.laddr.ip, c.raddr.ip)
        observe(a, b, 0, now_ms, name, 'server')
    _SERVER.update(at=now_ms, connections=n)


def _names():
    """IP -> 보여줄 이름 (PC 에이전트, 등록 장비, 이 서버)"""
    from collector import device_trust
    out = {d['ip']: d['name'] for d in storage.load_devices() if d.get('ip')}
    out.update({p['ip']: p['hostname'] for p in storage.list_pc_agents() if p.get('ip') and p.get('hostname')})
    out.update({ip: 'InfraSight 서버' for ip in device_trust._own_addresses()})
    return out


def flush(now_ms):
    """모아 둔 것을 저장하고 새로 생긴 것을 알린다."""
    global _PENDING
    with _LOCK:
        pending, _PENDING = _PENDING, {}
    hits = {k: v for k, v in pending.items() if k[1] not in _IGNORED}
    if not hits:
        return
    before = storage.threat_hits_save([(l, r, v) for (l, r), v in hits.items()])
    if not _state()['alert']:
        return
    by_local, fresh = {}, set()
    for (local, remote), v in hits.items():
        if v['sent']:
            by_local.setdefault(local, []).append((SOURCES[v['source']]['level'] != 'crit', remote, v))
            if (before.get((local, remote)) or 0) < now_ms - DAY_MS:
                fresh.add(local)
    if len(fresh) > MAX_ALERTS_PER_CYCLE:
        storage.add_incident('crit', 'InfraSight 보안', 'SECURITY', f'[보안] 기기 {len(fresh)}대가 악성으로 알려진 IP와 통신했습니다 -- 네트워크 보안 → 악성 IP 통신에서 확인하세요',
                             device_id='threat:many', event_type=EVENT_TYPE)
        return
    names = _names() if by_local else {}
    for local, items in by_local.items():
        if local not in fresh and not storage.has_open_incident('threat:' + local, EVENT_TYPE):
            continue                # 사람이 이미 확인하고 닫은 것을 1분마다 다시 열지 않는다
        minor, remote, v = min(items, key=lambda x: x[:2])
        who = f'{names[local]} ({local})' if local in names else local
        storage.add_incident('warn' if minor else 'crit', 'InfraSight 보안', 'SECURITY',
                             f"[보안] 악성 IP 통신: {who} → {remote} [{SOURCES[v['source']]['name']}]" + (f" 프로그램 {v['detail']}" if v['via'] != 'flow' and v['detail'] else '')
                             + (f' 외 {len(items) - 1}곳' if len(items) > 1 else '') + ' -- 네트워크 보안 → 악성 IP 통신에서 확인하세요',
                             device_id='threat:' + local, event_type=EVENT_TYPE)


def _close_quiet(now_ms):
    """하루 동안 다시 통신하지 않았거나 모두 예외로 표시했으면 알림을 닫는다."""
    is_open = [i['device_id'] for i in storage.load_open_incidents() if i['event_type'] == EVENT_TYPE]
    if not is_open:
        return
    active = {h['local_ip'] for h in storage.threat_hits(now_ms - DAY_MS) if (h['last_sent'] or 0) >= now_ms - DAY_MS and h['remote_ip'] not in _IGNORED}
    for did in is_open:
        if did.split(':', 1)[1] not in active and not (did == 'threat:many' and active):
            storage.add_incident('info', 'InfraSight 보안', 'SECURITY', '[보안] 악성 IP 통신 알림을 닫았습니다 (하루 동안 다시 보이지 않았거나 예외로 표시함)', device_id=did, event_type=EVENT_TYPE, _no_alert=True)


def tick(now_ms=None):
    """1분마다."""
    global _RETRY_AT
    now_ms = now_ms or int(time.time() * 1000)
    if _INDEX is None:
        reload()
    if _state()['public'] and now_ms >= _RETRY_AT:
        at = {x['source']: x['fetched_at'] for x in storage.threat_list_heads()}
        if any(now_ms - at.get(s, 0) >= UPDATE_MS for s in PUBLIC):
            _RETRY_AT = now_ms + RETRY_MS
            start()
    if _INDEX:
        check_server(now_ms)
        flush(now_ms)
    _close_quiet(now_ms)


# ------------------------------------------------------------- 조회
def status(now_ms=None, admin=False):
    now_ms = now_ms or int(time.time() * 1000)
    s, heads = _state(), {x['source']: x for x in storage.threat_list_heads()}
    names, devs = _names(), {d['id']: d['name'] for d in storage.load_devices()}
    hits = []
    for h in storage.threat_hits(now_ms - KEEP_MS):
        ig = s['ignored'].get(h['remote_ip'])
        src = SOURCES.get(h['source']) or {'name': h['source'], 'level': 'warn'}
        hits.append({'local': h['local_ip'], 'name': names.get(h['local_ip']), 'remote': h['remote_ip'], 'list': src['name'], 'via': h['via'],
                     'detail': h['detail'] if h['via'] != 'flow' else devs.get(h['detail'], str(h['detail'] or '').replace('unknown:', '')),
                     'sent': bool(h['last_sent']), 'bytes': h['bytes'], 'firstSeen': h['first_seen'], 'lastSeen': h['last_seen'], 'lastSent': h['last_sent'], 'ignored': ig,
                     'status': 'ignored' if ig else src['level'] if h['last_sent'] else 'in'})
    rank = {'crit': 0, 'warn': 1, 'in': 2, 'ignored': 3}
    hits.sort(key=lambda h: (rank[h['status']], -h['lastSeen']))
    recent = [h for h in hits if h['status'] in ('crit', 'warn') and h['lastSent'] >= now_ms - DAY_MS]
    flows = [f for f in storage.load_flow_status() if f['recordCount'] and f['lastSeenAt'] >= now_ms - DAY_MS]
    lists = [{'key': k, 'name': v['name'], 'desc': v.get('desc'), 'home': v.get('home'), 'count': (heads.get(k) or {}).get('count', 0),
              'fetchedAt': (heads.get(k) or {}).get('fetched_at'), 'error': s['errors'].get(k)} for k, v in SOURCES.items()]
    out = {'public': s['public'], 'alert': s['alert'], 'running': _JOB['running'], 'lists': lists, 'total': sum(x['count'] for x in lists), 'hits': hits[:1000],
           'recent': len(recent), 'recentCrit': sum(h['status'] == 'crit' for h in recent), 'exporters': len(flows), 'agents': _agents(), 'server': dict(_SERVER),
           'stale': bool(s['public'] and any(now_ms - (x['fetchedAt'] or 0) > STALE_MS for x in lists if x['key'] in PUBLIC))}
    if admin:
        out['manual'] = storage.threat_list_text('manual')
    return out
