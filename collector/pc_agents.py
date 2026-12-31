"""PC 에이전트 수신/판정 (PC 찾기 2단계, 2026-12-10).

사용자 요청: "사용자 PC 상태 때문에 문제가 발생할 수 있잖아 -- 이것까지 확인".
1단계(collector/pc_locator.py)가 네트워크 구간을 보고, 여기서는 PC 자신이 보내는
상태(CPU/메모리/디스크/무선/게이트웨이·DNS·인터넷 응답, 느려진 순간 기록, 전체
점검 결과)를 받아 저장하고 판정한다.

500대 규모 설계:
- 1분 보고는 메모리(_LATEST)에만 둔다(초당 약 8건을 매번 DB에 쓰면 수집기와 잠금 경쟁).
- PC마다 5분에 한 번 이력 한 줄 + 최신 상태를 DB에 반영(서버 재시작 후에도 마지막 상태가 남게).
- 느려진 순간 기록/점검 결과는 받는 즉시 DB에.
"""
import json
import threading
import time

import storage
from collector import report_clock

ONLINE_WINDOW_SEC = 180          # 이 안에 보고가 있으면 "온라인"
HISTORY_EVERY_SEC = 300
CHECK_REQUEST_TTL_SEC = 600      # "지금 점검" 요청이 이 시간 안에 실행 안 되면 버림
REPORT_INTERVAL_SEC = 60

_LOCK = threading.Lock()
_LATEST = {}          # pc_id -> {'report': dict, 'ts': ms, 'ip': str}
_LAST_HISTORY = {}    # pc_id -> ms
_CHECK_REQ = {}       # pc_id -> ms (요청 시각)

# ---- 에이전트 자동 업데이트 (2026-12-18, 500대 규모) ----
# 서버의 dist\InfraSightAgent.exe(패치/셋업이 갱신) 버전이 PC가 보고한 agentVersion보다 높으면,
# 1분 보고 응답에 update={version, sha256, size}를 실어 준다. 에이전트(1.5.0 이상)는
# POST /api/pc-agent/update로 받아 sha256을 확인한 뒤 스스로 교체한다. 500대가 한꺼번에
# 8MB씩 받지 않게 1분에 UPDATE_OFFERS_PER_MIN대까지만 안내하고, 안내한 PC는
# UPDATE_REOFFER_SEC 동안 다시 안내하지 않는다(그 사이 교체·재시작이 끝남).
AUTO_UPDATE_KEY = 'pc_agent_auto_update'
ROLLOUT_KEY = 'pc_agent_rollout'
UPDATE_OFFERS_PER_MIN = 20
UPDATE_REOFFER_SEC = 600
# 이 버전부터 에이전트가 자동 업데이트를 실제로 해낸다. 1.5.0/1.5.1은 교체 도우미가 예약 작업
# 종료와 함께 죽어 새 파일만 받고 끝나므로(30.15 실측) 안내하지 않는다 -- 10분마다 8MB만 헛받음.
AUTO_UPDATE_MIN_AGENT = (1, 5, 2)
# 이 버전부터 에이전트가 업데이트 서명을 확인한다(agent_signing.py). 서버의 exe에 올바른 서명이
# 없으면 안내해도 거부하므로 안내하지 않고, 화면에 "서명 없음"으로 보여준다.
SIGNED_UPDATE_MIN_AGENT = (1, 9, 0)
_BUILD_CACHE = {}
_OFFERED = {}         # pc_id -> 안내한 시각(초)
_OFFER_TIMES = []     # 최근 1분 안내 시각들


def parse_version(v):
    try:
        parts = [int(x) for x in str(v or '').strip().split('.')[:3]]
    except ValueError:
        return None
    if not parts:
        return None
    return tuple(parts + [0] * (3 - len(parts)))


def exe_file_version(data):
    """PyInstaller exe의 버전 리소스(VS_VERSIONINFO)에서 FileVersion 문자열을 읽는다."""
    key = 'FileVersion'.encode('utf-16-le') + b'\0\0'
    i = data.find(key)
    if i < 0:
        return None
    p = i + len(key)
    while data[p:p + 2] == b'\0\0' and p < i + len(key) + 8:
        p += 2
    j = p
    while j < p + 64 and data[j:j + 2] != b'\0\0':
        j += 2
    try:
        return data[p:j].decode('utf-16-le').strip() or None
    except UnicodeDecodeError:
        return None


def latest_build(exe_path):
    """서버가 배포 중인 에이전트 exe의 {version, sha256, size} -- 파일이 바뀔 때만 다시 계산."""
    import hashlib
    import os
    try:
        st = os.stat(exe_path)
    except OSError:
        return None
    try:
        sig_mtime = os.stat(exe_path + '.sig').st_mtime_ns
    except OSError:
        sig_mtime = None
    sig = (exe_path, st.st_mtime_ns, st.st_size, sig_mtime)
    cached = _BUILD_CACHE.get('v')
    if cached and cached[0] == sig:
        return cached[1]
    with open(exe_path, 'rb') as f:
        data = f.read()
    ver = exe_file_version(data)
    info = {'version': ver, 'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)} if parse_version(ver) else None
    if info:
        import agent_signing
        signed = agent_signing.read_sig_file(exe_path, ver, info['sha256'], info['size'])
        if signed:
            info['sig'] = signed
    _BUILD_CACHE['v'] = (sig, info)
    return info


def auto_update_enabled():
    return (storage.get_setting(AUTO_UPDATE_KEY) or '1') == '1'


def set_auto_update(enabled):
    storage.set_setting(AUTO_UPDATE_KEY, '1' if enabled else '0')


# 시험 PC 먼저 (2026-12-31): 새 에이전트가 서버에 올라오면 고른 PC에만 먼저 보내고, 관리자가 "모든 PC에 적용"을 눌러야
# 나머지에 나간다.
def rollout(exe_path=None):
    """{'pilotFirst': bool, 'pilots': [pc_id], 'approved': '1.9.2' 또는 None}"""
    try:
        r = json.loads(storage.get_setting(ROLLOUT_KEY) or 'null')
    except ValueError:
        r = None
    if isinstance(r, dict):
        return {'pilotFirst': bool(r.get('pilotFirst', True)), 'pilots': [str(p) for p in r.get('pilots') or []], 'approved': r.get('approved')}
    build = latest_build(exe_path) if exe_path else None
    # 서버와 새 에이전트가 한꺼번에 설치됐을 수도 있으니, PC들이 이미 쓰고 있는 가장 높은 버전까지만 적용된 것으로 본다
    used = max((v for v in (parse_version(p.get('agent_version')) for p in storage.list_pc_agents()) if v), default=None)
    approved = build['version'] if build else None
    if build and used and used < parse_version(build['version']):
        approved = '.'.join(map(str, used))
    r = {'pilotFirst': True, 'pilots': [], 'approved': approved}
    if build:
        storage.set_setting(ROLLOUT_KEY, json.dumps(r))
    return r


def set_rollout(exe_path, pilot_first=None, pilots=None, approve=False):
    r = rollout(exe_path)
    if pilot_first is not None:
        r['pilotFirst'] = bool(pilot_first)
    if pilots is not None:
        known = {p['id'] for p in storage.list_pc_agents()}
        r['pilots'] = [p for p in dict.fromkeys(map(str, pilots)) if p in known]
    if approve:
        build = latest_build(exe_path)
        r['approved'] = build['version'] if build else r['approved']
    storage.set_setting(ROLLOUT_KEY, json.dumps(r))
    reset_update_offers()
    return r


def held_version(exe_path):
    """시험 PC에만 보내고 있는 새 버전 또는 None."""
    build, r = latest_build(exe_path), rollout(exe_path)
    if not build or not r['pilotFirst'] or parse_version(build['version']) <= (parse_version(r['approved']) or (0,)):
        return None
    return build['version']


def update_offer(pc_id, agent_version, exe_path, now=None):
    """이 PC에게 지금 업데이트를 안내할지 -> {version, sha256, size} 또는 None."""
    if not auto_update_enabled():
        return None
    mine = parse_version(agent_version)
    if not mine or mine < AUTO_UPDATE_MIN_AGENT:
        return None
    build = latest_build(exe_path)
    if not build or parse_version(build['version']) <= mine:
        return None
    if mine >= SIGNED_UPDATE_MIN_AGENT and not build.get('sig'):
        return None
    if held_version(exe_path) and pc_id not in rollout(exe_path)['pilots']:
        return None
    now = now or time.time()
    with _LOCK:
        if now - _OFFERED.get(pc_id, 0) < UPDATE_REOFFER_SEC:
            return None
        _OFFER_TIMES[:] = [t for t in _OFFER_TIMES if now - t < 60]
        if len(_OFFER_TIMES) >= UPDATE_OFFERS_PER_MIN:
            return None
        _OFFER_TIMES.append(now)
        _OFFERED[pc_id] = now
    return dict(build)


def reset_update_offers():
    with _LOCK:
        _OFFERED.clear()
        _OFFER_TIMES.clear()


def version_summary(exe_path):
    """화면용: 배포 중인 버전, 버전별 PC 수, 자동 업데이트를 못 받는(1.5.0 미만) PC 수."""
    build = latest_build(exe_path)
    latest = parse_version(build['version']) if build else None
    counts, outdated, manual = {}, 0, 0
    for pc in storage.list_pc_agents():
        with _LOCK:
            rep = (_LATEST.get(pc['id']) or {}).get('report') or {}
        v = rep.get('agentVersion') or pc.get('agent_version') or '알 수 없음'
        counts[v] = counts.get(v, 0) + 1
        pv = parse_version(v)
        if latest and pv and pv < latest:
            outdated += 1
            if pv < AUTO_UPDATE_MIN_AGENT:
                manual += 1
    ro = rollout(exe_path)
    return {'latestVersion': build['version'] if build else None, 'autoUpdate': auto_update_enabled(),
            'signed': bool(build and build.get('sig')), 'held': held_version(exe_path), 'pilotFirst': ro['pilotFirst'],
            'pcs': [{'id': p['id'], 'hostname': p.get('hostname'), 'version': ((_LATEST.get(p['id']) or {}).get('report') or {}).get('agentVersion') or p.get('agent_version'),
                     'pilot': p['id'] in ro['pilots']} for p in storage.list_pc_agents()],
            'versions': dict(sorted(counts.items(), key=lambda kv: parse_version(kv[0]) or (0,), reverse=True)),
            'outdated': outdated, 'needsManual': manual,
            'minAutoVersion': '.'.join(map(str, AUTO_UPDATE_MIN_AGENT))}


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def history_row(report):
    cpu, mem, disk, net, lat = (report.get(k) or {} for k in ('cpu', 'mem', 'disk', 'net', 'lat'))
    wifi = (net.get('wifi') or {}) if isinstance(net, dict) else {}
    return {'cpu_avg': _num(cpu.get('avg')), 'cpu_max': _num(cpu.get('max')), 'mem_pct': _num(mem.get('pct')),
            'disk_busy': _num(disk.get('busyAvg')), 'gw_ms': _num(lat.get('gwMs')), 'gw_loss': _num(lat.get('gwLoss')),
            'srv_ms': _num(lat.get('srvMs')), 'inet_ms': _num(lat.get('inetMs')), 'wifi_signal': _num(wifi.get('signalPct'))}


def ingest_report(pc_row, report, remote_ip, now_ms=None):
    """에이전트 1분 보고 처리 -> 응답 dict({runCheck, intervalSec})."""
    now_ms = now_ms or int(time.time() * 1000)
    pc_id = pc_row['id']
    # 보안 상태(몇 시간에 한 번만 실림)는 따로 저장/판정 -- 1분 보고 스냅샷에는 넣지 않는다
    posture = report.pop('posture', None)
    if isinstance(posture, dict):
        try:
            from collector import pc_security
            pc_security.ingest(dict(pc_row, hostname=report.get('hostname') or pc_row.get('hostname')), posture, now_ms)
        except Exception as e:
            from applog import app_logger
            app_logger.warning('PC 보안 상태 처리 실패 (%s): %s', pc_id, e)
    net = report.get('net') or {}
    ip = net.get('ip') or remote_ip
    events = report.get('events') or []
    check = report.get('check')
    skew = _num(report.get('_clockSkewMs')) or 0   # 서버 시각 - PC 시각 (server.py가 넣어 줌)
    with _LOCK:
        _LATEST[pc_id] = {'report': report, 'ts': now_ms, 'ip': ip, 'remote': remote_ip}
        hist_due = now_ms - _LAST_HISTORY.get(pc_id, 0) >= HISTORY_EVERY_SEC * 1000
        if hist_due:
            _LAST_HISTORY[pc_id] = now_ms
        if check:
            _CHECK_REQ.pop(pc_id, None)
        req = _CHECK_REQ.get(pc_id)
        run_check = bool(req and now_ms - req <= CHECK_REQUEST_TTL_SEC * 1000)
        if req and not run_check:
            _CHECK_REQ.pop(pc_id, None)
    # 에이전트 버전이 바뀐 보고(자동 업데이트 직후)는 주기를 기다리지 않고 바로 DB에 남긴다 --
    # 그 사이 서버가 재시작되면 메모리에만 있던 새 버전이 사라져 목록에 예전 버전이 다시 보였다.
    ver_changed = bool(report.get('agentVersion')) and report.get('agentVersion') != pc_row.get('agent_version')
    if hist_due:
        storage.insert_pc_history(pc_id, now_ms, history_row(report))
    if hist_due or ver_changed:
        storage.save_pc_snapshot(pc_id, report.get('hostname') or pc_row.get('hostname'), net.get('mac') or pc_row.get('mac'),
                                 ip, report.get('os'), report.get('user'), report.get('agentVersion'), now_ms,
                                 json.dumps(report, ensure_ascii=False)[:20000])
    for ev in events[:20]:
        if not isinstance(ev, dict):
            continue
        # 이벤트 시각은 PC 시계 기준이라 시계가 틀린 PC면 보고 때 잰 차이만큼 서버 시각으로 옮긴다
        ev_ts = _num(ev.get('ts'))
        ev_ts = int(ev_ts + skew) if ev_ts else now_ms
        storage.insert_pc_event(pc_id, ev_ts, str(ev.get('type') or 'event')[:30],
                                str(ev.get('summary') or '')[:300], json.dumps(ev.get('detail') or {}, ensure_ascii=False)[:20000])
    if isinstance(check, dict):
        cj = json.dumps(check, ensure_ascii=False)[:60000]
        storage.save_pc_check(pc_id, now_ms, cj)
        storage.insert_pc_event(pc_id, now_ms, 'check', '전체 점검 실행', cj)
    return {'ok': True, 'runCheck': run_check, 'intervalSec': REPORT_INTERVAL_SEC}


def forget(pc_id):
    """목록에서 삭제된 PC의 메모리 상태도 비운다."""
    with _LOCK:
        _LATEST.pop(pc_id, None)
        _LAST_HISTORY.pop(pc_id, None)
        _CHECK_REQ.pop(pc_id, None)
    report_clock.forget('pc:' + pc_id)


def request_check(pc_id, now_ms=None):
    with _LOCK:
        _CHECK_REQ[pc_id] = now_ms or int(time.time() * 1000)


def check_pending(pc_id, now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    req = _CHECK_REQ.get(pc_id)
    return bool(req and now_ms - req <= CHECK_REQUEST_TTL_SEC * 1000)


def latest(pc_row):
    """(report dict, ts ms, ip) -- 메모리에 있으면 그것, 없으면 DB의 마지막 스냅샷."""
    with _LOCK:
        m = _LATEST.get(pc_row['id'])
    if m:
        return m['report'], m['ts'], m['ip']
    try:
        rep = json.loads(pc_row.get('last_report') or 'null')
    except Exception:
        rep = None
    return rep, pc_row.get('last_seen'), pc_row.get('ip')


def pcs_at(remote_ip, now_ms=None):
    """지금 이 주소에서 보고하고 있는 PC들의 id. 서버가 본 접속 주소만 쓴다 -- 보고 안의 IP는 PC가 적어 보낸 값이다."""
    now_ms = now_ms or int(time.time() * 1000)
    with _LOCK:
        return [k for k, v in _LATEST.items() if remote_ip and v.get('remote') == remote_ip and now_ms - v['ts'] <= ONLINE_WINDOW_SEC * 1000]


def summary(pc_row, events24h=0, now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    rep, ts, ip = latest(pc_row)
    rep = rep or {}
    cpu, mem, disk, net, lat = (rep.get(k) or {} for k in ('cpu', 'mem', 'disk', 'net', 'lat'))
    wifi = net.get('wifi') or None
    return {
        'id': pc_row['id'], 'hostname': rep.get('hostname') or pc_row.get('hostname'),
        'user': rep.get('user') or pc_row.get('username'), 'ip': ip, 'mac': net.get('mac') or pc_row.get('mac'),
        'os': rep.get('os') or pc_row.get('os'), 'agentVersion': rep.get('agentVersion') or pc_row.get('agent_version'),
        'lastSeen': ts, 'online': bool(ts and now_ms - ts <= ONLINE_WINDOW_SEC * 1000),
        'cpu': _num(cpu.get('avg')), 'mem': _num(mem.get('pct')), 'diskFreePct': _num(disk.get('sysFreePct')),
        'diskBusy': _num(disk.get('busyAvg')), 'linkMbps': _num(net.get('linkMbps')),
        'wifiSignal': _num((wifi or {}).get('signalPct')), 'wireless': bool(wifi),
        'gwMs': _num(lat.get('gwMs')), 'gwLoss': _num(lat.get('gwLoss')),
        'uptimeSec': _num(rep.get('uptimeSec')), 'events24h': events24h, 'lastCheckAt': pc_row.get('last_check_at'),
    }


def list_summaries(now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    counts = storage.count_pc_events_since(now_ms - 86400000)
    return [summary(r, counts.get(r['id'], 0), now_ms) for r in storage.list_pc_agents()]


def find_pc(ip=None, mac=None, hostname=None):
    """IP/MAC/이름으로 등록된 PC 찾기 (메모리 최신 IP 우선)."""
    rows = storage.list_pc_agents()
    with _LOCK:
        mem_ip = {k: v['ip'] for k, v in _LATEST.items()}
    for r in rows:
        if ip and (mem_ip.get(r['id']) or r.get('ip')) == ip:
            return r
    plain = lambda m: (m or '').replace('-', '').replace(':', '').replace('.', '').lower()
    for r in rows:
        if mac and plain(r.get('mac')) == plain(mac):      # 'AA-BB-..'로 보고해도 찾게
            return r
    for r in rows:
        if hostname and (r.get('hostname') or '').lower() == hostname.lower():
            return r
    return None


# --------------------------------------------------------------- 판정 --
CPU_WARN = 90
MEM_WARN = 90
DISK_BUSY_WARN = 90
DISK_FREE_WARN_PCT = 10
WIFI_WEAK_PCT = 40
GW_SLOW_MS = 50
DNS_SLOW_MS = 300
UPTIME_LONG_DAYS = 30


def _top_text(procs, key, unit):
    return ', '.join(f"{p.get('name')}({p.get(key):.0f}{unit})" for p in (procs or [])[:3] if _num(p.get(key)) is not None)


def assess_pc(report, ts, check=None, recent_events=None, now_ms=None):
    """PC 쪽 판정 -> [{level, title, detail, source:'pc'}]."""
    now_ms = now_ms or int(time.time() * 1000)
    out = []
    add = lambda level, title, detail='': out.append({'level': level, 'title': title, 'detail': detail, 'source': 'pc'})
    if not report:
        add('info', 'PC 에이전트 보고가 아직 없습니다', '설치 직후라면 1분 안에 들어옵니다.')
        return out
    age = (now_ms - ts) / 1000 if ts else None
    if age is not None and age > ONLINE_WINDOW_SEC:
        mins = int(age // 60)
        add('warn', f'PC 에이전트 보고가 {mins}분 전에 멈췄습니다' if mins < 1440 else f'PC 에이전트 보고가 {mins // 1440}일 전에 멈췄습니다',
            'PC가 꺼져 있거나 네트워크가 끊겼거나 에이전트가 중지된 상태입니다. 아래 값은 마지막 보고 기준입니다.')
    cpu, mem, disk, net, lat = (report.get(k) or {} for k in ('cpu', 'mem', 'disk', 'net', 'lat'))
    events = recent_events or []
    last_cpu_ev = next((e for e in events if e.get('type') == 'cpu'), None)
    top_cpu = (last_cpu_ev or {}).get('detail', {}).get('topCpu') if last_cpu_ev else None
    if (_num(cpu.get('avg')) or 0) >= CPU_WARN:
        add('warn', f"PC CPU 사용률이 {cpu['avg']:.0f}%로 높습니다",
            ('많이 쓰는 프로그램: ' + _top_text(top_cpu, 'cpu', '%')) if top_cpu else '백신 검사, Windows 업데이트, 무거운 프로그램이 원인인 경우가 많습니다.')
    if (_num(mem.get('pct')) or 0) >= MEM_WARN:
        add('warn', f"PC 메모리 사용률이 {mem['pct']:.0f}%입니다",
            '메모리가 부족하면 디스크를 대신 쓰면서 전체가 느려집니다. 브라우저 탭/프로그램을 정리하거나 메모리 증설을 검토하세요.')
    if (_num(disk.get('busyAvg')) or 0) >= DISK_BUSY_WARN:
        add('warn', f"디스크가 계속 바쁩니다 (사용 시간 {disk['busyAvg']:.0f}%)",
            '백신 검사·업데이트·대용량 복사 중이거나, 디스크가 노후했을 수 있습니다(HDD라면 SSD 교체 효과가 큼).')
    free = _num(disk.get('sysFreePct'))
    if free is not None and free < DISK_FREE_WARN_PCT:
        add('warn', f'시스템 드라이브(C:) 남은 공간이 {free:.0f}%뿐입니다', '공간이 부족하면 Windows 전체가 느려지고 업데이트가 실패합니다.')
    wifi = net.get('wifi') or None
    if wifi and _num(wifi.get('signalPct')) is not None and wifi['signalPct'] < WIFI_WEAK_PCT:
        add('warn', f"무선 신호가 약합니다 ({wifi['signalPct']:.0f}%)",
            f"AP와 거리가 멀거나 장애물/간섭이 있습니다. SSID: {wifi.get('ssid') or '-'}. 가능하면 유선 연결을 권장합니다.")
    link = _num(net.get('linkMbps'))
    if not wifi and link and link <= 100:
        add('warn', f'PC 랜카드가 {link:.0f}Mbps로 연결돼 있습니다', 'PC 쪽 케이블·랜카드 또는 벽면 단자 문제일 수 있습니다.')
    loss = _num(lat.get('gwLoss'))
    gw = _num(lat.get('gwMs'))
    if loss:
        add('warn', f'게이트웨이까지 패킷 손실 {loss:.0f}%', 'PC와 게이트웨이 사이 구간(무선/케이블/스위치)에서 끊김이 있습니다.')
    elif gw is not None and gw > GW_SLOW_MS:
        add('warn', f'게이트웨이 응답이 {gw:.0f}ms로 느립니다', '같은 사무실 안 구간은 보통 5ms 이하입니다. 무선 혼잡이나 PC 부하를 의심하세요.')
    if lat.get('inetOk') is False:
        add('info', '인터넷 테스트 주소에 연결하지 못했습니다', '인터넷이 끊겼거나, 회사 방화벽이 외부 테스트 주소(1.1.1.1:443)를 막는 정책일 수 있습니다.')
    up = _num(report.get('uptimeSec'))
    if up and up > UPTIME_LONG_DAYS * 86400:
        add('info', f'PC를 {int(up // 86400)}일째 재부팅하지 않았습니다', '오래 켜 두면 메모리 누수·업데이트 대기로 느려질 수 있습니다. 재부팅을 권장합니다.')
    if isinstance(check, dict):
        dns = check.get('dns') or {}
        if dns.get('ok') is False:
            add('crit', 'DNS 이름 조회가 실패합니다', f"DNS 서버: {', '.join(dns.get('servers') or []) or '-'} -- 사이트 이름으로 접속이 안 되는 원인입니다.")
        elif _num(dns.get('ms')) and dns['ms'] > DNS_SLOW_MS:
            add('warn', f"DNS 이름 조회가 {dns['ms']:.0f}ms로 느립니다", '웹 페이지가 처음 열릴 때마다 늦어집니다. DNS 서버 상태를 확인하세요.')
        if check.get('proxy', {}).get('enabled'):
            add('info', f"프록시를 사용 중입니다 ({check['proxy'].get('server') or '자동 구성'})", '프록시 서버가 느리거나 막히면 인터넷만 느려집니다.')
        errs = check.get('systemErrors') or {}
        if errs.get('count'):
            add('info', f"최근 24시간 Windows 시스템 오류 {errs['count']}건", '주요 원본: ' + ', '.join(f"{k}({v})" for k, v in list((errs.get('bySource') or {}).items())[:4]))
    if not [x for x in out if x['level'] in ('crit', 'warn')]:
        add('ok', 'PC 상태는 정상입니다', 'CPU·메모리·디스크·무선·게이트웨이 응답 모두 기준 이내입니다.')
    order = {'crit': 0, 'warn': 1, 'info': 2, 'ok': 3}
    out.sort(key=lambda f: order[f['level']])
    return out


def report_from_history(row):
    """5분 이력 한 줄 -> assess_pc가 읽는 보고 모양(그 시점에 기록된 값만)."""
    if not row:
        return None
    rep = {'cpu': {'avg': row.get('cpu_avg'), 'max': row.get('cpu_max')}, 'mem': {'pct': row.get('mem_pct')},
           'disk': {'busyAvg': row.get('disk_busy')}, 'net': {},
           'lat': {'gwMs': row.get('gw_ms'), 'gwLoss': row.get('gw_loss'), 'srvMs': row.get('srv_ms'),
                   'inetMs': row.get('inet_ms'), 'inetOk': None if row.get('inet_ms') is None else True}}
    if row.get('wifi_signal') is not None:
        rep['net']['wifi'] = {'signalPct': row['wifi_signal']}
    return rep


def pc_detail_at(pc_row, at_ms, window_hours=2):
    """지나간 시점(at_ms)의 PC 상태 -- 그 시각에 가장 가까운(±10분) 5분 이력으로 판정하고,
    그 전후 30분의 느려진 순간 기록과 전후 window_hours의 이력(차트용)을 돌려준다.
    pc_detail과 같은 모양이라 화면은 그대로 쓴다(atMode=True)."""
    hist = storage.load_pc_history(pc_row['id'], at_ms - window_hours * 3600000)
    hist = [h for h in hist if h['ts'] <= at_ms + window_hours * 3600000]
    near = min(hist, key=lambda h: abs(h['ts'] - at_ms)) if hist else None
    if near and abs(near['ts'] - at_ms) > 600000:
        near = None
    rep = report_from_history(near)
    events = []
    for e in storage.load_pc_events(pc_row['id'], at_ms - 1800000, limit=50):
        if e['ts'] > at_ms + 1800000:
            continue
        try:
            e['detail'] = json.loads(e.get('detail') or '{}')
        except Exception:
            e['detail'] = {}
        events.append(e)
    non_check = [e for e in events if e['type'] != 'check']
    check_ev = next((e for e in events if e['type'] == 'check'), None)
    s = summary(pc_row, len(non_check))
    if near:
        s.update(cpu=near.get('cpu_avg'), mem=near.get('mem_pct'), diskBusy=near.get('disk_busy'), gwMs=near.get('gw_ms'),
                 gwLoss=near.get('gw_loss'), wifiSignal=near.get('wifi_signal'), lastSeen=near['ts'])
    findings = assess_pc(rep, near['ts'] if near else None, check_ev['detail'] if check_ev else None, non_check,
                         now_ms=near['ts'] if near else at_ms) if rep else \
        [{'level': 'info', 'source': 'pc', 'title': '그 시각 전후 10분 안에 PC 기록이 없습니다',
          'detail': 'PC가 꺼져 있었거나 에이전트 설치 전이었을 수 있습니다(이력은 3일 보관).'}]
    return {'summary': s, 'report': rep or {}, 'findings': findings, 'events': non_check[:20], 'history': hist,
            'lastCheck': check_ev['detail'] if check_ev else None, 'lastCheckAt': check_ev['ts'] if check_ev else None,
            'checkPending': False, 'atMode': True}


def clock_findings(pc_id, now_ms=None):
    """PC 시계가 5분 넘게 틀린 경우 안내 (collector/report_clock.py). 보고는 받지만 알려 준다."""
    st = report_clock.status('pc:' + pc_id, now_ms)
    if not st or not st['off']:
        return []
    txt = report_clock.skew_text(st['skewSec'])
    sync = 'Windows 설정 → 시간 및 언어 → 날짜 및 시간 → "지금 동기화"를 누르거나, 메인보드 배터리(CMOS)를 확인하세요.'
    if st['rejected']:
        return [{'level': 'warn', 'title': f'PC 시계가 {txt} 상태라 보고가 거부되고 있습니다', 'source': 'pc',
                 'detail': '이전에 받은 보고보다 과거 시각의 보고라 재전송 공격 방지 규칙에 걸렸습니다. ' + sync}]
    return [{'level': 'info', 'title': f'PC 시계가 서버보다 {txt}', 'source': 'pc',
             'detail': '보고는 정상으로 받고 있고, 느려진 순간 기록의 시각도 서버 기준으로 맞춰 저장합니다. '
                       '시계가 틀리면 사내 인증·HTTPS 사이트 접속이 실패할 수 있으니 맞춰 두세요. ' + sync}]


def pc_detail(pc_row, now_ms=None, history_hours=24):
    """PC 찾기/상세 API용 묶음: 요약, 최신 보고, 판정, 최근 이벤트, 이력, 마지막 점검."""
    now_ms = now_ms or int(time.time() * 1000)
    rep, ts, ip = latest(pc_row)
    events = []
    for e in storage.load_pc_events(pc_row['id'], now_ms - 86400000, limit=30):
        try:
            e['detail'] = json.loads(e.get('detail') or '{}')
        except Exception:
            e['detail'] = {}
        events.append(e)
    try:
        check = json.loads(pc_row.get('last_check') or 'null')
    except Exception:
        check = None
    non_check = [e for e in events if e['type'] != 'check']
    findings = assess_pc(rep, ts, check if (pc_row.get('last_check_at') or 0) > now_ms - 3600000 else None, non_check, now_ms)
    findings = clock_findings(pc_row['id'], now_ms) + findings
    return {
        'summary': summary(pc_row, len(non_check), now_ms),
        'report': rep,
        'findings': findings,
        'events': non_check[:20],
        'history': storage.load_pc_history(pc_row['id'], now_ms - history_hours * 3600000),
        'lastCheck': check, 'lastCheckAt': pc_row.get('last_check_at'),
        'checkPending': check_pending(pc_row['id'], now_ms),
    }
