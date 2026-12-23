"""백엔드 부하 자가 기록 (2026-12-23).

신규 현장(스위치 30대)에서 백엔드가 응답을 못 해 supervisor가 2~3분마다 재시작했는데, 진단 zip만으로는
"CPU를 누가 쓰는지"(SNMP 수집 / 웹 요청 / NetFlow·syslog 수신 / DB 기록)를 알 수 없었다. 그래서 1분마다
스레드 종류별 CPU 사용률과 느린 웹 요청을 재서, 바쁠 때는 매분, 한가할 때는 10분마다 app.log에 한 줄 남긴다.
(진단 zip에 app.log가 들어가므로 현장 PC에 원격 접속하지 않고도 원인을 볼 수 있다.)
"""
import threading
import time

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

INTERVAL_SEC = 60
QUIET_LOG_EVERY_SEC = 600
BUSY_CPU_PCT = 50
SLOW_REQUEST_SEC = 3.0

_lock = threading.Lock()
_req = {}  # 경로 묶음 -> [건수, 합계 초, 최대 초]
_started = False


def _bucket(path):
    parts = [p for p in (path or '').split('/') if p]
    if parts[:1] == ['api']:
        return '/' + '/'.join(parts[:3])
    return '/' + (parts[0] if parts else '')


def record_request(path, seconds):
    b = _bucket(path)
    with _lock:
        r = _req.setdefault(b, [0, 0.0, 0.0])
        r[0] += 1
        r[1] += seconds
        r[2] = max(r[2], seconds)


def _group(name):
    n = name or ''
    if n.startswith('ThreadPoolExecutor'):
        return '수집'
    if n.startswith('waitress'):
        return '웹'
    if n.startswith('flow-'):
        return 'flow'
    if n.startswith('syslog'):
        return 'syslog'
    if n == 'metrics-writer':
        return 'DB기록'
    return '기타'


def _thread_cpu():
    """{그룹: 누적 CPU 초}. 이름 없는(파이썬 밖) 스레드는 '기타'."""
    names = {t.native_id: t.name for t in threading.enumerate() if getattr(t, 'native_id', None)}
    out = {}
    for th in psutil.Process().threads():
        g = _group(names.get(th.id, ''))
        out[g] = out.get(g, 0.0) + th.user_time + th.system_time
    return out


def summarize(cpu_delta, wall, req, gap_sec, n_snmp):
    """로그 한 줄과 '바쁜지' 여부. 테스트에서 직접 부른다."""
    total = sum(cpu_delta.values()) / wall * 100 if wall > 0 else 0
    parts = ', '.join(f'{k} {v / wall * 100:.0f}%' for k, v in sorted(cpu_delta.items(), key=lambda kv: -kv[1]) if v / wall >= 0.01)
    n_req = sum(r[0] for r in req.values())
    slow = sorted(((b, r) for b, r in req.items()), key=lambda kv: -kv[1][2])[:3]
    slow_txt = ', '.join(f'{b} {r[0]}건 평균 {r[1] / r[0]:.1f}초 최대 {r[2]:.1f}초' for b, r in slow if r[0])
    busy = total >= BUSY_CPU_PCT or any(r[2] >= SLOW_REQUEST_SEC for r in req.values())
    line = (f'부하(최근 {wall:.0f}초): CPU {total:.0f}% [{parts or "-"}] / SNMP 장비 {n_snmp}대, 장비별 수집 간격 {gap_sec:.1f}초'
            f' / 웹 요청 {n_req}건' + (f' (느린 순: {slow_txt})' if slow_txt else ''))
    return line, busy


def _loop(logger, gap_fn, count_fn):
    prev = _thread_cpu()
    prev_t = time.time()
    last_log = 0.0
    while True:
        time.sleep(INTERVAL_SEC)
        try:
            cur, now = _thread_cpu(), time.time()
            delta = {k: max(0.0, v - prev.get(k, 0.0)) for k, v in cur.items()}
            with _lock:
                req = dict(_req)
                _req.clear()
            line, busy = summarize(delta, now - prev_t, req, gap_fn(), count_fn())
            if busy or now - last_log >= QUIET_LOG_EVERY_SEC:
                logger.info(line)
                last_log = now
            prev, prev_t = cur, now
        except Exception:
            pass


def start(logger, gap_fn, count_fn):
    global _started
    if _started or psutil is None:
        return
    _started = True
    threading.Thread(target=_loop, args=(logger, gap_fn, count_fn), name='loadstats', daemon=True).start()
