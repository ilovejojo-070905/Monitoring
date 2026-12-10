"""에이전트 보고 시각 검사 (서버 에이전트 · PC 에이전트 공용).

원래 규칙: 보고에 담긴 시각(ts)이 서버 시계와 5분 넘게 다르면 거부한다. 가로챈
보고를 나중에 그대로 다시 보내는 공격(재전송)을 막기 위한 것이다.

문제(사용자 확인 요청 2026-12-10, "몇 달 접속 안 하다 다시 접속해도 보이나"):
몇 달 꺼져 있던 PC는 내부 시계가 몇 분씩 틀어질 수 있고(메인보드 시계 오차,
배터리 방전), Windows가 시간을 다시 맞추기 전까지는 에이전트가 정상 동작해도
보고가 전부 거부돼 사이트에 계속 "오프라인"으로만 보였다.

바뀐 규칙: 시계 차이가 5분 이내이거나, **그 에이전트가 마지막으로 받아들여진
보고보다 새로운 시각**이면 받는다. 재전송은 여전히 막힌다 -- 가로챈 보고의
시각은 그 뒤에 들어온 진짜 보고보다 항상 과거이기 때문이다. 시계가 틀린
PC는 보고 시각이 틀린 채로라도 계속 증가하므로 받아들여진다.

마지막 시각은 메모리에 두고 DB(agent_report_clock)에도 남겨서 서버를 재시작해도
이어진다. DB 쓰기는 에이전트당 1분에 한 번으로 줄인다(PC 500대 기준).
"""
import threading
import time

import storage

MAX_SKEW_MS = 5 * 60 * 1000
DB_WRITE_EVERY_MS = 60 * 1000
REJECT_SHOW_MS = 10 * 60 * 1000

_LOCK = threading.Lock()
_MEM = {}        # key -> {'last': ts, 'skew': ms, 'at': 서버 시각, 'saved': 마지막 DB 저장}
_REJECT = {}     # key -> {'skew': ms, 'at': 서버 시각}


def _entry(key):
    """_LOCK을 잡은 상태에서 호출. 메모리에 없으면 DB에서 한 번만 읽어 둔다(없으면 빈 기록)."""
    m = _MEM.get(key)
    if m is None:
        row = storage.load_report_clock(key)
        m = {'last': row['last_ts'], 'skew': row['skew_ms'], 'at': row['at'], 'saved': row['at']} if row else \
            {'last': 0, 'skew': None, 'at': None, 'saved': 0}
        _MEM[key] = m
    return m


def check(key, ts, now_ms=None):
    """-> (받을지, 시계 차이 ms = 서버 시각 - 보고 시각). ts가 없으면(구버전) 그냥 받는다."""
    if ts is None:
        return True, 0
    now_ms = now_ms or int(time.time() * 1000)
    ts = int(ts)
    skew = now_ms - ts
    with _LOCK:
        m = _entry(key)
        if abs(skew) > MAX_SKEW_MS and ts <= m['last']:
            _REJECT[key] = {'skew': skew, 'at': now_ms}
            return False, skew
        m['last'] = max(m['last'], ts)
        m['skew'] = skew
        m['at'] = now_ms
        _REJECT.pop(key, None)
        # 시계가 틀린 보고는 바로 저장(재시작 뒤에도 기준이 이어지게), 정상은 1분에 한 번
        save = abs(skew) > MAX_SKEW_MS or now_ms - m['saved'] >= DB_WRITE_EVERY_MS
        if save:
            m['saved'] = now_ms
            last = m['last']
    if save:
        storage.save_report_clock(key, last, skew, now_ms)
    return True, skew


def status(key, now_ms=None):
    """화면 표시용 -> {'skewSec', 'off'(5분 넘게 틀림), 'rejected'(최근 거부됨)} 또는 None."""
    now_ms = now_ms or int(time.time() * 1000)
    with _LOCK:
        m = dict(_entry(key))
        rj = _REJECT.get(key)
    out = None
    if m.get('skew') is not None:
        out = {'skewSec': round(m['skew'] / 1000), 'off': abs(m['skew']) > MAX_SKEW_MS, 'rejected': False}
    if rj and now_ms - rj['at'] <= REJECT_SHOW_MS and (not m.get('at') or rj['at'] > m['at']):
        out = {'skewSec': round(rj['skew'] / 1000), 'off': True, 'rejected': True}
    return out


def skew_text(skew_sec):
    """서버 시각 - PC 시각 (초) -> '7분 느림' / '2시간 빠름'."""
    a = abs(int(skew_sec))
    mins = int(a / 60 + 0.5)   # 가장 가까운 분으로
    amount = f'{mins // 60}시간 {mins % 60}분' if mins >= 60 else f'{mins}분' if a >= 60 else f'{a}초'
    amount = amount.replace(' 0분', '')
    return f"{amount} {'느림' if skew_sec > 0 else '빠름'}"


def forget(key):
    with _LOCK:
        _MEM.pop(key, None)
        _REJECT.pop(key, None)
