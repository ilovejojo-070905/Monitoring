"""PC 보안 상태 점검 (제로 트러스트 - 사용자 PC, 2026-12-18).

사용자 요청: "제로 트러스트가 사용자PC도 보안 관리 하는것 같은데 그것도 적용 가능한거야?"
-> 1단계(이 모듈): PC 에이전트가 몇 시간마다 보내는 보안 상태(백신, 방화벽, Windows
업데이트, BitLocker, OS 지원 여부, 설치 프로그램)를 받아 저장하고, 관리자가 정한 기준
(정책)으로 판정해 점수/위반 항목을 만든다. 위험(crit) 판정이 새로 생기면 이벤트/장애에
기록(알림 채널로도 나감)하고, 해소되면 복구로 닫는다.

판정은 전부 서버에서 한다 -- 에이전트는 사실(값)만 보낸다. 그래야 기준(예: OS 지원 종료일,
백신 업데이트 허용 일수)을 바꿀 때 PC 500대의 에이전트를 다시 배포하지 않아도 된다.

이 단계는 "보기"만 한다. PC를 막는 기능(스위치 포트 격리)은 다음 단계.
"""
import json
import threading
import time
from collections import deque
from datetime import date, datetime

import storage

POLICY_SETTING_KEY = 'pc_security_policy'
DEFAULT_POLICY = {
    'sigMaxDays': 7,            # 백신 엔진/패턴 업데이트가 이 일수보다 오래되면 주의
    'updateMaxDays': 45,        # 마지막 Windows 업데이트가 이 일수보다 오래되면 주의
    'requireBitlocker': False,  # 켜면 시스템 드라이브 암호화가 안 된 PC를 주의로
    'forbiddenPrograms': [],    # 프로그램 이름에 이 단어가 들어 있으면 위험
    'alertOnCrit': True,        # 위험 판정이 새로 생기면 이벤트/장애 + 알림
}
STALE_POSTURE_DAYS = 3
EVENT_TYPE = 'PC_SECURITY'

# Windows 서비스 종료일 (Microsoft 수명 주기). 판정은 서버에서만 하므로 새 버전이 나오거나
# 날짜가 바뀌면 여기만 고치면 된다. (빌드, 이름, Home/Pro 종료일, Enterprise/Education 종료일)
# 표에 없는 더 새로운 빌드는 "지원 중"으로 본다.
WINDOWS_LIFECYCLE = [
    (26200, 'Windows 11 25H2', '2027-10-12', '2028-10-10'),
    (26100, 'Windows 11 24H2', '2026-10-13', '2027-10-12'),
    (22631, 'Windows 11 23H2', '2025-11-11', '2026-11-10'),
    (22621, 'Windows 11 22H2', '2024-10-08', '2025-10-14'),
    (22000, 'Windows 11 21H2', '2023-10-10', '2024-10-08'),
    (19045, 'Windows 10 22H2', '2025-10-14', '2025-10-14'),
    (19044, 'Windows 10 21H2', '2023-06-13', '2024-06-11'),
]
# 장기 서비스(LTSC) 에디션은 별도 종료일
WINDOWS_LTSC_LIFECYCLE = {
    26100: ('Windows 11 LTSC 2024', '2029-10-09'),
    19044: ('Windows 10 LTSC 2021', '2027-01-12'),
    17763: ('Windows 10 LTSC 2019', '2029-01-09'),
    14393: ('Windows 10 LTSB 2016', '2026-10-13'),
}
ENTERPRISE_EDITIONS = ('enterprise', 'education', 'iotenterprise')
LTSC_EDITIONS = ('enterprises', 'iotenterprises', 'enterprisesn')

# BitLocker (Shell 속성 System.Volume.BitLockerProtection) 값
BITLOCKER_LABELS = {1: '켜짐', 2: '꺼짐', 3: '암호화 중', 4: '해독 중', 5: '일시 중단', 6: '켜짐(잠김)', 8: '활성화 대기'}
BITLOCKER_ON = (1, 3, 6)

_LOCK = threading.Lock()


# ----------------------------------------------------------------------
# 정책
# ----------------------------------------------------------------------
def get_policy():
    try:
        saved = json.loads(storage.get_setting(POLICY_SETTING_KEY) or '{}')
    except Exception:
        saved = {}
    p = dict(DEFAULT_POLICY)
    if isinstance(saved, dict):
        p.update({k: v for k, v in saved.items() if k in DEFAULT_POLICY})
    return p


def normalize_policy(body):
    """화면에서 받은 정책 -> 저장할 dict. 잘못된 값이면 ValueError(한국어)."""
    body = body or {}

    def _days(key, lo, hi):
        v = body.get(key, DEFAULT_POLICY[key])
        try:
            v = int(v)
        except (TypeError, ValueError):
            raise ValueError('일수는 숫자로 입력해주세요')
        if not lo <= v <= hi:
            raise ValueError(f'일수는 {lo}~{hi} 사이로 입력해주세요')
        return v
    raw = body.get('forbiddenPrograms') or []
    if isinstance(raw, str):
        raw = raw.replace(',', '\n').split('\n')
    if not isinstance(raw, list):
        raise ValueError('금지 프로그램 목록 형식이 올바르지 않습니다')
    words = []
    for w in raw:
        w = str(w).strip()
        if not w:
            continue
        if len(w) < 2 or len(w) > 60:
            raise ValueError(f'금지 프로그램 단어는 2~60자로 입력해주세요: {w[:60]}')
        if w.lower() not in [x.lower() for x in words]:
            words.append(w)
    if len(words) > 100:
        raise ValueError('금지 프로그램은 최대 100개까지 등록할 수 있습니다')
    return {'sigMaxDays': _days('sigMaxDays', 1, 90), 'updateMaxDays': _days('updateMaxDays', 7, 365),
            'requireBitlocker': bool(body.get('requireBitlocker')), 'forbiddenPrograms': words,
            'alertOnCrit': bool(body.get('alertOnCrit', True))}


def set_policy(policy):
    storage.set_setting(POLICY_SETTING_KEY, json.dumps(policy, ensure_ascii=False))


# ----------------------------------------------------------------------
# 판정
# ----------------------------------------------------------------------
def _days_since(ymd, now_ms):
    try:
        d = datetime.strptime(str(ymd)[:10], '%Y-%m-%d').date()
    except Exception:
        return None
    today = datetime.fromtimestamp(now_ms / 1000).date()
    return (today - d).days


def windows_support(os_info, now_ms):
    """(이름, 종료일 'YYYY-MM-DD' 또는 None, 종료 여부) -- 판단할 수 없으면 None."""
    if not isinstance(os_info, dict):
        return None
    try:
        build = int(os_info.get('build') or 0)
    except (TypeError, ValueError):
        return None
    if build <= 0:
        return None
    edition = str(os_info.get('edition') or '').lower()
    product = str(os_info.get('product') or '')
    if 'server' in product.lower():
        return None   # Windows Server는 수명 주기 체계가 달라 이 표로 판정하지 않는다
    today = datetime.fromtimestamp(now_ms / 1000).date()
    if edition in LTSC_EDITIONS:
        hit = WINDOWS_LTSC_LIFECYCLE.get(build)
        if not hit:
            return None
        name, end = hit
        return name, end, today > date.fromisoformat(end)
    if build > WINDOWS_LIFECYCLE[0][0]:
        return None   # 표보다 새 빌드(미리 보기 등) -- 지원 중으로 본다
    for b, name, end_home, end_ent in WINDOWS_LIFECYCLE:
        if build == b:
            end = end_ent if edition.startswith(ENTERPRISE_EDITIONS) else end_home
            return name, end, today > date.fromisoformat(end)
    if build < WINDOWS_LIFECYCLE[-1][0]:
        return f'Windows (빌드 {build})', None, True   # 표에 있는 가장 오래된 버전보다 오래됨
    return None


def assess(posture, policy=None, collected_at=None, now_ms=None):
    """posture(에이전트가 보낸 사실) -> {status, score, findings[], facts{}}.
    status: good / warn / crit / unknown. findings: [{key, level, title, detail}]."""
    now_ms = now_ms or int(time.time() * 1000)
    policy = policy or get_policy()
    if not isinstance(posture, dict) or not posture:
        return {'status': 'unknown', 'score': None, 'findings': [], 'facts': {}}
    if posture.get('error') and len(posture) <= 2:
        return {'status': 'unknown', 'score': None,
                'findings': [{'key': 'collect', 'level': 'info', 'title': '보안 상태를 읽지 못함',
                              'detail': str(posture.get('error'))[:200]}], 'facts': {}}
    findings = []
    facts = {}

    def add(key, level, title, detail=''):
        findings.append({'key': key, 'level': level, 'title': title, 'detail': detail})

    # --- 백신 ---
    av = posture.get('av')
    if isinstance(av, dict):
        av = [av]
    av = [a for a in (av or []) if isinstance(a, dict)]
    defender = posture.get('defender') if isinstance(posture.get('defender'), dict) else None
    enabled_av = [a for a in av if a.get('enabled')]
    defender_on = bool(defender and defender.get('rtp'))
    facts['antivirus'] = ', '.join(a.get('name') or '?' for a in enabled_av) or ('Microsoft Defender' if defender_on else '없음')
    if not av and defender is None:
        add('av', 'info', '백신 상태 확인 불가', '보안 센터 정보를 읽지 못했습니다')
    elif not enabled_av and not defender_on:
        add('av', 'crit', '백신(실시간 보호)이 꺼져 있음',
            ', '.join(a.get('name') or '?' for a in av) or 'Microsoft Defender')
    else:
        stale = [a.get('name') or '?' for a in enabled_av if a.get('upToDate') is False]
        sig_age = defender.get('sigAgeDays') if defender else None
        if defender_on and isinstance(sig_age, (int, float)) and sig_age > policy['sigMaxDays']:
            stale.append(f'Microsoft Defender ({int(sig_age)}일 전 업데이트)')
        if stale:
            add('avsig', 'warn', f"백신 업데이트가 오래됨 (기준 {policy['sigMaxDays']}일)", ', '.join(dict.fromkeys(stale)))

    # --- 방화벽 ---
    fw = posture.get('firewall')
    if isinstance(fw, dict):
        fw = [fw]
    fw = [f for f in (fw or []) if isinstance(f, dict)]
    fw3 = posture.get('firewall3rd')
    if isinstance(fw3, dict):
        fw3 = [fw3]
    fw3_on = [f.get('name') or '?' for f in (fw3 or []) if isinstance(f, dict) and f.get('enabled')]
    off = [str(f.get('name') or '?') for f in fw if f.get('enabled') is False]
    facts['firewall'] = ('켜짐' if fw and not off else ('일부 꺼짐' if off and len(off) < len(fw) else ('꺼짐' if fw else '알 수 없음')))
    if fw3_on:
        facts['firewall'] += f" (+{', '.join(fw3_on)})"
    if fw and off and not fw3_on:
        label = {'Domain': '도메인', 'Private': '개인', 'Public': '공용', 'DomainProfile': '도메인',
                 'StandardProfile': '개인', 'PublicProfile': '공용'}
        names = ', '.join(label.get(n, n) for n in off)
        if len(off) == len(fw):
            add('fw', 'crit', 'Windows 방화벽이 꺼져 있음', f'꺼진 프로필: {names}')
        else:
            add('fw', 'warn', 'Windows 방화벽 일부가 꺼져 있음', f'꺼진 프로필: {names}')
    elif not fw and not fw3_on:
        add('fw', 'info', '방화벽 상태 확인 불가')

    # --- Windows 업데이트 ---
    last_update = posture.get('lastUpdate')
    facts['lastUpdate'] = last_update or '알 수 없음'
    days = _days_since(last_update, now_ms) if last_update else None
    if days is None:
        add('update', 'info', '마지막 Windows 업데이트 날짜 확인 불가')
    elif days > policy['updateMaxDays']:
        add('update', 'warn', f"Windows 업데이트가 {days}일 동안 없음 (기준 {policy['updateMaxDays']}일)",
            f'마지막 설치: {last_update}')

    # --- OS 지원 ---
    os_info = posture.get('os') if isinstance(posture.get('os'), dict) else {}
    sup = windows_support(os_info, now_ms)
    if os_info:
        facts['os'] = ' '.join(str(x) for x in (os_info.get('product'), os_info.get('displayVersion')) if x) or '-'
        if os_info.get('build'):
            facts['os'] += f" (빌드 {os_info.get('build')}{'.' + str(os_info.get('ubr')) if os_info.get('ubr') else ''})"
    if sup:
        name, end, ended = sup
        facts['osSupportEnd'] = end
        if ended:
            add('os', 'warn', f'{name}: 보안 업데이트 지원이 끝난 버전',
                (f'지원 종료일 {end}. ' if end else '') + '최신 버전으로 업그레이드해야 보안 패치를 받을 수 있습니다')

    # --- BitLocker ---
    bl = posture.get('bitlocker')
    try:
        bl = int(bl) if bl is not None else None
    except (TypeError, ValueError):
        bl = None
    facts['bitlocker'] = BITLOCKER_LABELS.get(bl, '사용 안 함/지원 안 됨' if bl in (0, None) else str(bl))
    if policy['requireBitlocker'] and bl not in BITLOCKER_ON:
        add('bitlocker', 'warn', '시스템 드라이브가 암호화(BitLocker)되어 있지 않음', f'현재: {facts["bitlocker"]}')

    # --- Defender 추가 보호 (에이전트 1.10.0+, 점수에는 넣지 않고 보여주기만) ---
    prot = posture.get('protect') if isinstance(posture.get('protect'), dict) else None
    if prot:
        onoff = lambda v: {0: '꺼짐', 1: '켜짐', 2: '기록만'}.get(v, '알 수 없음')
        facts['protect'] = f"랜섬웨어 보호 {onoff(prot.get('folder'))} · 원치 않는 앱 차단 {onoff(prot.get('pua'))} · 네트워크 보호 {onoff(prot.get('network'))}"
    elif posture.get('protect') is None and enabled_av and not defender_on:
        facts['protect'] = f"{facts['antivirus']}에서 확인"

    # --- 금지 프로그램 ---
    programs = [p for p in (posture.get('programs') or []) if isinstance(p, str)]
    facts['programCount'] = len(programs)
    if policy['forbiddenPrograms'] and programs:
        hits = []
        for p in programs:
            low = p.lower()
            if any(w.lower() in low for w in policy['forbiddenPrograms']):
                hits.append(p)
        if hits:
            add('forbidden', 'crit', f'금지 프로그램 설치됨 ({len(hits)}개)', ', '.join(hits[:10]))

    # --- 점검 결과가 오래됨 ---
    if collected_at and now_ms - collected_at > STALE_POSTURE_DAYS * 86400000:
        add('stale', 'info', f'점검 결과가 {STALE_POSTURE_DAYS}일 넘게 갱신되지 않음', 'PC가 꺼져 있거나 에이전트가 오래된 버전일 수 있습니다')

    crit = sum(1 for f in findings if f['level'] == 'crit')
    warn = sum(1 for f in findings if f['level'] == 'warn')
    score = max(0, 100 - 30 * crit - 10 * warn)
    status = 'crit' if crit else ('warn' if warn else 'good')
    order = {'crit': 0, 'warn': 1, 'info': 2}
    findings.sort(key=lambda f: order.get(f['level'], 3))
    return {'status': status, 'score': score, 'findings': findings, 'facts': facts}


# ----------------------------------------------------------------------
# 수신 / 저장 / 알림
# ----------------------------------------------------------------------
def _pc_name(pc_row, posture=None):
    return (pc_row.get('hostname') or (posture or {}).get('hostname') or pc_row.get('id') or 'PC')


# 500대 규모(2026-12-18): 아침에 PC들이 한꺼번에 켜지거나 기준을 바꿔 전체를 다시 판정하면
# 위험 알림이 PC 수만큼 쏟아진다. 10분 동안 ALERT_BURST건까지만 PC마다 알리고, 넘으면
# "묶습니다" 안내 1건만 보낸 뒤 나머지는 이벤트/장애에만 기록한다(알림 채널로는 안 나감).
ALERT_BURST = 5
ALERT_WINDOW_SEC = 600
_ALERT_LOCK = threading.Lock()
_ALERT_TIMES = deque()
_BURST_NOTICE = {'at': 0}


def _alert_slot(now=None):
    """-> (이 PC를 개별로 알려도 되는지, 지금 '묶음' 안내를 보내야 하는지)"""
    now = now or time.time()
    with _ALERT_LOCK:
        while _ALERT_TIMES and now - _ALERT_TIMES[0] > ALERT_WINDOW_SEC:
            _ALERT_TIMES.popleft()
        if len(_ALERT_TIMES) < ALERT_BURST:
            _ALERT_TIMES.append(now)
            return True, False
        notice = now - _BURST_NOTICE['at'] > ALERT_WINDOW_SEC
        if notice:
            _BURST_NOTICE['at'] = now
        return False, notice


def reset_alert_limiter():
    with _ALERT_LOCK:
        _ALERT_TIMES.clear()
        _BURST_NOTICE['at'] = 0


def _apply_alert(pc_row, prev_status, result, policy, quiet=False):
    """위험(crit)이 새로 생기면 이벤트/장애 기록(+알림), 위험이 사라지면 복구로 닫는다.
    quiet=True면 기록만 하고 알림은 보내지 않는다(전체 재판정은 끝에 요약 1건). -> 'crit' / 'resolved' / None"""
    name = _pc_name(pc_row)
    device_id = 'pc:' + pc_row['id']
    now_crit = result['status'] == 'crit'
    want_alert = policy.get('alertOnCrit', True) and not quiet
    if now_crit and prev_status != 'crit':
        titles = ', '.join(f['title'] for f in result['findings'] if f['level'] == 'crit')
        allowed, notice = _alert_slot() if want_alert else (False, False)
        storage.add_incident('warn', name, 'PC', f'{name} PC 보안 위험: {titles}', device_id=device_id,
                             event_type=EVENT_TYPE, _no_alert=not allowed)
        if notice:
            storage.add_incident('warn', 'PC 보안', 'PC',
                                 f'PC 보안 위험이 짧은 시간에 여러 PC에서 생겨 알림을 묶습니다 -- {ALERT_WINDOW_SEC // 60}분 동안은 '
                                 '추가 알림 없이 이벤트/장애에만 기록됩니다. PC 보안 현황 화면에서 확인하세요')
        return 'crit'
    if prev_status == 'crit' and not now_crit and result['status'] != 'unknown':
        if storage.has_open_incident(device_id, EVENT_TYPE):
            allowed = _alert_slot()[0] if want_alert else False
            storage.add_incident('info', name, 'PC', f'{name} PC 보안 위험 해소', device_id=device_id,
                                 event_type=EVENT_TYPE, _no_alert=not allowed)
        return 'resolved'
    return None


def ingest(pc_row, posture, now_ms=None):
    """에이전트가 보낸 보안 상태를 저장하고 판정한다."""
    now_ms = now_ms or int(time.time() * 1000)
    if not isinstance(posture, dict):
        return None
    posture = dict(posture)
    progs = posture.get('programs')
    if isinstance(progs, list):
        posture['programs'] = [str(p)[:200] for p in progs[:1500] if p]
    policy = get_policy()
    result = assess(posture, policy, collected_at=now_ms, now_ms=now_ms)
    with _LOCK:
        prev = storage.load_pc_security(pc_row['id'])
        prev_status = prev['status'] if prev else None
        storage.save_pc_security(pc_row['id'], now_ms, json.dumps(posture, ensure_ascii=False)[:200000],
                                 result['status'], result['score'], json.dumps(result['findings'], ensure_ascii=False))
    _apply_alert(pc_row, prev_status, result, policy)
    return result


def reassess_all(now_ms=None):
    """정책이 바뀌었을 때 저장된 점검 결과 전체를 새 기준으로 다시 판정한다."""
    now_ms = now_ms or int(time.time() * 1000)
    policy = get_policy()
    pcs = {r['id']: r for r in storage.list_pc_agents()}
    changes = []
    for row in storage.list_pc_security():
        pc = pcs.get(row['pc_id'])
        if not pc:
            continue
        try:
            posture = json.loads(row['posture'] or '{}')
        except Exception:
            continue
        result = assess(posture, policy, collected_at=row['ts'], now_ms=now_ms)
        with _LOCK:
            storage.update_pc_security_result(row['pc_id'], result['status'], result['score'],
                                              json.dumps(result['findings'], ensure_ascii=False))
        changes.append((pc, row['status'], result))
    # 몇 대 안 되면 평소처럼 PC마다 알리고, 많으면 PC별 기록은 조용히 남기고 요약 알림 1건
    new_crit = [c for c in changes if c[2]['status'] == 'crit' and c[1] != 'crit']
    quiet = len(new_crit) > ALERT_BURST
    for pc, prev, result in changes:
        _apply_alert(pc, prev, result, policy, quiet=quiet)
    if quiet and policy.get('alertOnCrit', True):
        reasons = {}
        for _, _, result in new_crit:
            for f in result['findings']:
                if f['level'] == 'crit':
                    title, n = reasons.get(f['key'], (f['title'], 0))
                    reasons[f['key']] = (title, n + 1)
        top = ', '.join(f'{t} {n}대' for t, n in sorted(reasons.values(), key=lambda x: -x[1])[:4])
        storage.add_incident('warn', 'PC 보안', 'PC', f'PC 보안 기준 변경 후 다시 판정: 위험 PC {len(new_crit)}대 새로 발생 ({top})')
    return {'newCrit': len(new_crit), 'total': len(changes)}


_TRAY_CACHE = {}   # pc_id -> (저장 시각, 요약) -- 1분 보고마다 JSON을 다시 풀지 않게


def tray_summary(pc_id):
    """PC 상태 아이콘에 보낼 보안 점검 요약 (저장된 마지막 판정). 결과가 없으면 None."""
    row = storage.load_pc_security(pc_id)
    if not row:
        return None
    cached = _TRAY_CACHE.get(pc_id)
    key = (row['ts'], row.get('status'), row.get('findings'))   # 정책 변경으로 다시 판정되면 ts가 같아도 바뀜
    if cached and cached[0] == key:
        return cached[1]
    try:
        findings = json.loads(row.get('findings') or '[]')
    except Exception:
        findings = []
    out = {'status': row.get('status'), 'checkedAt': row['ts'],
           'findings': [{'level': f.get('level'), 'title': str(f.get('title') or '')[:60]}
                        for f in findings if isinstance(f, dict) and f.get('level') in ('crit', 'warn')][:8]}
    if len(_TRAY_CACHE) > 5000:
        _TRAY_CACHE.clear()
    _TRAY_CACHE[pc_id] = (key, out)
    return out


def overview(now_ms=None):
    """화면용: PC마다 상태/점수/위반 항목 + 요약 개수."""
    now_ms = now_ms or int(time.time() * 1000)
    policy = get_policy()
    sec = {r['pc_id']: r for r in storage.list_pc_security()}
    items = []
    counts = {'total': 0, 'good': 0, 'warn': 0, 'crit': 0, 'unknown': 0}
    for pc in storage.list_pc_agents():
        row = sec.get(pc['id'])
        posture = {}
        if row:
            try:
                posture = json.loads(row['posture'] or '{}')
            except Exception:
                posture = {}
        # 저장된 판정 대신 지금 기준으로 다시 계산 -- "오래됨"/OS 종료일처럼 시간이 지나면
        # 바뀌는 항목도 화면에는 항상 현재 기준으로 보이게 (알림 상태는 저장값 기준).
        result = assess(posture, policy, collected_at=row['ts'] if row else None, now_ms=now_ms) if row else \
            {'status': 'unknown', 'score': None, 'findings': [], 'facts': {}}
        counts['total'] += 1
        counts[result['status']] = counts.get(result['status'], 0) + 1
        # 에이전트 버전/마지막 보고는 DB 스냅샷(5분마다)이 아니라 메모리의 최신 보고 기준 -- 업데이트 직후
        # 몇 분 동안 "에이전트 업데이트 필요"로 잘못 보이지 않게.
        try:
            from collector import pc_agents
            rep, seen, ip = pc_agents.latest(pc)
        except Exception:
            rep, seen, ip = None, pc.get('last_seen'), pc.get('ip')
        rep = rep or {}
        items.append({
            'id': pc['id'], 'hostname': rep.get('hostname') or pc.get('hostname'), 'user': rep.get('user') or pc.get('username'),
            'ip': ip or pc.get('ip'), 'agentVersion': rep.get('agentVersion') or pc.get('agent_version'), 'lastSeen': seen,
            'checkedAt': row['ts'] if row else None,
            'online': bool(seen and now_ms - seen <= 180 * 1000), **result,
        })
    rank = {'crit': 0, 'warn': 1, 'unknown': 2, 'good': 3}
    items.sort(key=lambda x: (rank.get(x['status'], 4), (x['hostname'] or '').lower()))
    return {'counts': counts, 'pcs': items, 'policy': policy}
