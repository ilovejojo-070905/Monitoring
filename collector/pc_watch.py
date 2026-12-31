"""PC 위험 감시 (제로 트러스트 - 사용자 PC, 2026-12-31).

사용자 요청: "에이전트로 PC에 악성코드나 악성 프로그램, 랜섬웨어 ... 감시, 차단 기능 가능해" -> 1단계: 보기만.
에이전트(1.10.0+)가 보낸 사실(agent.SecurityWatch)을 여기서 위험/주의/기록으로 나누고, 위험·주의는 이벤트/장애에
한 건씩 남긴다(알림 채널로도 나감). 담당자가 "확인"을 누르면 닫힌다. 악성코드를 막는 것은 백신이 한다.
3단계(에이전트 1.12.0+): 관리자가 켠 경우에만 금지 프로그램을 PC에서 자동으로 종료한다. 기본은 꺼짐, PC별 예외 가능.

같은 일은 (PC, key)마다 한 줄로 모은다. 악성 IP 통신은 threat_ip로 넘겨 네트워크 보안 → 악성 IP 통신에 함께 보인다.
"""
import hashlib
import json
import threading
import time

import storage
from collector import pc_security

SETTING_KEY = 'pc_watch'
DEFAULTS = {'canary': True, 'av': True, 'forbidden': True, 'autorun': True, 'threat': True, 'block': False}
MIN_AGENT = (1, 10, 0)
MIN_AGENT_CANARY = (1, 11, 0)       # 2단계: 랜섬웨어 의심 감지(미끼 파일)
MIN_AGENT_BLOCK = (1, 12, 0)        # 3단계: 금지 프로그램 자동 종료
BLOCK_RESULT = {'closed': ('종료함', ''), 'killed': ('종료함', ''), 'denied': ('종료하지 못함', '관리자 권한이나 다른 사용자로 실행돼 끌 수 없습니다. 직접 확인하세요'),
                'protected': ('종료하지 않음', 'Windows나 보안 프로그램, InfraSight라서 끄지 않았습니다. 금지 프로그램 단어를 확인하세요'),
                'weak': ('종료하지 않음', '금지 프로그램 단어가 너무 짧아 끄지 않았습니다. 더 정확한 이름으로 바꾸세요')}
EVENT_PREFIX = 'PC_WATCH:'
KEEP_DAYS = 90
KIND_LABEL = {'ransomware': '랜섬웨어 의심', 'decoy': '미끼 파일', 'decoygone': '미끼 파일', 'malware': '악성코드 탐지', 'avoff': '백신 꺼짐', 'av': '백신 상태', 'exclusion': '백신 제외 추가', 'ransom': '랜섬웨어 보호',
              'forbidden': '금지 프로그램 실행', 'autorun': '자동 실행 등록', 'baseline': '감시 시작'}
WHERE_LABEL = {'run': '시작 프로그램(레지스트리)', 'startup': '시작 프로그램 폴더', 'service': 'Windows 서비스', 'task': '예약 작업'}
# 정상 프로그램(서명됨)이지만 악성코드가 스크립트를 숨겨 실행할 때 쓰는 것들
SCRIPT_HOSTS = ('powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'cmd.exe', 'rundll32.exe', 'regsvr32.exe', 'bitsadmin.exe', 'certutil.exe')
SCRIPT_EXT = ('.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta')
_LOCK = threading.Lock()


def get_settings():
    try:
        saved = json.loads(storage.get_setting(SETTING_KEY) or '{}')
    except ValueError:
        saved = {}
    s = {k: bool(saved.get(k, d)) for k, d in DEFAULTS.items()}
    s['blockExempt'] = [str(x) for x in saved.get('blockExempt') or []]
    return s


def set_settings(body):
    body = body or {}
    s = {k: bool(body.get(k)) for k in DEFAULTS}
    s['block'] = body.get('block') is True and s['forbidden']      # 실행 감시를 끄면 자동 종료도 꺼진다
    exempt = body['blockExempt'] if isinstance(body.get('blockExempt'), list) else get_settings()['blockExempt']
    known = {p['id'] for p in storage.list_pc_agents()}
    s['blockExempt'] = sorted({x for x in exempt if isinstance(x, str) and x in known})
    storage.set_setting(SETTING_KEY, json.dumps(s))
    return s


def agent_config(pc_id=None):
    """보고 응답에 실어 보내는 감시 설정."""
    from collector import threat_ip
    s = get_settings()
    return {'canary': s['canary'], 'av': s['av'], 'autorun': s['autorun'], 'forbidden': pc_security.get_policy()['forbiddenPrograms'] if s['forbidden'] else [],
            'block': s['block'] and s['forbidden'] and pc_id not in s['blockExempt'], 'threatRev': threat_ip.agent_list()['rev'] if s['threat'] else None}


def block_word_ok(word):
    """agent.block_word_ok와 같은 기준: 짧은 단어는 엉뚱한 프로그램까지 맞으므로 종료에는 쓰지 않는다."""
    return len(word) >= (3 if word.isascii() else 2)


def block_preview(words=None):
    """자동 종료를 켜면 어떤 프로그램이 대상인지 미리 보기. 마지막 보안 점검의 설치 프로그램과 실행 기록에서 찾는다.
    words가 None이면 지금 저장된 금지 프로그램 목록."""
    words = pc_security.get_policy()['forbiddenPrograms'] if words is None else pc_security.normalize_policy({'forbiddenPrograms': words})['forbiddenPrograms']
    seen = {}               # 프로그램 이름 -> {pc_id}
    for r in storage.list_pc_security():
        try:
            programs = json.loads(r['posture'] or '{}').get('programs') or []
        except ValueError:
            continue
        for n in programs if isinstance(programs, list) else []:
            seen.setdefault(_s(n, 120), set()).add(r['pc_id'])
    for r in storage.pc_watch_list(0):
        if r['kind'] == 'forbidden':
            seen.setdefault(r['key'].split(':', 1)[-1][:120], set()).add(r['pc_id'])
    out = []
    for w in words:
        hit = {n: ids for n, ids in seen.items() if w.lower() in n.lower()}
        out.append({'word': w, 'usable': block_word_ok(w), 'programs': sorted(hit, key=lambda n: -len(hit[n]))[:8], 'total': len(hit), 'pcs': len(set().union(*hit.values()))})
    return out


def _s(v, n=300):
    return str(v if v is not None else '').strip()[:n]


def judge(ev, other_av=False):
    """이벤트 -> (level, title, detail). level: crit / warn / info(기록만)."""
    kind, d = ev.get('kind'), ev.get('data') if isinstance(ev.get('data'), dict) else {}
    if kind == 'ransomware':
        n, ext = int(d.get('count') or 0), _s(d.get('ext'), 40)
        if d.get('how'):
            title = f"랜섬웨어 의심: 미끼 파일 {n}개가 {'바뀜' if d['how'] == 'changed' else '다른 확장자로 바뀜'}" + (f' ({ext})' if ext else '')
        else:
            title = f'랜섬웨어 의심: 문서 파일 {n}개 이상의 확장자가 한꺼번에 {ext}(으)로 바뀜'
        who = [f"{_s(w.get('name'), 60)} ({_s(w.get('path'), 200) or '위치 모름'})" for w in d.get('writers') or [] if isinstance(w, dict)][:3]
        where = ', '.join(_s(x, 60) for x in (d.get('folders') or [])[:4])
        return 'crit', title, ' · '.join(x for x in ('지금 바로 이 PC의 랜선을 뽑고 확인하세요', f'폴더: {where}' if where else '',
                                                      '그때 디스크에 많이 쓰던 프로그램(추정): ' + ', '.join(who) if who else '') if x)
    if kind == 'decoy':
        n, b = int(d.get('count') or 0), int(d.get('blocked') or 0)
        return 'info', f'미끼 파일 {n}개를 두었음', f'{b}개는 만들지 못했습니다 (Defender의 랜섬웨어 보호가 막았을 수 있습니다)' if b else ''
    if kind == 'decoygone':
        many = int(d.get('folders') or 0) > 1
        return 'warn' if many else 'info', f"미끼 파일 {int(d.get('count') or 0)}개가 지워짐", '여러 폴더에서 한꺼번에 지워졌습니다. 사용자가 지운 것인지 확인하세요' if many else '사용자가 지웠을 수 있습니다. 1시간 뒤 다시 만듭니다'
    if kind == 'malware':
        what, i = _s(d.get('threat'), 120) or '이름 모를 위협', d.get('eventId')
        path = _s(d.get('path')).replace('containerfile:_', '').replace('file:_', '')
        detail = ' · '.join(x for x in (path, _s(d.get('category'), 60), f"조치: {_s(d.get('action'), 60)}" if d.get('action') else '') if x)
        failed = i in (1008, 1118, 1119) or (i in (1007, 1117) and _s(d.get('error')) not in ('', '0', '0x0', '0x00000000'))
        if i == 1015:
            return 'warn', f'의심스러운 행동: {what}', detail
        if failed:
            return 'crit', f'악성코드 치료 실패: {what}', detail
        if i in (1007, 1117):
            return 'warn', f'악성코드를 찾아 조치함: {what}', detail
        return 'crit', f'악성코드 발견: {what}', detail
    if kind == 'avoff':
        return ('info', 'Defender 꺼짐 (다른 백신 사용 중)', '') if other_av else ('crit', 'Defender 실시간 보호가 꺼짐', '사용자나 프로그램이 껐을 수 있습니다')
    if kind == 'av':        # 어떤 백신이 꺼졌는지는 이때 다시 하는 보안 점검이 판정하고 알린다
        h = d.get('health')
        return ('info', '백신이 다시 정상', '') if h == 'good' else ('info', '백신이 꺼졌거나 오래됨', 'Windows 보안 센터 상태. PC별 보안 상태에서 자세히 확인하세요')
    if kind == 'exclusion':
        return 'warn', '백신 검사 제외 항목이 추가됨', _s(d.get('what'))
    if kind == 'ransom':
        return 'warn', '랜섬웨어 보호가 폴더 변경을 막음', ' → '.join(x for x in (_s(d.get('process')), _s(d.get('path'))) if x)
    if kind == 'forbidden':
        what, why = BLOCK_RESULT.get(_s(d.get('result')), ('실행', ''))
        return 'warn', f"금지 프로그램 {what}: {_s(d.get('process'), 80)}", ' · '.join(x for x in (why, _s(d.get('product'), 80), _s(d.get('path')), _s(d.get('user'), 60)) if x)
    if kind == 'autorun':
        file, cmd = _s(d.get('file'), 400), _s(d.get('command'), 400)
        base = file.replace('/', '\\').rsplit('\\', 1)[-1].lower()
        title = f"자동 실행에 새로 등록됨: {_s(d.get('name'), 100)}"
        where = WHERE_LABEL.get(d.get('where'), '')
        if base in SCRIPT_HOSTS or base.endswith(SCRIPT_EXT):
            return 'warn', title, f'{where} · 스크립트로 실행됨 · {cmd}'
        if d.get('sig') == 'Valid':
            return 'info', title, f"{where} · 만든 곳: {_s(d.get('signer'), 100)} · {cmd}"
        why = '파일을 찾을 수 없음' if d.get('exists') is False else '서명을 확인하지 못함' if not d.get('sig') else '서명 없음' if d.get('sig') == 'NotSigned' else '서명이 올바르지 않음'
        return 'warn', title, f'{where} · {why} · {cmd}'
    if kind == 'baseline':
        return 'info', '감시 시작', f"지금 등록된 자동 실행 {int(d.get('count') or 0)}개를 기준으로 삼고, 앞으로 새로 생기는 것을 알립니다"
    return None


def _event_type(key):
    return EVENT_PREFIX + hashlib.sha256(key.encode('utf-8')).hexdigest()[:12]


def ingest(pc_row, events, remote_ip, skew=0, now_ms=None):
    """에이전트가 보낸 감시 이벤트 저장 + 알림."""
    now_ms = now_ms or int(time.time() * 1000)
    if not isinstance(events, list):
        return 0
    settings, name, n = get_settings(), pc_security._pc_name(pc_row), 0
    allow = {'ransomware': 'canary', 'decoy': 'canary', 'decoygone': 'canary', 'forbidden': 'forbidden', 'autorun': 'autorun', 'baseline': 'autorun', 'threat': 'threat'}
    other_av = None
    for ev in events[:50]:
        if not isinstance(ev, dict) or not isinstance(ev.get('kind'), str) or not settings[allow.get(ev.get('kind'), 'av')]:
            continue
        ts = ev.get('ts')
        ts = min(int(ts + skew), now_ms) if isinstance(ts, (int, float)) and not isinstance(ts, bool) else now_ms
        if ev.get('kind') == 'threat':
            from collector import threat_ip
            threat_ip.observe_pc(ev.get('data'), remote_ip, max(ts, now_ms - 86400000))
            continue
        if ev.get('kind') == 'avoff' and other_av is None:
            other_av = _other_antivirus(pc_row['id'])
        try:
            j = judge(ev, other_av)
        except Exception:       # 값이 이상한 이벤트 하나 때문에 나머지를 못 받는 일이 없게
            continue
        if not j:
            continue
        level, title, detail = j
        key = _s(ev.get('key'), 400) or ev['kind']
        with _LOCK:
            is_open = storage.pc_watch_save(pc_row['id'], key, ev['kind'], level, title[:200], detail[:900], ts)
        n += 1
        if level != 'info' and is_open:
            # 랜섬웨어 의심은 다른 알림이 많아도 묶지 않고 항상 알린다
            allowed, notice = (True, False) if ev['kind'] == 'ransomware' else pc_security._alert_slot()
            storage.add_incident(level, name, 'PC', f'{name} PC 위험 감시: {title}' + (f' ({detail[:200]})' if detail else ''),
                                 device_id='pc:' + pc_row['id'], event_type=_event_type(key), _no_alert=not allowed)
            if ev['kind'] == 'ransomware':
                _propose_now()
            if notice:
                storage.add_incident('warn', 'PC 보안', 'PC', 'PC 위험 감시 알림이 짧은 시간에 많이 생겨 묶습니다 -- 10분 동안은 이벤트/장애에만 기록됩니다. '
                                                              'PC 보안 현황 → 위험 감시에서 확인하세요')
    return n


def _propose_now():
    """격리 제안을 5분마다 도는 차례까지 기다리지 않는다. 보고 응답이 늦어지지 않게 따로 돌린다."""
    def work():
        try:
            from collector import quarantine_proposals
            quarantine_proposals.tick()
        except Exception:
            from applog import app_logger
            app_logger.exception('ransomware proposal')
    threading.Thread(target=work, name='ransom-proposal', daemon=True).start()


def ransom_alarms():
    """확인하지 않은 랜섬웨어 의심 -> {pc_id: {'ts': 마지막 시각, 'titles': [..]}} (격리 제안에서 씀)"""
    out = {}
    for r in storage.pc_watch_list(0):
        if r['kind'] == 'ransomware' and r['level'] == 'crit' and not r['ack_at']:
            o = out.setdefault(r['pc_id'], {'ts': 0, 'titles': []})
            o['ts'] = max(o['ts'], r['last_ts'])
            o['titles'].append(r['title'])
    return out


def _other_antivirus(pc_id):
    """마지막 보안 점검에서 Defender 말고 다른 백신이 켜져 있었는지 (알약 등을 깔면 Defender는 스스로 꺼진다)."""
    row = storage.load_pc_security(pc_id)
    try:
        av = (json.loads(row['posture'] or '{}') if row else {}).get('av') or []
    except ValueError:
        return False
    return any(isinstance(a, dict) and a.get('enabled') and 'defender' not in str(a.get('name')).lower() for a in (av if isinstance(av, list) else [av]))


def acknowledge(items, by, now_ms=None):
    """확인 처리 -> 처리한 수. items: [(pc_id, key)] 또는 None(확인 안 한 것 전부)."""
    now_ms = now_ms or int(time.time() * 1000)
    if items is None:
        items = [(r['pc_id'], r['key']) for r in storage.pc_watch_list(0) if r['level'] != 'info' and not r['ack_at']]
    done = [(p, k) for p, k in items if storage.pc_watch_ack(p, k, by, now_ms)]
    for pc_id, key in done:
        if storage.has_open_incident('pc:' + pc_id, _event_type(key)):
            storage.add_incident('info', 'PC 보안', 'PC', f'PC 위험 감시: {by}님이 확인함', device_id='pc:' + pc_id, event_type=_event_type(key), _no_alert=True)
    if any(k.startswith('ransomware:') for _, k in done):
        _propose_now()          # 격리 제안도 바로 거둔다
    return len(done)


def supported(version, need=MIN_AGENT):
    from collector import pc_agents
    v = pc_agents.parse_version(version)
    return bool(v and v >= need)


def _proposals_on():
    from collector import quarantine_proposals
    s = quarantine_proposals.get_settings()
    return s['enabled'] and 'ransom' in s['kinds']


def status(now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    from collector import pc_agents
    pcs = {p['id']: p for p in pc_agents.list_summaries(now_ms)}
    items = []
    for r in storage.pc_watch_list(now_ms - KEEP_DAYS * 86400000):
        p = pcs.get(r['pc_id'])
        if p:
            items.append({'pcId': r['pc_id'], 'key': r['key'], 'hostname': p.get('hostname'), 'user': p.get('user'), 'ip': p.get('ip'), 'kind': r['kind'],
                          'kindLabel': KIND_LABEL.get(r['kind'], r['kind']), 'level': r['level'], 'title': r['title'], 'detail': r['detail'], 'count': r['count'],
                          'firstAt': r['first_ts'], 'lastAt': r['last_ts'], 'ackAt': r['ack_at'], 'ackBy': r['ack_by']})
    todo = [i for i in items if i['level'] != 'info' and not i['ackAt']]
    items.sort(key=lambda i: (i['level'] == 'info' or bool(i['ackAt']), i['level'] != 'crit' if not i['ackAt'] else 0, -i['lastAt']))
    return {'items': items, 'open': len(todo), 'openCrit': sum(1 for i in todo if i['level'] == 'crit'), 'settings': get_settings(),
            'pcs': len(pcs), 'supported': sum(1 for p in pcs.values() if supported(p.get('agentVersion'))),
            'canaryPcs': sum(1 for p in pcs.values() if supported(p.get('agentVersion'), MIN_AGENT_CANARY)), 'minAgentCanary': '.'.join(map(str, MIN_AGENT_CANARY)),
            'blockPcs': sum(1 for p in pcs.values() if supported(p.get('agentVersion'), MIN_AGENT_BLOCK)), 'minAgentBlock': '.'.join(map(str, MIN_AGENT_BLOCK)),
            'pcList': sorted(({'id': p['id'], 'hostname': p.get('hostname'), 'user': p.get('user')} for p in pcs.values()), key=lambda p: str(p['hostname']).lower()),
            'proposals': _proposals_on(), 'minAgent': '.'.join(map(str, MIN_AGENT)), 'forbiddenWords': len(pc_security.get_policy()['forbiddenPrograms'])}
