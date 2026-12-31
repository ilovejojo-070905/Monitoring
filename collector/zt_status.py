"""제로 트러스트 현황 (3단계, 2026-12-20): 지금 설정과 실제 상태를 항목별로 모아 보여준다.

"기능이 있다"가 아니라 "지금 켜져 있고 제대로 되고 있다"를 본다. 여기서 바꾸는 것은 없고, 고칠 화면으로 보낸다.
status: good(적용됨) / warn(일부만, 또는 켜는 것을 권장) / crit(지금 문제가 있음) / unknown(확인 못 함)
"""
import os
import time

import storage

DAY_MS = 86400000
PILLARS = ('사용자', '기기', '네트워크', '데이터', '로그·점검')


def _item(key, pillar, title, status, text, view):
    return {'key': key, 'pillar': pillar, 'title': title, 'status': status, 'text': text, 'view': view}


def key_files_open_to():
    """암호 키 파일을 서버 계정/SYSTEM/관리자가 아닌 일반 계정도 읽을 수 있으면 그 그룹 이름들, 확인할 수 없으면 None."""
    if os.name != 'nt':
        return None
    try:
        import win32security
        wide = {'S-1-1-0': '모든 사용자', 'S-1-5-11': '로그인한 사용자', 'S-1-5-32-545': 'Users', 'S-1-5-32-546': 'Guests'}
        found, checked = set(), 0
        for name in ('.infrasight_credentials_key', '.infrasight_secret_key'):
            path = os.path.join(storage.BASE_DIR, name)
            if not os.path.exists(path):
                continue
            checked += 1
            dacl = win32security.GetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION).GetSecurityDescriptorDacl()
            if dacl is None:
                return ['모든 사용자']
            for i in range(dacl.GetAceCount()):
                (kind, _), mask, sid = dacl.GetAce(i)[:3]
                sid = win32security.ConvertSidToStringSid(sid)
                if kind == 0 and mask & 0x1 and sid in wide:        # 허용 + 읽기
                    found.add(wide[sid])
        return sorted(found) if checked else None
    except Exception:
        return None


def _users(now_ms):
    from collector import access, login_watch
    p, lw = storage.get_security_policy(), login_watch.get_settings()
    users = [u for u in storage.list_users() if u['is_active']]
    no2fa = [u['username'] for u in users if u['role'] == 'ADMIN' and not u['totp_enabled']]
    op_no2fa = [u['username'] for u in users if u['role'] == 'OPERATOR' and not u['totp_enabled']]
    yield _item('admin2fa', '사용자', '관리자 2단계 인증', 'good' if p['requireAdminTotp'] and not no2fa else 'warn' if p['requireAdminTotp'] else 'crit',
                ('의무화됨' if p['requireAdminTotp'] else '의무화하지 않음') + (f" · 아직 등록하지 않은 관리자: {', '.join(no2fa)}" if no2fa else ''), 'security')
    if any(u['role'] == 'OPERATOR' for u in users):
        yield _item('op2fa', '사용자', '운영자 2단계 인증', 'good' if p['requireOperatorTotp'] and not op_no2fa else 'warn',
                    ('의무화됨' if p['requireOperatorTotp'] else '의무화하지 않음') + (f" · 등록하지 않은 운영자: {', '.join(op_no2fa)}" if op_no2fa else ''), 'security')
        free = [u['username'] for u in users if u['role'] == 'OPERATOR' and access.parse_scope(u['device_scope']) is None]
        yield _item('scope', '사용자', '운영자 담당 장비', 'warn' if free else 'good',
                    f"모든 장비를 바꿀 수 있는 운영자: {', '.join(free)}" if free else '운영자마다 담당 장비가 정해져 있음', 'users')
    yield _item('adminip', '사용자', '관리자 접속 위치 제한', 'good' if p['adminAllowedNetworks'] else 'warn', ', '.join(p['adminAllowedNetworks']) or '제한 없음', 'security')
    verify = lw['newIpVerify'] and lw['offHoursVerify']
    yield _item('risklogin', '사용자', '의심 로그인 확인', 'good' if verify else 'warn',
                '처음 보는 위치와 근무 시간 외 관리자 로그인은 한 번 더 확인' if verify else '일부만 확인하거나 알리기만 함', 'security')
    yield _item('sessionip', '사용자', '세션 도용 차단', 'good' if lw['ipChange'] == 'end' else 'warn',
                {'end': '세션 위치가 바뀌면 바로 끊음', 'alert': '알리기만 함', 'off': '꺼짐'}[lw['ipChange']], 'security')
    mh = p['sessionMaxHours']
    yield _item('sessionmax', '사용자', '로그인 유지 최대 시간', 'good' if mh and mh <= 12 else 'warn',
                f'로그인하고 {mh}시간이 지나면 다시 로그인' if mh else '제한 없음 -- 화면을 띄워 두면 계속 로그인 상태로 남음', 'security')
    weak = [u['username'] for u in users if u.get('password_weak')]
    yield _item('weakpw', '사용자', '비밀번호 규칙', 'warn' if weak else 'good',
                f"규칙에 맞지 않는 비밀번호를 쓰는 계정: {', '.join(weak)} -- 로그인할 때마다 바꾸기를 권함" if weak
                else '로그인할 때 확인한 계정은 모두 규칙에 맞는 비밀번호를 씀', 'users')
    r = access.review_overview(now_ms)
    stale = [a['username'] for a in r['accounts'] if a['idle']]
    yield _item('review', '사용자', '계정 정기 점검', 'warn' if r['overdue'] or not r['last'] or stale else 'good',
                (f"마지막 점검 {time.strftime('%Y-%m-%d', time.localtime(r['last']['at'] / 1000))}" if r['last'] else '아직 점검한 적 없음')
                + (' · 점검할 때가 지남' if r['overdue'] else '') + (f" · 안 쓰는 계정: {', '.join(stale)}" if stale else ''), 'users')


def _devices(now_ms):
    from collector import device_trust, pc_security
    d = device_trust.get_settings()['mode']
    yield _item('trusted', '기기', '중요 작업은 안전한 PC에서만', {'block': 'good', 'alert': 'warn', 'off': 'crit'}[d],
                {'block': '안전하지 않은 PC에서는 막음', 'alert': '알리기만 함', 'off': '꺼짐'}[d], 'security')
    c = pc_security.overview(now_ms)['counts']
    if c['total']:
        yield _item('posture', '기기', '사용자 PC 보안 상태', 'crit' if c['crit'] else 'warn' if c['warn'] or c['unknown'] else 'good',
                    f"전체 {c['total']}대 · 양호 {c['good']} · 주의 {c['warn']} · 위험 {c['crit']} · 확인 안 됨 {c['unknown']}", 'pcsecurity')
    else:
        yield _item('posture', '기기', '사용자 PC 보안 상태', 'warn', 'PC 에이전트를 설치한 PC가 없음', 'pcsecurity')
    yield from _server_pc()


def _server_pc():
    from collector import server_check
    s = server_check.status()
    if not s['supported']:
        return
    bad = [i['title'] for i in s['items'] if i['status'] == 'crit']
    c = s['counts']
    yield _item('serverpc', '기기', 'InfraSight 서버 PC', 'unknown' if not s['total'] else 'crit' if c['crit'] else 'warn' if c['warn'] else 'good',
                '아직 점검한 적 없음' if not s['total'] else (f"위험: {', '.join(bad)}" + (f" · 주의 {c['warn']}개" if c['warn'] else '') if bad else
                                                  f"주의 {c['warn']}개" if c['warn'] else f"{s['total']}개 항목 이상 없음"), None)


def _network(now_ms):
    from collector import agent_tls, config_audit, netsec, quarantine_proposals, threat_ip
    t = agent_tls.summary()
    yield _item('agenttls', '네트워크', '에이전트 통신 암호화', 'good' if t['require'] else 'warn',
                f"암호화 {len(t['secure'])} / {t['total']}대 · 암호화되지 않은 통신 " + ('거부함' if t['require'] else '허용 중'), 'security')
    new = sum(d['status'] == 'new' for d in storage.nac_load_all().values())
    on = netsec.get_settings()['enabled']
    yield _item('nac', '네트워크', '미등록 기기 탐지', 'crit' if not on else 'warn' if new else 'good',
                '꺼짐' if not on else f'확인하지 않은 기기 {new}대' if new else '새 기기가 보이면 알림', 'netsec')
    s = netsec.snmp_overview()['counts']
    if s['total']:
        yield _item('snmp', '네트워크', '장비 SNMP 암호화', 'crit' if s['crit'] else 'warn' if s['warn'] else 'good',
                    f"전체 {s['total']}대 · 안전 {s['good']} · 평문 등 주의 {s['warn']} · 위험 {s['crit']}", 'netsec')
    a = config_audit.overview(now_ms)['counts']
    if a['total']:
        yield _item('devcfg', '네트워크', '네트워크 장비 설정', 'crit' if a['crit'] else 'warn' if a['warn'] else 'unknown' if a['unknown'] else 'good',
                    f"전체 {a['total']}대 · 양호 {a['good']} · 주의 {a['warn']} · 위험 {a['crit']} · 확인 안 됨 {a['unknown']}", 'netsec')
    from collector import pc_watch
    w = pc_watch.status(now_ms)
    if w['pcs']:
        yield _item('pcwatch', '기기', 'PC 위험 감시', 'crit' if w['openCrit'] else 'warn' if w['open'] or w['supported'] < w['pcs'] else 'good',
                    f"확인하지 않은 위험 {w['open']}건" if w['open'] else f"{w['pcs']}대 중 {w['supported']}대 감시 중" + (f" (에이전트 {w['minAgent']} 이상 필요)" if w['supported'] < w['pcs'] else ''), 'pcsecurity')
    t = threat_ip.status(now_ms)
    yield _item('threat', '네트워크', '악성 IP 통신 확인', 'crit' if t['recentCrit'] else 'warn' if t['recent'] or not t['total'] or t['stale'] or not (t['exporters'] or t['agents']) else 'good',
                f"최근 하루 동안 악성으로 알려진 IP와의 통신 {t['recent']}건" if t['recent'] else '꺼짐 -- 비교할 목록이 없음' if not t['total']
                else '목록을 일주일 넘게 새로 받지 못함' if t['stale'] else '이 서버 PC의 통신만 확인 중 (Flow를 보내는 장비와 감시 중인 PC가 없음)' if not (t['exporters'] or t['agents'])
                else f"목록 {t['total']:,}개와 비교 중 · 찾은 것 없음", 'netsec')
    q, n = quarantine_proposals.get_settings(), quarantine_proposals.open_count()
    yield _item('isolate', '네트워크', '위험 PC 격리', 'warn' if not q['enabled'] or n else 'good',
                '제안 꺼짐' if not q['enabled'] else f'승인을 기다리는 제안 {n}건' if n else '해결되지 않는 위험 PC를 찾으면 격리를 제안', 'netsec')


def _data(now_ms):
    import backup_vault
    cfg, st = backup_vault.get_config(), backup_vault.get_state()
    ok = st.get('lastOkAt')
    if not cfg['enabled']:
        yield _item('backup', '데이터', '암호화 백업', 'crit', '꺼짐', 'backup')
    else:
        old = not ok or now_ms - ok > 2 * DAY_MS
        yield _item('backup', '데이터', '암호화 백업', 'crit' if old else 'good',
                    ('마지막 성공 ' + time.strftime('%Y-%m-%d %H:%M', time.localtime(ok / 1000)) if ok else '아직 성공한 백업이 없음') + (' · 이틀 넘게 백업되지 않음' if ok and old else ''), 'backup')
    wide = key_files_open_to()
    yield _item('keys', '데이터', '암호 키 파일 보호', 'unknown' if wide is None else 'crit' if wide else 'good',
                '권한을 확인하지 못함' if wide is None else f"{', '.join(wide)} 그룹도 읽을 수 있음 -- ops\\protect-secrets.ps1을 실행하세요" if wide else '서버 계정과 관리자만 읽을 수 있음', None)


def _visibility(now_ms):
    import audit_chain
    from collector import siem, vuln_check
    conn = storage.get_db()
    try:
        chain = audit_chain.verify(conn)
    finally:
        conn.close()
    yield _item('audit', '로그·점검', '감사 로그 위변조 감지', 'good' if chain['ok'] else 'crit', f"{chain['total']}건 이상 없음" if chain['ok'] else audit_chain.describe(chain), 'security')
    s = siem.status()
    yield _item('siem', '로그·점검', '보안 로그 외부 보관', 'warn' if not s['settings']['enabled'] else 'crit' if s['error'] else 'good',
                '꺼짐 -- 서버가 침해되면 로그도 함께 잃을 수 있음' if not s['settings']['enabled'] else f"전송 실패: {s['error']}" if s['error'] else f"{s['settings']['host']}로 전송 중", None)
    v = vuln_check.status()
    old = not v['checkedAt'] or now_ms - v['checkedAt'] > 30 * DAY_MS
    yield _item('vuln', '로그·점검', '소프트웨어 취약점 점검', 'crit' if v['openHigh'] else 'warn' if old or v['open'] or not v['auto'] else 'good',
                '아직 점검한 적 없음' if not v['checkedAt'] else (f"알려진 취약점 {v['open']}건" if v['open'] else '알려진 취약점 없음')
                + f" ({time.strftime('%Y-%m-%d', time.localtime(v['checkedAt'] / 1000))})" + ('' if v['auto'] else ' · 자동 점검 꺼짐'), None)


def overview(now_ms=None):
    """한 분야에서 오류가 나도 나머지는 보여준다."""
    now_ms = now_ms or int(time.time() * 1000)
    items = []
    for pillar, fn in zip(PILLARS, (_users, _devices, _network, _data, _visibility)):
        try:
            items += list(fn(now_ms))
        except Exception as e:
            from applog import app_logger
            app_logger.exception('zt_status: %s', pillar)
            items.append(_item('error-' + pillar, pillar, f'{pillar} 항목', 'unknown', f'확인하지 못했습니다 ({type(e).__name__})', None))
    counts = {s: sum(i['status'] == s for i in items) for s in ('good', 'warn', 'crit', 'unknown')}
    return {'pillars': PILLARS, 'items': items, 'counts': counts, 'total': len(items), 'at': now_ms}
