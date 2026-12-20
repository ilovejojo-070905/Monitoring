"""이상 로그인 감지 (제로 트러스트 B, 2026-12-18).

로그인/인증 성공·실패 때 server.py가 부르고, 수상한 경우 이벤트/장애(SECURITY)에 기록한다
(알림 채널로도 나감). 감지 항목 -- 각각 보안 화면 "보안 정책" 카드에서 켜고 끈다:

- 처음 보는 위치: 그 계정이 전에 로그인한 적이 있는데, 이 IP에서는 처음 (서버 PC 자신 제외)
- 근무 시간 외 관리자 로그인: ADMIN 계정이 정한 근무 시간 밖(주말 포함 여부 선택)에 로그인
- 반복 실패: 같은 IP에서 10분 동안 로그인/2FA/재확인 실패가 기준 횟수 이상,
  잠긴 계정으로 로그인 시도, 허용되지 않은 위치에서 관리자 로그인 시도

같은 내용은 30분에 한 번만 알린다(무차별 대입 중에 알림이 수백 건 쏟아지지 않게).
알린 다음의 대응(관리자 승인 대기, 세션 종료)은 login_guard.py가 맡고, 무엇을 할지는 여기 설정에 함께 둔다.
판단 근거는 감사 로그(audit_log)라 서버를 다시 시작해도 "처음 보는 위치" 판단은 유지된다.
이 모듈의 실패가 로그인 자체를 막아서는 안 되므로 바깥 진입점은 예외를 전부 삼킨다.
"""
import ipaddress
import json
import threading
import time
from datetime import datetime

import storage

SETTING_KEY = 'security_login_alerts'
DEFAULTS = {
    'newIp': True,
    'offHours': True,
    'workStart': 8,        # 근무 시작 시각(시)
    'workEnd': 20,         # 근무 끝 시각(시) -- 이 시각부터는 근무 시간 외
    'weekendOff': True,    # 토/일은 하루 종일 근무 시간 외로 본다
    'bruteForce': True,
    'failThreshold': 5,
    'newIpVerify': False,     # 처음 보는 위치: 2FA 없는 계정은 관리자 승인 후 로그인
    'offHoursVerify': False,  # 근무 시간 외 관리자: 위와 같음
    'ipChange': 'alert',      # 세션 도중 위치 변경: off / alert / end
}
IP_CHANGE_MODES = ('off', 'alert', 'end')
FAIL_WINDOW_MS = 10 * 60 * 1000
DEDUP_SEC = 30 * 60
SOURCE = 'InfraSight 보안'
CATEGORY = 'SECURITY'
WEEKDAYS = '월화수목금토일'

_LOCK = threading.Lock()
_LAST_ALERT = {}   # dedup key -> epoch sec


def get_settings():
    try:
        saved = json.loads(storage.get_setting(SETTING_KEY) or '{}')
    except Exception:
        saved = {}
    s = dict(DEFAULTS)
    if isinstance(saved, dict):
        s.update({k: v for k, v in saved.items() if k in DEFAULTS})
    return s


def normalize_settings(body):
    if body is None:
        return get_settings()
    if not isinstance(body, dict):
        raise ValueError('이상 로그인 알림 설정 형식이 올바르지 않습니다')

    def _int(key, lo, hi, label):
        try:
            v = int(body.get(key, DEFAULTS[key]))
        except (TypeError, ValueError):
            raise ValueError(f'{label}은(는) 숫자로 입력해주세요')
        if not lo <= v <= hi:
            raise ValueError(f'{label}은(는) {lo}~{hi} 사이여야 합니다')
        return v
    cur = get_settings()      # 새 항목을 모르는 예전 화면이 저장해도 지금 값을 유지한다
    new_verify, off_verify = (bool(body.get(k, cur[k])) for k in ('newIpVerify', 'offHoursVerify'))
    ip_change = body.get('ipChange', cur['ipChange'])
    if ip_change not in IP_CHANGE_MODES:
        raise ValueError('세션 도중 위치 변경 설정이 올바르지 않습니다')
    s = {
        # 승인을 요구하려면 감지도 켜져 있어야 한다
        'newIp': bool(body.get('newIp', DEFAULTS['newIp'])) or new_verify,
        'offHours': bool(body.get('offHours', DEFAULTS['offHours'])) or off_verify,
        'newIpVerify': new_verify,
        'offHoursVerify': off_verify,
        'ipChange': ip_change,
        'workStart': _int('workStart', 0, 23, '근무 시작 시각'),
        'workEnd': _int('workEnd', 1, 24, '근무 끝 시각'),
        'weekendOff': bool(body.get('weekendOff', DEFAULTS['weekendOff'])),
        'bruteForce': bool(body.get('bruteForce', DEFAULTS['bruteForce'])),
        'failThreshold': _int('failThreshold', 3, 50, '실패 횟수 기준'),
    }
    if s['workStart'] >= s['workEnd']:
        raise ValueError('근무 시작 시각은 끝 시각보다 빨라야 합니다')
    return s


def set_settings(s):
    storage.set_setting(SETTING_KEY, json.dumps(s))


def _is_loopback(ip):
    try:
        a = ipaddress.ip_address((ip or '').split('%')[0])
        if getattr(a, 'ipv4_mapped', None):
            a = a.ipv4_mapped
        return a.is_loopback
    except ValueError:
        return False


def _short(name):
    """로그인 실패의 사용자 이름은 공격자가 아무 문자열이나 넣을 수 있다 -- 알림 문구에는 짧게."""
    name = str(name or '-').replace('\n', ' ').replace('\r', ' ')
    return name[:40] + ('…' if len(name) > 40 else '')


def _alert(severity, message, key, now=None):
    now = now or time.time()
    with _LOCK:
        if now - _LAST_ALERT.get(key, 0) < DEDUP_SEC:
            return False
        _LAST_ALERT[key] = now
    storage.add_incident(severity, SOURCE, CATEGORY, message)
    return True


def reset_dedup():
    with _LOCK:
        _LAST_ALERT.clear()


def is_off_hours(ts_ms, s):
    dt = datetime.fromtimestamp(ts_ms / 1000)
    if s['weekendOff'] and dt.weekday() >= 5:
        return True
    return not (s['workStart'] <= dt.hour < s['workEnd'])


def _is_new_ip(username, ip):
    return bool(ip) and not _is_loopback(ip) and storage.has_prior_login(username) and not storage.has_prior_login(username, ip)


def verify_reasons(username, role, ip, now_ms=None):
    """이 로그인을 관리자 승인 전까지 세워 둬야 하는 이유들(없으면 빈 목록). 서버 PC 자신은 언제나 빈 목록.
    알림과 달리 예외를 삼키지 않는다 -- 확인에 실패했는데 통과시키면 이 기능이 없는 것과 같다."""
    if _is_loopback(ip):
        return []
    s, out = get_settings(), []
    if s['newIpVerify'] and _is_new_ip(username, ip):
        out.append('처음 보는 위치')
    if s['offHoursVerify'] and role == 'ADMIN' and is_off_hours(now_ms or int(time.time() * 1000), s):
        out.append('근무 시간 외 관리자 로그인')
    return out


def on_login_held(username, ip, reasons):
    try:
        return _alert('warn', f'[보안] {_short(username)} 계정의 로그인이 관리자 승인을 기다리고 있습니다 ({ip or "-"}, {", ".join(reasons)})',
                      f'held:{username}:{ip}')
    except Exception as e:
        _log(e)
        return False


def on_elevation_requested(username, to_role, minutes, reason):
    try:
        role = {'ADMIN': '관리자', 'OPERATOR': '운영자'}.get(to_role, to_role)
        return _alert('warn', f'[보안] {_short(username)} 계정이 {role} 권한을 {minutes}분 동안 요청했습니다 -- {reason}. 보안 화면에서 승인하거나 거절해주세요',
                      f'elevation:{username}:{to_role}')
    except Exception as e:
        _log(e)
        return False


def on_untrusted_device(username, ip, why, blocked):
    try:
        return _alert('warn', f'[보안] {_short(username)} 계정이 안전하지 않은 PC({ip or "-"})에서 중요 작업을 '
                              + ('하려고 해 막았습니다' if blocked else '했습니다') + f' -- {why}', f'device:{username}:{ip}:{blocked}')
    except Exception as e:
        _log(e)
        return False


def on_session_moved(username, before, ip, ended):
    try:
        return _alert('warn', f'[보안] {_short(username)} 계정의 로그인 세션이 다른 위치에서 사용됐습니다 ({before or "-"} → {ip or "-"})'
                              + (' -- 세션을 끊었습니다' if ended else ''), f'moved:{username}:{ip}')
    except Exception as e:
        _log(e)
        return False


def on_login_success(username, role, ip, now_ms=None):
    """로그인이 완전히 끝난 직후(감사 로그에 LOGIN을 쓰기 전에) 부른다."""
    try:
        now_ms = now_ms or int(time.time() * 1000)
        s = get_settings()
        fired = []
        if s['newIp'] and _is_new_ip(username, ip):
            if _alert('warn', f'[보안] {_short(username)} 계정이 처음 보는 위치({ip})에서 로그인했습니다',
                      f'newip:{username}:{ip}'):
                fired.append('newIp')
        if s['offHours'] and role == 'ADMIN' and is_off_hours(now_ms, s):
            dt = datetime.fromtimestamp(now_ms / 1000)
            if _alert('warn', f'[보안] 관리자 {_short(username)} 계정이 근무 시간 외({WEEKDAYS[dt.weekday()]} '
                              f'{dt:%H:%M})에 로그인했습니다 ({ip or "-"})',
                      f'offhours:{username}:{dt:%Y%m%d%H}'):
                fired.append('offHours')
        return fired
    except Exception as e:
        _log(e)
        return []


def on_auth_failure(username, ip, kind, now_ms=None):
    """실패를 감사 로그에 쓴 직후 부른다. kind: LOGIN_FAILED / TOTP_FAILED / STEP_UP_FAILED /
    ACCOUNT_LOCKED / ADMIN_IP_BLOCKED."""
    try:
        now_ms = now_ms or int(time.time() * 1000)
        s = get_settings()
        if not s['bruteForce']:
            return []
        fired = []
        if kind == 'ACCOUNT_LOCKED':
            if _alert('crit', f'[보안] 잠긴 {_short(username)} 계정으로 로그인 시도가 계속되고 있습니다 ({ip or "-"})',
                      f'locked:{username}'):
                fired.append('locked')
        elif kind == 'ADMIN_IP_BLOCKED':
            if _alert('warn', f'[보안] 허용되지 않은 위치({ip or "-"})에서 관리자 계정({_short(username)}) 접속 시도',
                      f'ipblock:{ip}'):
                fired.append('ipBlocked')
        if ip:
            n, users = storage.auth_failures_since(ip, now_ms - FAIL_WINDOW_MS)
            if n >= s['failThreshold']:
                names = ', '.join(_short(u) for u in users[:5]) or '-'
                if _alert('crit', f'[보안] {ip}에서 10분 동안 로그인·인증 실패 {n}회 (계정: {names})', f'brute:{ip}'):
                    fired.append('bruteForce')
        return fired
    except Exception as e:
        _log(e)
        return []


def _log(e):
    try:
        from applog import app_logger
        app_logger.warning('이상 로그인 감지 처리 실패: %s: %s', type(e).__name__, e)
    except Exception:
        pass
