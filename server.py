"""
InfraSight local monitoring service.

Serves the dashboard and a small JSON API. Actual monitoring (local psutil,
agent reports, ping/TCP reachability, SNMP) is done by the collector/
package on a per-device APScheduler schedule; this file only wires up Flask
routes and reads/writes the shared state in collector.state / storage.

Run:  python server.py   (see start.bat for a one-click launcher)
"""
import base64
import html
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import defaultdict, deque
from datetime import timedelta, datetime, timezone
from functools import wraps

import psutil
from flask import Flask, Response, g, jsonify, redirect, request, send_file, send_from_directory, session
from flask import sessions as flask_sessions
from itsdangerous import BadSignature, SignatureExpired
from waitress import serve
from werkzeug.middleware.proxy_fix import ProxyFix

import audit_chain
import backup_vault
import password_policy
import storage
import validation
import totp
from applog import app_logger, safe_log_value
from collector import state, scheduler, health, metrics, thresholds, maintenance, sla, report_delivery, public_status
import reports
import network_bulk_import
from collector import agent_collector, ping_collector
from collector.snmp_collector import SNMP_AVAILABLE
from collector import snmp_collector
from collector import loadstats
from collector import snmp_profiles
from collector import pc_locator
from collector import topology
from collector import pc_agents
from collector import agent_tls
from collector import pc_security
from collector import login_watch
from collector import login_guard
from collector import device_trust
from collector import netsec
from collector import quarantine_proposals
from collector import access
from collector import siem
from collector import vuln_check
from collector import config_audit
from collector import server_check
from collector import threat_ip
from collector import pc_watch
from collector import zt_status
from collector import pc_groups
from collector import pc_correlate
from collector import report_clock
from collector import discovery
from collector import flow_listener
from collector import syslog_listener
from collector import device_control
from collector import config_backup

BASE_DIR = storage.BASE_DIR
PORT = storage.PORT
LOCAL_ID = storage.LOCAL_ID

app = Flask(__name__, static_folder=None)


class _TrustedProxyFix:
    """Like werkzeug's ProxyFix, but only honors X-Forwarded-* headers when
    the request's actual TCP peer is this machine itself -- i.e. it really
    did come through the local Caddy reverse proxy (Caddyfile points
    reverse_proxy at 127.0.0.1:5057). Without this guard, plain ProxyFix
    would trust X-Forwarded-For on *every* request, including one sent
    directly to waitress's 0.0.0.0:5057 listener (still open for
    not-yet-migrated agents/browsers -- see the Caddyfile's comments on the
    transition period): a remote client could forge its own X-Forwarded-For
    and corrupt every audit_log row's source_ip. Once 5057 is firewalled to
    localhost-only, that direct path goes away and this reduces to plain
    ProxyFix behavior."""
    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app
        self._proxied = ProxyFix(wsgi_app, x_for=1, x_proto=1, x_host=0, x_port=0, x_prefix=0)

    def __call__(self, environ, start_response):
        if environ.get('REMOTE_ADDR') in ('127.0.0.1', '::1'):
            return self._proxied(environ, start_response)
        return self.wsgi_app(environ, start_response)


# Security hardening Phase E: see _TrustedProxyFix above for why this isn't
# just werkzeug's ProxyFix directly. This is what makes request.remote_addr
# (used everywhere audit_log records source_ip) show the real browser/agent
# IP again instead of always "127.0.0.1" once Caddy is in front.
app.wsgi_app = _TrustedProxyFix(app.wsgi_app)


# ------------------------------------------------------------------ auth --
def _load_or_create_secret_key():
    # A dotfile next to the DB, outside anything Flask ever serves (static_folder
    # is None and send_from_directory only ever names index.html/agent.py/dist/*
    # explicitly) -- so sessions survive a server restart without the signing
    # key living in source code.
    path = os.path.join(BASE_DIR, '.infrasight_secret_key')
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(key)
    return key


app.secret_key = _load_or_create_secret_key()
# Security hardening Phase B section 2/23: idle-timeout the session. The
# *sliding* part (a dashboard tab left open and actively polling never
# idles out, but a closed/forgotten one does after 30 min) depends on
# session.permanent=True at every login site below -- Flask's
# should_set_cookie() only re-signs (refreshes) the cookie on a response
# when session.modified is True OR (session.permanent AND
# SESSION_REFRESH_EACH_REQUEST). A plain polling request that doesn't touch
# the session dict leaves session.modified False, so without
# session.permanent the second condition is always False too: the cookie
# is never resent, its embedded timestamp never advances, and the session
# hard-expires exactly PERMANENT_SESSION_LIFETIME after login no matter how
# continuously the dashboard is being used right then. Confirmed as the
# cause of a real "로그인 중에 갑자기 로그아웃됨" report after a few days of
# this *not* being set (see the reboot-cookie history below for why it was
# removed in the first place) -- restored here, sliding-idle-timeout is the
# actual intent.
#
# SameSite=Lax stops the cookie being sent on cross-site POST/PUT/DELETE,
# which is most of what CSRF relies on; the explicit CSRF token below
# covers the rest.
#
# Reboot-cookie history (why session.permanent being on does NOT bring back
# the original "still logged in after a reboot" bug): a permanent cookie
# carries its own Expires/Max-Age, so the browser persists it to disk and
# it survives the browser (and the whole PC) restarting -- and separately,
# even a non-permanent "session cookie" isn't reliably gone after a restart
# either, since Chrome/Edge's "continue where you left off" (and Firefox's
# "restore previous session") deliberately keep those alive too, so neither
# cookie flavor can be trusted to enforce "logged out after reboot" on its
# own. What actually fixed that report is BOOT_TIME below, independent of
# any cookie attribute: captured once when this process starts, every
# session carries the BOOT_TIME it was issued under (session['boot'] at
# each login site) and require_role() rejects a mismatch exactly like a
# session_version mismatch. A reboot restarts this process too (the
# supervisor scheduled task), so the freshly-imported BOOT_TIME is new and
# every pre-reboot session -- however the browser preserved its cookie --
# stops validating immediately, regardless of session.permanent. A plain
# backend crash/auto-restart with no real reboot leaves BOOT_TIME
# unchanged, so that case still doesn't force everyone to re-login.
#
# Bug found the hard way: psutil.boot_time() is NOT bit-for-bit identical
# across separate process launches on the same, never-rebooted machine --
# confirmed directly (three separate `python -c` calls returned
# 1791284431.2269921 / .226992 / .2269921, a few ULPs apart, likely from
# how it derives boot time as time.time() minus uptime internally). With
# exact float equality, that jitter alone made *every* plain backend
# restart (several a day while iterating on this app -- nothing to do with
# an actual reboot) silently invalidate every logged-in session. Rounded
# to whole seconds: a real reboot still differs by minutes at the very
# least, so this loses none of the real detection while absorbing noise
# many orders of magnitude smaller than what it's meant to catch.
BOOT_TIME = round(psutil.boot_time())
#
# Security review pass: SESSION_COOKIE_SECURE was left off through Phase E
# (HTTPS via Caddy) landing -- the comment here used to say "revisit once
# HTTPS is in place" and then nobody did, so the login session cookie was
# still being sent over plain HTTP too. Now that Caddy is the supervised,
# always-on way this app is accessed, Secure is on: the browser will refuse
# to store or send this cookie over anything but HTTPS. This is a deliberate
# breaking change for the *old* http://<ip>:5057-direct login path (see
# start.bat, updated to open the HTTPS address) -- accepted intentionally
# rather than leaving the session cookie interceptable on the LAN.
# api_agent_report is unaffected either way: it was never cookie-based (the
# device token travels in the request body, not a cookie).
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SECURE'] = True
# Security hardening Phase G (audit item #17, "요청 크기 제한 없음"): without
# this, waitress's own default (1GB) is the only limit on a request body --
# a device-registration or SMTP-settings payload has no legitimate reason to
# be anywhere near this large. 2MB comfortably fits the largest real payload
# (a metrics query response is a GET, not bounded by this at all) with
# headroom, while still refusing a deliberately oversized POST.
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024

# 실측으로 겪은 문제(2026-11-03, 다른 PC에서 "계속 로그인 화면으로 튕긴다"
# 보고): logs/app.log의 AUTH-DIAG 진단 로그(_log_unauthorized_diag 참고)로
# 확인한 실제 원인 -- 그 PC(VM으로 추정)의 시스템 시계가 주기적으로(매분
# 근처) 몇 초~1분 가까이 뒤로 보정되면서, 바로 직전에 발급된 세션 쿠키의
# 서명 타임스탬프가 "방금 서명됐는데 현재 시각보다 미래"인 상태가 되고,
# itsdangerous의 TimestampSigner는 서명 나이가 음수(0보다 작음)인 경우를
# 무조건 SignatureExpired로 처리한다(itsdangerous/timed.py의 `if age < 0:
# raise SignatureExpired(...)` -- 소스 직접 확인). 서명(HMAC) 검증 자체는
# 이미 통과한 뒤에 나이만 보고 거부하는 것이므로, 쿠키가 위조된 게 전혀
# 아니라 순전히 시계 드리프트 때문에 정상 사용자가 로그아웃당하는 상황.
# NTP/하이퍼바이저 시간 동기화로 인한 수 초~수십 초짜리 시계 뒤틀림은
# 실제 운영 환경(특히 VM)에서 드물지 않으므로, 작은 음수 나이(최대
# CLOCK_SKEW_LEEWAY_SECONDS)는 세션을 끊지 않고 그냥 받아들인다 -- 서명이
# 이미 암호학적으로 검증된 뒤라 안전하다. 30분 유휴 타임아웃 자체(너무
# '오래된' 양수 나이)는 전혀 안 건드림: 이 완화는 '미래 시각으로 보이는'
# 경우에만, 그것도 몇 분 이내로만 적용된다.
CLOCK_SKEW_LEEWAY_SECONDS = 120


class _ClockSkewTolerantSessionInterface(flask_sessions.SecureCookieSessionInterface):
    def open_session(self, app, request):
        s = self.get_signing_serializer(app)
        if s is None:
            return None
        val = request.cookies.get(self.get_cookie_name(app))
        if not val:
            return self.session_class()
        max_age = int(app.permanent_session_lifetime.total_seconds())
        try:
            data = s.loads(val, max_age=max_age)
            return self.session_class(data)
        except SignatureExpired as e:
            if e.date_signed is not None:
                age = (datetime.now(timezone.utc) - e.date_signed).total_seconds()
                if -CLOCK_SKEW_LEEWAY_SECONDS <= age < 0:
                    try:
                        # e.payload는 TimestampSigner.unsign()이 HMAC 서명
                        # 검증까지 이미 통과한 뒤, 나이 체크에서만 걸려 붙여둔
                        # base64-디코딩된 원본 바이트 -- load_payload()로
                        # 역직렬화하면 정상 성공 경로와 동일한 세션 데이터.
                        data = s.load_payload(e.payload)
                        app_logger.warning(
                            '[AUTH-DIAG] 시계 드리프트(age=%.1f초)를 허용 범위 내로 보고 세션 유지: %s %s',
                            age, request.method, request.path)
                        return self.session_class(data)
                    except Exception:
                        pass
            return self.session_class()
        except BadSignature:
            return self.session_class()


app.session_interface = _ClockSkewTolerantSessionInterface()

CSRF_METHODS = ('POST', 'PUT', 'DELETE', 'PATCH')

# Security hardening Phase B section 3: per-IP login rate limit, on top of the
# per-account lockout in storage.verify_login. In-memory only (a restart
# clears it) -- this is a coarse net-abuse guard, not the primary defense.
_login_attempts_by_ip = defaultdict(deque)
# waitress는 여러 스레드로 요청을 처리한다 -- 아래 두 제한기의 dict를 한
# 스레드가 훑는 사이 다른 스레드가 키를 넣으면 "dictionary keys changed
# during iteration"으로 요청이 500이 됐다(운영 2026-12-03, health-public이
# 실패해 supervisor의 먹통 판정에 한 번 더 걸림). 각자 락으로 감싼다.
_login_attempts_lock = threading.Lock()
IP_WINDOW_SEC = 300
IP_MAX_ATTEMPTS = 20


def _ip_rate_limited(ip):
    with _login_attempts_lock:
        return _ip_rate_limited_locked(ip)


def _ip_rate_limited_locked(ip):
    now = time.time()
    # Code review pass, finding #2: an IP's own deque emptying out (the loop
    # below) only ever gets noticed if that same IP shows up again later --
    # one attempt from an IP that never returns left a permanent, never-
    # collected dict entry. This endpoint is low-traffic (login attempts
    # only), so sweeping every known IP here each call is cheap, and it's
    # the only reliable way to actually bound the dict's size over time.
    stale = [k for k, dq in _login_attempts_by_ip.items() if not dq or now - dq[-1] > IP_WINDOW_SEC]
    for k in stale:
        del _login_attempts_by_ip[k]
    dq = _login_attempts_by_ip[ip]
    while dq and now - dq[0] > IP_WINDOW_SEC:
        dq.popleft()
    if len(dq) >= IP_MAX_ATTEMPTS:
        return True
    dq.append(now)
    return False


# 3-4 "외부 접근을 위한 ... 접근 제어 검토": the public status page has no
# login to rate-limit attempts against, but it's still an unauthenticated
# endpoint reachable by anyone on the internet once exposed -- a separate,
# more generous limiter (page views legitimately fire several API calls at
# once) than the login one, so a scraping/DoS-ish burst from one IP can't
# peg the collector thread pool that's also serving the real monitoring
# workload.
_public_requests_by_ip = defaultdict(deque)
_public_requests_lock = threading.Lock()
PUBLIC_IP_WINDOW_SEC = 60
PUBLIC_IP_MAX_REQUESTS = 120


def _public_rate_limited(ip):
    with _public_requests_lock:
        return _public_rate_limited_locked(ip)


def _public_rate_limited_locked(ip):
    now = time.time()
    stale = [k for k, dq in _public_requests_by_ip.items() if not dq or now - dq[-1] > PUBLIC_IP_WINDOW_SEC]
    for k in stale:
        del _public_requests_by_ip[k]
    dq = _public_requests_by_ip[ip]
    while dq and now - dq[0] > PUBLIC_IP_WINDOW_SEC:
        dq.popleft()
    if len(dq) >= PUBLIC_IP_MAX_REQUESTS:
        return True
    dq.append(now)
    return False


# 사용자 요청(2026-11-10, "모니터링 시스템에서 장비 등록하고나서, 등록된
# PC에서 에이전트를 바로 받아서 설치하고 싶은데 ... 로그인 필요 없이
# 웹으로 접속하면 클릭하라는 화면 뜨면 거기서 클릭해서 받고 싶은거야"):
# 에이전트 토큰은 원래 DB에 평문으로 남기지 않고(_register_device_core의
# 주석 참고) 등록/재발급 응답 한 번으로 평문이 영구히 사라지는 구조였다
# -- "로그인 없이 아무 때나 장비를 골라 토큰을 받아가는" 페이지를 그냥
# 만들면 이 보안 설계를 무력화하게 된다(LAN의 누구나 등록된 장비 아무거나
# 골라 에이전트 토큰을 받을 수 있게 됨). 그래서 "등록/재발급 직후
# 짧은 시간(기본 30분) 동안만" 로그인 없이도 /install 페이지에서 보이게
# 완화한다 -- DB가 아니라 메모리에만 발급 시각과 함께 들고 있다가
# 그 뒤로는(또는 서버 재시작 시) 완전히 사라진다. 토큰을 "누가" 꺼내
# 보여줄 수 있게 할지(등록 직후뿐)는 여전히 로그인한 관리자만 결정할 수
# 있고, 이 창구는 그 관리자가 이미 허락한 그 짧은 시간 동안의 "셀프
# 다운로드 보조 수단"일 뿐이다.
_recent_agent_tokens = {}  # device_id -> (token, issued_at_monotonic_time)
AGENT_INSTALL_WINDOW_SEC = 30 * 60


def _remember_recent_agent_token(device_id, token):
    _recent_agent_tokens[device_id] = (token, time.time())


def _list_pending_agent_installs():
    """/install 공개 페이지(아래 /api/install/pending)가 보여줄 목록.
    시간창이 지났거나, 장비가 삭제/수정(agent 모드 아니게 됨)됐거나,
    이미 에이전트가 최소 한 번 연결됐으면(agent_started_at이 참) -- 더
    보여줄 이유가 없으므로 그 자리에서 메모리에서도 지운다."""
    now = time.time()
    out = []
    for device_id, (token, issued_at) in list(_recent_agent_tokens.items()):
        if now - issued_at > AGENT_INSTALL_WINDOW_SEC:
            del _recent_agent_tokens[device_id]
            continue
        device_row = storage.load_device(device_id)
        if not device_row or device_row['mode'] != 'agent' or device_row.get('agent_started_at'):
            del _recent_agent_tokens[device_id]
            continue
        os_field = (device_row['fields'].get('os') or '').strip().lower()
        out.append({
            'id': device_id,
            'name': device_row['name'],
            'os': 'linux' if os_field == 'linux' else 'windows',
            # 상대경로로 내려준다 -- index.html의 agentInstallerUrl과 같은
            # 이유(위 _agent_install_info 주석 참고): 이 페이지를 http:5057로
            # 보든 https:8443(Caddy)로 보든, 클라이언트가 자기 origin
            # 기준으로 이어붙이면 항상 맞는 주소가 된다.
            'installerUrl': f'/download/installer/{token}',
            'expiresInSec': int(AGENT_INSTALL_WINDOW_SEC - (now - issued_at)),
        })
    out.sort(key=lambda d: d['name'])
    return out


def _current_username():
    """The acting identity for this request, regardless of auth method --
    a browser session's username, or (5-2) an API token's owning user when
    this request authenticated via Authorization: Bearer instead. Every
    call site that used to read session.get('user')/session['user'] purely
    to answer "who did this" (audit attribution, ownership checks) should
    go through this instead, so those fields/checks stay correct for a
    token-authenticated request rather than silently seeing None or
    crashing on a direct session['user'] subscript."""
    return session.get('user') or getattr(g, 'api_token_row', {}).get('owner_username')


def _current_role():
    """Same idea as _current_username() but for the acting role/scope --
    an API token's scope is rank-compared via the exact same storage.
    ROLE_RANK table a session role is, so this is the one place code that
    needs "what rank is this request allowed to act as" should read from."""
    return getattr(g, 'role', None) or session.get('role') or getattr(g, 'api_token_row', {}).get('scope')


def audit(action, target=None, details=None):
    if getattr(g, 'elevation', None):
        details = f"{details + ' ' if details else ''}[임시 {g.elevation['to_role']} 권한]"
    storage.write_audit(_current_username(), action, target, details, request.remote_addr)


def _diff_str(before, after, keys):
    """Short 'field: old->new' summary for an audit log `details` string,
    listing only fields that actually changed (2nd dev pass, finding #2:
    edits used to log just the target id/name, with no record of what
    changed). Never pass a dict containing a password/token/SNMP credential
    here -- those stay out of every audit call by design (see the Security
    Hardening Phase review)."""
    parts = []
    for k in keys:
        b, a = before.get(k), after.get(k)
        if b != a:
            parts.append(f"{k}: {b!r}->{a!r}")
    return ', '.join(parts)


def _handle_token_auth(fn, token, min_role, args, kwargs):
    """5-2: the Authorization: Bearer branch of require_role() -- a
    completely separate code path from the session branch below (per
    "관리자 세션과 API 토큰 인증을 분리"), with its own scope check instead of
    session['role'], no CSRF check (a bearer token carries no ambient
    browser credential for a forged cross-site request to ride along on,
    unlike a cookie), and its own usage log instead of the CSRF/session
    audit events."""
    token_row = storage.find_api_token(token)
    if not token_row:
        return jsonify({'error': 'invalid_token'}), 401
    if storage.ROLE_RANK.get(token_row['scope'], -1) < storage.ROLE_RANK.get(min_role, 0):
        storage.write_audit(token_row['owner_username'], 'API_TOKEN_FORBIDDEN', target=request.path,
                             details=f"scope={token_row['scope']} needs {min_role}", source_ip=request.remote_addr)
        return jsonify({'error': 'forbidden'}), 403
    refused = _scope_refused(token_row['owner_username'], min_role)
    if refused:
        return refused
    g.api_token_row = token_row
    storage.touch_api_token_last_used(token_row['id'])
    resp = fn(*args, **kwargs)
    status_code = resp[1] if isinstance(resp, tuple) else getattr(resp, 'status_code', 200)
    storage.record_api_token_usage(token_row['id'], request.method, request.path, status_code, request.remote_addr)
    return resp


def _scope_refused(username, min_role):
    """담당 장비가 정해진 운영자(제로 트러스트 3단계)의 변경 요청이면 막을 응답을, 아니면 None."""
    if min_role != 'OPERATOR' or request.method not in CSRF_METHODS:
        return None
    why = access.refusal(username, request.endpoint, request.view_args)
    if not why:
        return None
    storage.write_audit(username, 'DEVICE_SCOPE_REFUSED', target=request.path, source_ip=request.remote_addr)
    return jsonify({'error': why, 'scopeRefused': True}), 403


def _effective_role(username):
    """로그인한 권한, 또는 관리자가 승인한 임시 권한이 살아 있으면 그 권한. 임시 관리자에게도 관리자 접속
    위치/시간 정책을 그대로 적용한다(맞지 않으면 세션을 끊지 않고 원래 권한으로만 둔다)."""
    role = session.get('role')
    if role not in storage.ROLE_RANK or role == 'ADMIN':
        return role
    grant = access.active_grant(session.get('sid'))
    if not grant:
        return role
    if request.method in CSRF_METHODS and request.path.startswith(access.PERSISTENT_PATHS):
        return role
    if grant['to_role'] == 'ADMIN' and _admin_place_refusal():
        return role
    g.elevation = grant
    return grant['to_role']


def _admin_place_refusal():
    """관리자 권한을 쓸 수 없는 위치/시간이면 이유를, 아니면 None."""
    policy = storage.get_security_policy()
    if not validation.ip_allowed(request.remote_addr, policy['adminAllowedNetworks']):
        return '관리자 접속이 허용된 위치가 아닙니다'
    if not validation.admin_time_allowed(policy['adminHours'], datetime.now(), request.remote_addr):
        return '관리자 접속이 허용된 시간이 아닙니다'
    return None


def _log_unauthorized_diag():
    """require_role()의 'unauthorized' 분기 전용 1회성 진단 헬퍼 -- 위
    require_role()의 호출부 주석 참고. Flask가 이미 삼켜버린 서명 검증
    실패 사유를 itsdangerous로 직접 재현해 logs/app.log에 남긴다. 쿠키
    '값' 자체는 세션 위조에 쓰일 수 있는 민감정보라 로그에 남기지 않고
    길이/사유만 남긴다."""
    try:
        raw = request.cookies.get(app.config['SESSION_COOKIE_NAME'])
        if not raw:
            app_logger.warning('[AUTH-DIAG] %s %s: 쿠키 자체가 요청에 없음', request.method, request.path)
            return
        try:
            serializer = app.session_interface.get_signing_serializer(app)
            serializer.loads(raw, max_age=int(app.config['PERMANENT_SESSION_LIFETIME'].total_seconds()))
            app_logger.warning('[AUTH-DIAG] %s %s: 서명 검증은 통과했는데 session에 user가 없음 (len=%d)',
                                request.method, request.path, len(raw))
        except SignatureExpired as e:
            # date_signed는 itsdangerous 2.0+부터 timezone-aware UTC라서
            # naive datetime.utcnow()와 바로 빼면 TypeError -- 실측으로 확인.
            age = (datetime.now(timezone.utc) - e.date_signed).total_seconds() if e.date_signed else None
            app_logger.warning('[AUTH-DIAG] %s %s: 만료된 서명 (len=%d, age=%s초, 허용=%d초)',
                                request.method, request.path, len(raw), age,
                                int(app.config['PERMANENT_SESSION_LIFETIME'].total_seconds()))
        except BadSignature:
            app_logger.warning('[AUTH-DIAG] %s %s: 서명 불일치 (len=%d) -- 시크릿 키가 발급 시점과 다를 가능성',
                                request.method, request.path, len(raw))
        except Exception as e:
            app_logger.warning('[AUTH-DIAG] %s %s: 디코딩 중 예외 %s: %s',
                                request.method, request.path, type(e).__name__, e)
    except Exception as e:
        app_logger.warning('[AUTH-DIAG] 진단 로직 자체 실패: %s: %s', type(e).__name__, e)


def require_role(min_role='VIEWER'):
    """Replaces the old login_required for every protected route: checks the
    user is logged in, that their session hasn't been invalidated by a
    logout/password-change elsewhere (session_version), that their role meets
    the route's minimum, and -- for state-changing methods -- that a valid
    CSRF token was sent. Also accepts an Authorization: Bearer <api-token>
    in place of a session entirely (5-2) -- see _handle_token_auth above."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get('Authorization', '')
            if auth_header.startswith('Bearer '):
                return _handle_token_auth(fn, auth_header[7:].strip(), min_role, args, kwargs)
            username = session.get('user')
            if not username:
                # 실측 진단용(2026-11-03, 다른 PC에서 "계속 로그인 화면으로
                # 튕긴다" 보고): 정상적으로 서명된 쿠키가 들어오는데도
                # session.get('user')가 비어있는 경우가 반복됐다 -- Flask의
                # open_session()이 서명 검증 실패를 내부에서 조용히 삼키고
                # 빈 세션만 돌려주기 때문에, 원래는 "쿠키가 아예 없었다"와
                # "서명/만료 검증에 실패했다"를 구분할 방법이 없었다. 같은
                # 쿠키 값을 itsdangerous로 직접 다시 풀어서 정확한 사유(쿠키
                # 없음/서명 불일치/타임아웃 초과 등)를 logs/app.log에 남긴다.
                # 원인이 특정되면 이 블록은 되돌린다.
                _log_unauthorized_diag()
                return jsonify({'error': 'unauthorized'}), 401
            current_sv = storage.get_session_version(username)
            if current_sv is None or session.get('sv') != current_sv:
                session.clear()
                return jsonify({'error': 'session_expired'}), 401
            if session.get('boot') != BOOT_TIME:
                session.clear()
                return jsonify({'error': 'session_expired'}), 401
            # 의심 로그인 대응: 관리자가 끊은 세션, 로그인한 곳과 다른 위치에서 쓰이는 세션,
            # 로그인한 지 보안 정책의 최대 시간(기본 12시간)이 지난 세션(2026-12-29)
            policy = storage.get_security_policy()
            sid_state = login_guard.check_session(session.get('sid'), request.remote_addr, policy['sessionMaxHours'] * 3600)
            if sid_state == 'moved':
                sid_state = _session_moved(username)
            if sid_state != 'ok':
                session.clear()
                return jsonify({'error': 'session_expired' if sid_state == 'unknown' else 'session_' + sid_state}), 401
            role = g.role = _effective_role(username)
            if storage.ROLE_RANK.get(role, -1) < storage.ROLE_RANK.get(min_role, 0):
                audit('AUTHORIZATION_FAILURE', target=request.path, details=f"role={role} needs {min_role}")
                return jsonify({'error': 'forbidden'}), 403
            if role == 'ADMIN':
                # 보안 정책 1 -- 관리자 접속 허용 IP: 로그인 때만이 아니라
                # 매 요청마다 확인한다(로그인 후 다른 위치로 옮겨 간 세션,
                # 로그인 뒤에 목록이 바뀐 경우까지). 세션을 끊어서 감사 로그는
                # 한 번만 남고, 화면은 로그인 창으로 돌아가 차단 사유를 보여준다.
                if not validation.ip_allowed(request.remote_addr, policy['adminAllowedNetworks']):
                    audit('ADMIN_IP_BLOCKED', target=request.path, details=f'ip={request.remote_addr}')
                    session.clear()
                    return jsonify({'error': 'admin_ip_not_allowed'}), 401
                # 보안 정책 3(2026-12-20) -- 관리자 접속 허용 시간: 허용 시간이 끝나면 열려 있던 세션도 끊는다.
                if not validation.admin_time_allowed(policy['adminHours'], datetime.now(), request.remote_addr):
                    audit('ADMIN_TIME_BLOCKED', target=request.path)
                    session.clear()
                    return jsonify({'error': 'admin_time_not_allowed'}), 401
                # 보안 정책 2 -- 관리자 2FA 의무화 (2026-12-18 재도입, 이제
                # 보안 화면에서 켜고 끄는 설정): 켜져 있으면 2FA를 등록하지
                # 않은 ADMIN 세션은 조회(VIEWER급) 외 모든 요청이 막힌다.
                # 2FA 등록 API는 VIEWER급이라 막히지 않으므로 스스로 풀 수 있다.
                if policy['requireAdminTotp'] and min_role != 'VIEWER' and _totp_missing(username):
                    return jsonify({'error': 'totp_enrollment_required'}), 403
            # 보안 정책 4(2026-12-20): 운영자까지 2FA 의무화 -- 관리자와 같은 방식(조회는 허용)
            elif (role == 'OPERATOR' and min_role != 'VIEWER'
                  and policy['requireOperatorTotp'] and _totp_missing(username)):
                return jsonify({'error': 'totp_enrollment_required'}), 403
            # (2026-10-05에 주석 처리했던 2FA 강제 게이트는 2026-12-18부터 위의
            # "보안 정책 2"로 대체 -- 코드 고정이 아니라 보안 화면의 설정이고
            # 기본은 꺼짐.)
            if request.method in CSRF_METHODS:
                token = request.headers.get('X-CSRF-Token')
                if not token or token != session.get('csrf'):
                    audit('CSRF_FAILURE', target=request.path)
                    return jsonify({'error': 'csrf_failed'}), 403
            if role == 'OPERATOR':
                refused = _scope_refused(username, min_role)
                if refused:
                    return refused
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def _session_moved(username):
    """로그인한 세션이 처음 보는 다른 위치에서 쓰였다 -- 설정대로 끊거나 알리고, 'ok' 또는 끝난 이유를 준다."""
    sid, ip, mode = session['sid'], request.remote_addr, login_watch.get_settings()['ipChange']
    if mode == 'end':
        ended = login_guard.end_session(sid, 'ip_changed')
        if ended:      # 동시에 온 요청들 중 하나만 기록한다
            storage.write_audit(username, 'SESSION_IP_CHANGED', details=f"{ended['ip']} -> {ip}, 세션 종료", source_ip=ip)
            login_watch.on_session_moved(username, ended['ip'], ip, True)
        return 'ip_changed'
    before = login_guard.accept_move(sid, ip)
    if mode == 'alert' and before:
        storage.write_audit(username, 'SESSION_IP_CHANGED', details=f'{before} -> {ip}', source_ip=ip)
        login_watch.on_session_moved(username, before, ip, False)
    return 'ok'


STEP_UP_GRACE_SEC = 300


def require_step_up(fn):
    """중요 작업 재확인 (제로 트러스트 A, 2026-12-18): 로그인된 세션이라도 되돌리기 어려운 작업
    (장비 삭제·포트 차단·재부팅, 사용자 변경, 토큰 발급, 보안 기준 변경, 복원 등) 직전에 OTP를
    한 번 더 확인한다 -- 2FA를 등록하지 않은 계정은 비밀번호. 확인에 성공하면 그 세션은
    STEP_UP_GRACE_SEC 동안 다시 묻지 않는다(여러 개를 연달아 처리할 때 매번 묻지 않게).
    require_role() 안쪽(아래 줄)에 둔다. 값은 X-Step-Up 헤더에 UTF-8을 base64로 실어 보낸다
    (HTTP 헤더는 한글 비밀번호를 그대로 못 싣는다). API 토큰으로는 이 작업들을 할 수 없다."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if getattr(g, 'api_token_row', None) is not None:
            return jsonify({'error': '이 작업은 API 토큰으로 할 수 없습니다. 화면에 로그인해서 진행해주세요'}), 403
        refused = _untrusted_device()
        if refused:
            return refused
        now = time.time()
        if session.get('stepup_until', 0) > now:
            return fn(*args, **kwargs)
        username = _current_username()
        user = storage.get_user_by_username(username)
        if not user:
            return jsonify({'error': 'unauthorized'}), 401
        method = 'totp' if user['totp_enabled'] else 'password'
        raw = request.headers.get('X-Step-Up', '')
        if not raw:
            return jsonify({'error': '중요한 작업이라 본인 확인이 필요합니다', 'stepUp': method}), 403
        try:
            value = base64.b64decode(raw, validate=True).decode('utf-8')
        except Exception:
            value = ''
        ip = request.remote_addr
        if method == 'totp':
            lock = storage.totp_lockout_state(user['id'])
            if lock['totp_locked_until'] and lock['totp_locked_until'] > int(now * 1000):
                return jsonify({'error': '인증 코드 입력 횟수를 초과했습니다. 10분 후 다시 시도해주세요'}), 423
            secret = storage.get_credential(f"user:{user['id']}", 'totp_secret')
            ok = bool(secret) and totp.verify_totp(secret, value.strip())
            if not ok:
                storage.record_totp_failure(user['id'])
        else:
            res = storage.verify_login(username, value)
            ok = res.get('status') == 'ok'
            if res.get('status') == 'locked':
                storage.write_audit(username, 'STEP_UP_FAILED', target=request.path, details='locked', source_ip=ip)
                login_watch.on_auth_failure(username, ip, 'STEP_UP_FAILED')
                return jsonify({'error': '비밀번호 실패 횟수를 초과해 계정이 잠겼습니다. 10분 후 다시 시도해주세요'}), 423
        if not ok:
            storage.write_audit(username, 'STEP_UP_FAILED', target=request.path, source_ip=ip)
            login_watch.on_auth_failure(username, ip, 'STEP_UP_FAILED')
            msg = '인증 코드가 올바르지 않습니다' if method == 'totp' else '비밀번호가 올바르지 않습니다'
            return jsonify({'error': msg, 'stepUp': method, 'stepUpFailed': True}), 403
        if method == 'totp':
            storage.clear_totp_failures(user['id'])
        session['stepup_until'] = now + STEP_UP_GRACE_SEC
        storage.write_audit(username, 'STEP_UP_OK', target=request.path, details=method, source_ip=ip)
        return fn(*args, **kwargs)
    return wrapper


def _untrusted_device():
    """중요 작업은 안전한 PC에서만(2026-12-20): 막아야 하면 응답을, 아니면 None. 본인 확인을 방금 통과한
    세션이어도 매번 본다 -- PC 상태는 그 사이에도 바뀐다."""
    s = device_trust.get_settings()
    if s['mode'] == 'off':
        return None
    ip = request.remote_addr
    ev = device_trust.evaluate(ip)
    if device_trust.is_trusted(ev, s):
        return None
    blocked, why, username = s['mode'] == 'block', device_trust.explain(ev), _current_username()
    if login_watch.on_untrusted_device(username, ip, why, blocked) or blocked:
        audit('UNTRUSTED_DEVICE_BLOCKED' if blocked else 'UNTRUSTED_DEVICE', target=request.path, details=why)
    device_trust.request_recheck(ev)
    if not blocked:
        return None
    fix = '문제를 고치고 1~2분 뒤 다시 시도하거나' if ev['pcIds'] else 'PC 에이전트를 설치하거나'
    return jsonify({'error': f'{why}. 중요 작업은 안전한 PC에서만 할 수 있습니다. {fix}, 서버 PC에서 작업해주세요',
                    'deviceBlocked': True}), 403


def _totp_missing(username):
    user_row = storage.get_user_by_username(username)
    return bool(user_row) and not user_row['totp_enabled']


def _hours_text(h):
    return f"{'매일' if h['weekend'] else '평일'} {h['start']}시~{h['end']}시"


def _admin_login_ip_blocked(username, ip):
    """보안 정책 1(관리자 접속 허용 IP)과 3(접속 허용 시간)의 로그인 단계 검사. 막혀야 하면 응답을,
    아니면 None. 비밀번호가 맞은 뒤에만 부르므로 이 메시지로 계정 존재 여부가
    새지는 않는다."""
    policy = storage.get_security_policy()
    if validation.ip_allowed(ip, policy['adminAllowedNetworks']):
        hours = policy['adminHours']
        if validation.admin_time_allowed(hours, datetime.now(), ip):
            return None
        storage.write_audit(username, 'ADMIN_TIME_BLOCKED', target='/api/auth/login', source_ip=ip)
        return jsonify({'error': f'관리자 계정은 정해진 시간({_hours_text(hours)})에만 로그인할 수 있습니다. '
                                 '급한 경우 서버 PC에서 직접 접속해주세요'}), 403
    storage.write_audit(username, 'ADMIN_IP_BLOCKED', target='/api/auth/login', details=f'ip={ip}', source_ip=ip)
    login_watch.on_auth_failure(username, ip, 'ADMIN_IP_BLOCKED')
    return jsonify({'error': f'이 위치({ip})에서는 관리자 계정으로 로그인할 수 없습니다. '
                             '보안 정책에서 허용한 관리 PC에서 접속해주세요'}), 403


@app.post('/api/auth/login')
def api_login():
    ip = request.remote_addr
    if _ip_rate_limited(ip):
        return jsonify({'error': '요청이 너무 많습니다. 잠시 후 다시 시도해주세요'}), 429
    body = request.get_json(force=True)
    username = (body.get('username') or '').strip()
    password = body.get('password') or ''
    result = storage.verify_login(username, password)
    if result['status'] == 'locked':
        storage.write_audit(username or None, 'ACCOUNT_LOCKED', source_ip=ip)
        login_watch.on_auth_failure(username, ip, 'ACCOUNT_LOCKED')
        return jsonify({'error': '로그인 실패 횟수를 초과해 계정이 잠겼습니다. 10분 후 다시 시도해주세요'}), 423
    if result['status'] == 'disabled':
        storage.write_audit(username or None, 'LOGIN_DISABLED_ACCOUNT', source_ip=ip)
        return jsonify({'error': '비활성화된 계정입니다. 관리자에게 문의해주세요'}), 403
    if result['status'] != 'ok':
        storage.write_audit(username or None, 'LOGIN_FAILED', source_ip=ip)
        login_watch.on_auth_failure(username, ip, 'LOGIN_FAILED')
        return jsonify({'error': '아이디 또는 비밀번호가 올바르지 않습니다'}), 401
    session.clear()  # session-fixation defense: never reuse whatever session existed pre-login
    # 비밀번호 규칙(2026-12-29): 이미 쓰고 있는 비밀번호는 막지 않고, 규칙에 맞는지만 적어 둔다 ->
    # 로그인이 끝나면(2FA/승인 뒤에도) 화면이 바꾸기를 권한다. 비밀번호 원문은 지금만 알 수 있다.
    storage.set_password_weak(result['user_id'], password_policy.check(password, result['username']) is not None)
    if result['role'] == 'ADMIN':
        blocked = _admin_login_ip_blocked(result['username'], ip)
        if blocked:
            return blocked
    if result['totp_enabled']:
        # 5-1: password is correct, but the real session (session['user'],
        # ['role'], the CSRF token) is NOT established yet -- require_role
        # keys entirely off session['user'] being set, so leaving it unset
        # here is what actually blocks every protected route until the
        # second factor is verified, not just a frontend-side gate. A
        # short-lived 'pending' marker is all the session carries in the
        # meantime; /api/auth/totp-verify is the only thing that can turn
        # it into a real login.
        session['pending_2fa_user_id'] = result['user_id']
        session['pending_2fa_username'] = result['username']
        session['pending_2fa_exp'] = int(time.time()) + 300
        return jsonify({'ok': True, 'needsTotp': True})
    # 의심 로그인 대응(2026-12-20): 2FA가 없는 계정은 여기까지 비밀번호 하나만 확인한 상태다 --
    # 처음 보는 위치/근무 시간 외라면 세션을 만들지 않고 관리자 승인을 기다리게 한다.
    reasons = login_watch.verify_reasons(result['username'], result['role'], ip)
    if reasons:
        if login_guard.is_denied(result['username'], ip):
            storage.write_audit(result['username'], 'LOGIN_HELD_REFUSED', details='최근에 거절된 위치', source_ip=ip)
            return jsonify({'error': '관리자가 이 위치에서의 로그인을 거절했습니다. 관리자에게 문의해주세요'}), 403
        held = login_guard.request_approval(result['user_id'], result['username'], result['role'], result['session_version'],
                                            ip, request.headers.get('User-Agent'), reasons)
        session['pending_login'] = held['id']
        login_watch.on_login_held(result['username'], ip, reasons)
        storage.write_audit(result['username'], 'LOGIN_HELD', details=', '.join(reasons), source_ip=ip)
        return jsonify({'ok': True, 'needsApproval': True, 'code': held['code'], 'reasons': reasons,
                        'expiresInSec': login_guard.PENDING_TTL})
    login_watch.on_login_success(result['username'], result['role'], ip)
    return jsonify(_establish_session(result['username'], result['role'], result['session_version'],
                                      result.get('must_change_password', False), ip, 'LOGIN'))


def _establish_session(username, role, session_version, must_change_password, ip, action):
    """로그인의 마지막 단계(비밀번호만 / 2FA / 관리자 승인이 모두 여기로 온다) -> 화면에 줄 응답."""
    session.clear()
    csrf_token = secrets.token_hex(16)
    session['user'] = username
    session['role'] = role
    session['sv'] = session_version
    session['csrf'] = csrf_token
    session['boot'] = BOOT_TIME
    session['sid'] = login_guard.start_session(username, role, session_version, ip, request.headers.get('User-Agent'), action)
    session.permanent = True
    # 관리자 계정은 30분 유휴 자동로그아웃 대상에서 제외해달라는 요청 --
    # Flask는 session.permanent_session_lifetime로 세션별 수명을 전역
    # PERMANENT_SESSION_LIFETIME(30분) 위에 개별 override할 수 있다. 완전한
    # "무제한"은 아니고 1년으로 뒀는데, 이 서버 자체가 백엔드 재시작/재부팅마다
    # BOOT_TIME 불일치로 모든 세션을 강제 재로그인시키므로(위 BOOT_TIME 주석
    # 참고) 실질적으로는 "재시작 전까지 로그아웃 안 됨"과 같다.
    if role == 'ADMIN':
        session.permanent_session_lifetime = timedelta(days=365)
    storage.write_audit(username, action, source_ip=ip)
    return {'ok': True, 'username': username, 'role': role, 'csrfToken': csrf_token,
            'mustChangePassword': bool(must_change_password),
            'weakPassword': storage.get_password_weak(username), 'passwordRule': password_policy.RULE_TEXT}


@app.post('/api/auth/login-approval')
def api_login_approval():
    """승인을 기다리는 로그인 화면이 몇 초마다 부른다. 승인되면 여기서 실제 세션이 만들어진다."""
    ip = request.remote_addr
    status, p = login_guard.poll(session.get('pending_login'), ip)
    if status == 'pending':
        return jsonify({'status': 'pending'})
    session.clear()
    if status == 'denied':
        return jsonify({'status': 'denied', 'error': '관리자가 로그인을 거절했습니다'}), 403
    if status != 'approved':
        return jsonify({'status': 'expired', 'error': '승인 대기 시간이 지났습니다. 다시 로그인해주세요'}), 403
    # 기다리는 사이에 계정이 비활성화되거나 비밀번호/권한이 바뀌었으면 처음부터 다시
    user = storage.get_user_by_id(p['userId'])
    if not user or not user['is_active'] or user['session_version'] != p['sv'] or user['role'] != p['role']:
        return jsonify({'status': 'expired', 'error': '계정 정보가 바뀌었습니다. 다시 로그인해주세요'}), 403
    if user['role'] == 'ADMIN':
        blocked = _admin_login_ip_blocked(user['username'], ip)
        if blocked:
            return blocked
    return jsonify({'status': 'approved', **_establish_session(user['username'], user['role'], user['session_version'],
                                                               user['must_change_password'], ip, 'LOGIN (approved)')})


@app.post('/api/auth/totp-verify')
def api_totp_verify():
    """Completes a login that /api/auth/login left pending because the
    account has 2FA enabled (see above) -- the ONLY path that can turn a
    'pending_2fa_*' session into session['user'] actually being set."""
    ip = request.remote_addr
    pending_id = session.get('pending_2fa_user_id')
    pending_exp = session.get('pending_2fa_exp')
    if not pending_id or not pending_exp or time.time() > pending_exp:
        session.clear()
        return jsonify({'error': '로그인 세션이 만료되었습니다. 다시 로그인해주세요'}), 401
    user = storage.get_user_by_id(pending_id)
    if not user or not user['is_active']:
        session.clear()
        return jsonify({'error': '로그인할 수 없는 계정입니다'}), 401
    lockout = storage.totp_lockout_state(pending_id)
    now_ms = int(time.time() * 1000)
    if lockout['totp_locked_until'] and lockout['totp_locked_until'] > now_ms:
        return jsonify({'error': '인증 코드 입력 횟수를 초과했습니다. 10분 후 다시 시도해주세요'}), 423
    body = request.get_json(force=True)
    code = (body.get('code') or '').strip()
    recovery_code = (body.get('recoveryCode') or '').strip()
    ok = False
    used_recovery = False
    if recovery_code:
        ok = storage.consume_recovery_code(pending_id, recovery_code)
        used_recovery = ok
    elif code:
        secret = storage.get_credential(f'user:{pending_id}', 'totp_secret')
        ok = bool(secret) and totp.verify_totp(secret, code)
    if not ok:
        locked_until = storage.record_totp_failure(pending_id)
        storage.write_audit(user['username'], 'TOTP_FAILED', source_ip=ip)
        login_watch.on_auth_failure(user['username'], ip, 'TOTP_FAILED')
        if locked_until:
            return jsonify({'error': '인증 코드 입력 횟수를 초과했습니다. 10분 후 다시 시도해주세요'}), 423
        return jsonify({'error': '인증 코드가 올바르지 않습니다'}), 401
    storage.clear_totp_failures(pending_id)
    session.clear()
    if user['role'] == 'ADMIN':
        blocked = _admin_login_ip_blocked(user['username'], ip)
        if blocked:
            return blocked
    login_watch.on_login_success(user['username'], user['role'], ip)
    resp = _establish_session(user['username'], user['role'], user['session_version'], user['must_change_password'], ip,
                              'LOGIN (TOTP)' if not used_recovery else 'LOGIN (recovery code)')
    if used_recovery:
        storage.write_audit(user['username'], 'RECOVERY_CODE_USED', source_ip=ip)
        resp['recoveryCodesRemaining'] = storage.count_unused_recovery_codes(pending_id)
    return jsonify(resp)


@app.post('/api/auth/logout')
def api_logout():
    if session.get('user'):
        storage.bump_session_version(session['user'])  # invalidates this cookie and any other copy of it
        storage.write_audit(session['user'], 'LOGOUT', source_ip=request.remote_addr)
    session.clear()
    return jsonify({'ok': True})


@app.get('/api/auth/me')
@require_role('VIEWER')
def api_me():
    # A session created before this CSRF token existed (or one that
    # survived a server restart) won't have session['csrf'] yet -- issue one
    # now rather than forcing a re-login just to get a token.
    if not session.get('csrf'):
        session['csrf'] = secrets.token_hex(16)
    return jsonify({'username': session.get('user'), 'role': _current_role(), 'csrfToken': session['csrf'],
                     'mustChangePassword': storage.get_must_change_password(session.get('user'))})


@app.post('/api/auth/change-password')
@require_role('VIEWER')
def api_change_password():
    body = request.get_json(force=True)
    current_password = body.get('currentPassword') or ''
    new_password = body.get('newPassword') or ''
    bad = password_policy.check(new_password, _current_username())
    if bad:
        return jsonify({'error': bad}), 400
    result = storage.change_password(_current_username(), current_password, new_password)
    if result == 'wrong':
        return jsonify({'error': '현재 비밀번호가 올바르지 않습니다'}), 401
    if result == 'reused':
        return jsonify({'error': f'최근에 쓴 비밀번호(지금 것 포함 최근 {password_policy.HISTORY + 1}개)는 다시 쓸 수 없습니다'}), 400
    audit('CHANGE_PASSWORD')
    session.clear()  # the password change already bumped session_version; drop our own copy too
    return jsonify({'ok': True})


# --------------------------------------------------------- 5-1 2FA (self) --
def _qr_svg(data):
    import qrcode
    import qrcode.image.svg
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage)
    import io
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode('utf-8')


@app.post('/api/auth/totp/enroll/start')
@require_role('VIEWER')
def api_totp_enroll_start():
    """Any logged-in user can enroll themselves (2FA is opt-in for VIEWER/
    OPERATOR, mandatory in effect for ADMIN via the require_role gate
    above). Generates a NEW secret and stages it under a distinct
    credential key ('totp_secret_pending', not 'totp_secret') -- it only
    becomes the account's real secret once /confirm verifies a live code
    against it, so a QR nobody ever scanned can't half-enable 2FA."""
    user = storage.get_user_by_username(_current_username())
    secret = totp.generate_secret()
    storage.set_credential(f"user:{user['id']}", 'totp_secret_pending', secret)
    uri = totp.provisioning_uri(secret, user['username'])
    return jsonify({'secret': secret, 'otpauthUri': uri, 'qrSvg': _qr_svg(uri)})


@app.post('/api/auth/totp/enroll/confirm')
@require_role('VIEWER')
def api_totp_enroll_confirm():
    body = request.get_json(force=True)
    code = (body.get('code') or '').strip()
    user = storage.get_user_by_username(_current_username())
    pending_secret = storage.get_credential(f"user:{user['id']}", 'totp_secret_pending')
    if not pending_secret:
        return jsonify({'error': '먼저 QR 코드를 등록해주세요'}), 400
    if not totp.verify_totp(pending_secret, code):
        return jsonify({'error': '인증 코드가 올바르지 않습니다. 앱의 시간이 정확한지 확인해주세요'}), 400
    storage.set_credential(f"user:{user['id']}", 'totp_secret', pending_secret)
    storage.delete_credential(f"user:{user['id']}", 'totp_secret_pending')
    storage.set_user_totp_enabled(user['id'], True)
    recovery_codes = storage.generate_recovery_codes(user['id'])
    audit('TOTP_ENROLLED')
    # recovery_codes is returned exactly this once -- storage only ever
    # keeps their hash, same one-time-reveal contract as an API token.
    return jsonify({'ok': True, 'recoveryCodes': recovery_codes})


@app.post('/api/auth/totp/disable')
@require_role('VIEWER')
def api_totp_disable():
    """Self-service disable requires a live code, not just an active
    session -- otherwise a hijacked session (the exact threat 2FA exists to
    reduce) could silently turn its own protection back off."""
    body = request.get_json(force=True)
    code = (body.get('code') or '').strip()
    user = storage.get_user_by_username(_current_username())
    secret = storage.get_credential(f"user:{user['id']}", 'totp_secret')
    if not secret or not totp.verify_totp(secret, code):
        return jsonify({'error': '인증 코드가 올바르지 않습니다'}), 400
    if user['role'] == 'ADMIN' and storage.get_security_policy()['requireAdminTotp']:
        return jsonify({'error': '보안 정책에서 관리자 2단계 인증 의무화가 켜져 있어 해제할 수 없습니다'}), 400
    storage.disable_totp(user['id'])
    audit('TOTP_DISABLED')
    return jsonify({'ok': True})


@app.post('/api/auth/totp/recovery-codes/regenerate')
@require_role('VIEWER')
def api_totp_regenerate_recovery_codes():
    """Invalidates every existing recovery code and issues a fresh set --
    for when a user has used most of theirs, or suspects a written-down
    copy was exposed. Requires a live code for the same reason /disable
    does."""
    body = request.get_json(force=True)
    code = (body.get('code') or '').strip()
    user = storage.get_user_by_username(_current_username())
    secret = storage.get_credential(f"user:{user['id']}", 'totp_secret')
    if not user['totp_enabled'] or not secret:
        return jsonify({'error': '2FA가 활성화되어 있지 않습니다'}), 400
    if not totp.verify_totp(secret, code):
        return jsonify({'error': '인증 코드가 올바르지 않습니다'}), 400
    codes = storage.generate_recovery_codes(user['id'])
    audit('TOTP_RECOVERY_CODES_REGENERATED')
    return jsonify({'ok': True, 'recoveryCodes': codes})


@app.get('/api/auth/totp/status')
@require_role('VIEWER')
def api_totp_status():
    user = storage.get_user_by_username(_current_username())
    return jsonify({'enabled': bool(user['totp_enabled']),
                     'recoveryCodesRemaining': storage.count_unused_recovery_codes(user['id']) if user['totp_enabled'] else 0})


def _operator_blocked_on_admin_target(target_role):
    """1-4 policy: OPERATOR gets user management, but scoped to OPERATOR/
    VIEWER accounts only -- an ADMIN account (existing or being created) can
    only be touched by an ADMIN. Without this, "operators can manage users"
    would let a non-admin delete/demote the admin or promote themselves,
    which is a straight privilege-escalation path, not a convenience."""
    return _current_role() != 'ADMIN' and target_role == 'ADMIN'


@app.get('/api/users')
@require_role('OPERATOR')
def api_list_users():
    users = storage.list_users()
    for u in users:
        u['device_scope'] = access.parse_scope(u['device_scope'])
    return jsonify({'users': users})


@app.post('/api/users')
@require_role('OPERATOR')
@require_step_up
def api_create_user():
    body = request.get_json(force=True)
    username = (body.get('username') or '').strip()
    password = body.get('password') or ''
    role = (body.get('role') or 'VIEWER').upper()
    if not username:
        return jsonify({'error': '아이디를 입력해주세요'}), 400
    bad = password_policy.check(password, username)
    if bad:
        return jsonify({'error': bad}), 400
    if role not in storage.ROLES:
        return jsonify({'error': 'role은 ADMIN, OPERATOR, VIEWER 중 하나여야 합니다'}), 400
    if _operator_blocked_on_admin_target(role):
        return jsonify({'error': '운영자는 관리자(ADMIN) 계정을 만들 수 없습니다'}), 403
    try:
        storage.create_user(username, password, role)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    audit('CREATE_USER', target=username, details=role)
    return jsonify({'ok': True})


@app.delete('/api/users/<int:user_id>')
@require_role('OPERATOR')
@require_step_up
def api_delete_user(user_id):
    target = storage.get_user_by_id(user_id)
    if not target:
        return jsonify({'error': 'not found'}), 404
    if target['username'] == _current_username():
        return jsonify({'error': '자기 자신은 삭제할 수 없습니다'}), 400
    if _operator_blocked_on_admin_target(target['role']):
        return jsonify({'error': '운영자는 관리자(ADMIN) 계정을 변경할 수 없습니다'}), 403
    if target['role'] == 'ADMIN' and storage.count_admins() <= 1:
        return jsonify({'error': '마지막 관리자 계정은 삭제할 수 없습니다'}), 400
    storage.delete_user(user_id)
    audit('DELETE_USER', target=target['username'])
    return jsonify({'ok': True})


@app.put('/api/users/<int:user_id>')
@require_role('OPERATOR')
@require_step_up
def api_update_user(user_id):
    target = storage.get_user_by_id(user_id)
    if not target:
        return jsonify({'error': 'not found'}), 404
    if _operator_blocked_on_admin_target(target['role']):
        return jsonify({'error': '운영자는 관리자(ADMIN) 계정을 변경할 수 없습니다'}), 403
    body = request.get_json(force=True)
    role = (body.get('role') or '').upper() or None
    new_password = body.get('password') or ''
    # 1-4: account activation -- None means "not included in this request"
    # (left unchanged), as opposed to False (explicitly turn off).
    active = body.get('active')
    if active is not None:
        active = bool(active)
    if role and role not in storage.ROLES:
        return jsonify({'error': 'role은 ADMIN, OPERATOR, VIEWER 중 하나여야 합니다'}), 400
    if role and _operator_blocked_on_admin_target(role):
        return jsonify({'error': '운영자는 계정을 관리자(ADMIN)로 지정할 수 없습니다'}), 403
    if role and target['role'] == 'ADMIN' and role != 'ADMIN' and storage.count_admins() <= 1:
        return jsonify({'error': '마지막 관리자 계정의 권한은 변경할 수 없습니다'}), 400
    if new_password:
        bad = password_policy.check(new_password, target['username'])
        if bad:
            return jsonify({'error': bad}), 400
    if active is False:
        if target['username'] == _current_username():
            return jsonify({'error': '자기 자신은 비활성화할 수 없습니다'}), 400
        if target['role'] == 'ADMIN' and storage.count_active_admins() <= 1:
            return jsonify({'error': '마지막 활성 관리자 계정은 비활성화할 수 없습니다'}), 400
    scope_given, scope = 'deviceScope' in body, None
    if scope_given:
        if _current_role() != 'ADMIN':
            return jsonify({'error': '담당 장비는 관리자만 정할 수 있습니다'}), 403
        try:
            scope = access.normalize_scope(body['deviceScope'])
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
    if role is None and not new_password and active is None and not scope_given:
        return jsonify({'error': '변경할 내용이 없습니다'}), 400
    if role is not None or new_password:
        storage.update_user(user_id, role=role, new_password=new_password or None)
    if active is not None:
        storage.set_user_active(user_id, active)
    detail_parts = []
    if role and role != target['role']:
        detail_parts.append(f"role: {target['role']}->{role}")
    if new_password:
        detail_parts.append('password_reset')
    if active is not None:
        detail_parts.append('activated' if active else 'deactivated')
    if scope_given:
        storage.set_device_scope(user_id, scope)
        detail_parts.append('담당 장비: ' + access.describe_scope(access.parse_scope(scope)))
    audit('UPDATE_USER', target=target['username'], details=', '.join(detail_parts) or None)
    return jsonify({'ok': True})


# ---- 임시 권한 · 계정 정기 점검 (제로 트러스트 3단계, 2026-12-20) ----
@app.get('/api/access/elevations')
@require_role('VIEWER')
def api_elevations():
    admin = session.get('role') == 'ADMIN'
    return jsonify({'items': access.list_elevations(None if admin else _current_username()), 'minutes': access.MINUTES,
                    'baseRole': session.get('role') or _current_role(), 'admin': admin})


@app.post('/api/access/elevations')
@require_role('VIEWER')
def api_elevation_request():
    if getattr(g, 'api_token_row', None) is not None:
        return jsonify({'error': '임시 권한은 화면에 로그인해서 요청해주세요'}), 403
    body = request.get_json(force=True) or {}
    username, to_role = _current_username(), body.get('role')
    if to_role == 'ADMIN':
        why = _admin_place_refusal()
        if not why and storage.get_security_policy()['requireAdminTotp'] and _totp_missing(username):
            why = '관리자 권한을 쓰려면 먼저 2단계 인증(2FA)을 등록해야 합니다'
        if why:
            return jsonify({'error': why}), 400
    try:
        eid = access.request_elevation(username, session['sid'], session['role'], to_role, body.get('minutes'), body.get('reason'), request.remote_addr)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    audit('ELEVATION_REQUESTED', target=to_role, details=f"{body['minutes']}분: {str(body['reason']).strip()}")
    return jsonify({'ok': True, 'id': eid})


@app.post('/api/access/elevations/<int:eid>/approve')
@require_role('ADMIN')
@require_step_up
def api_elevation_approve(eid):
    return _decide_elevation(eid, True)


@app.post('/api/access/elevations/<int:eid>/deny')
@require_role('ADMIN')
def api_elevation_deny(eid):
    return _decide_elevation(eid, False)


def _decide_elevation(eid, approve):
    e = access.decide(eid, approve, _current_username())
    if not e:
        return jsonify({'error': '이미 처리됐거나 시간이 지난 요청입니다'}), 404
    audit('ELEVATION_APPROVED' if approve else 'ELEVATION_DENIED', target=e['username'],
          details=f"{e['from_role']} -> {e['to_role']}, {e['minutes']}분: {e['reason']}")
    return jsonify({'ok': True})


@app.post('/api/access/elevations/<int:eid>/end')
@require_role('VIEWER')
def api_elevation_end(eid):
    e = access.get_elevation(eid)
    if not e or (e['username'] != _current_username() and _current_role() != 'ADMIN'):
        return jsonify({'error': '임시 권한을 찾지 못했습니다'}), 404
    if not access.end(eid, _current_username()):
        return jsonify({'error': '이미 끝난 임시 권한입니다'}), 404
    audit('ELEVATION_ENDED', target=e['username'], details=f"{e['to_role']}{' (요청 취소)' if e['status'] == 'pending' else ''}")
    return jsonify({'ok': True})


@app.get('/api/access/review')
@require_role('ADMIN')
def api_account_review():
    return jsonify(access.review_overview())


@app.put('/api/access/review/settings')
@require_role('ADMIN')
@require_step_up
def api_account_review_settings():
    before = access.review_settings()
    try:
        after = access.save_review_settings(request.get_json(force=True))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    audit('ACCOUNT_REVIEW_SETTINGS', details=_diff_str(before, after, tuple(after)) or '변경 없음')
    return jsonify({'ok': True, 'settings': after})


@app.post('/api/access/review')
@require_role('ADMIN')
@require_step_up
def api_account_review_submit():
    body = request.get_json(force=True) or {}
    try:
        off = access.submit_review(body.get('decisions'), _current_username())
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    audit('ACCOUNT_REVIEW_DONE', details=f"{len(body['decisions'])}개 점검, 중지: {', '.join(off) or '없음'}")
    return jsonify({'ok': True, 'disabled': off})


@app.post('/api/users/<int:user_id>/unlock')
@require_role('OPERATOR')
def api_unlock_user(user_id):
    target = storage.get_user_by_id(user_id)
    if not target:
        return jsonify({'error': 'not found'}), 404
    if _operator_blocked_on_admin_target(target['role']):
        return jsonify({'error': '운영자는 관리자(ADMIN) 계정을 변경할 수 없습니다'}), 403
    storage.unlock_user(target['username'])
    audit('ACCOUNT_UNLOCKED', target=target['username'])
    return jsonify({'ok': True})


@app.get('/api/security/policy')
@require_role('ADMIN')
def api_get_security_policy():
    policy = storage.get_security_policy()
    me = storage.get_user_by_username(_current_username())
    return jsonify({**policy, 'clientIp': request.remote_addr,
                    'myTotpEnabled': bool(me and me['totp_enabled']),
                    'adminsWithoutTotp': storage.list_admins_without_totp(),
                    'operatorsWithoutTotp': storage.list_admins_without_totp('OPERATOR'),
                    'serverTime': datetime.now().strftime('%H:%M'),
                    'deviceTrust': device_trust.get_settings(), 'thisDevice': device_trust.evaluate(request.remote_addr),
                    'loginAlerts': login_watch.get_settings(), 'stepUpGraceSec': STEP_UP_GRACE_SEC})


@app.put('/api/security/policy')
@require_role('ADMIN')
@require_step_up
def api_set_security_policy():
    """보안 정책 저장. 스스로 잠기는 설정은 저장 단계에서 거부한다:
    - 2FA 의무화: 저장하는 관리자 본인이 2FA를 등록한 뒤에만 켤 수 있다.
    - 허용 IP: 지금 접속 중인 IP가 목록에 없으면 저장 즉시 끊기므로 거부
      (서버 PC 자신=루프백은 항상 허용이라 예외).
    - 접속 허용 시간: 지금이 허용 시간이 아니면 같은 이유로 거부.
    - 안전한 PC에서만: 지금 이 PC가 막히는 설정이면 같은 이유로 거부.
    보내지 않은 항목(예전 화면)은 지금 값을 그대로 둔다."""
    body = request.get_json(force=True) or {}
    require_totp = bool(body.get('requireAdminTotp'))
    try:
        nets = validation.parse_allowed_networks(body.get('adminAllowedNetworks'))
        login_alerts = login_watch.normalize_settings(body.get('loginAlerts'))
        device = device_trust.normalize_settings(body.get('deviceTrust'))
        hours = validation.parse_admin_hours(body['adminHours']) if body.get('adminHours') is not None else None
        max_hours = None
        if body.get('sessionMaxHours') is not None:
            max_hours = int(body['sessionMaxHours'])
            if max_hours not in storage.SESSION_MAX_HOURS_CHOICES:
                raise ValueError('로그인 유지 최대 시간 값이 올바르지 않습니다')
    except (TypeError, ValueError) as e:
        return jsonify({'error': str(e)}), 400
    before = storage.get_security_policy()
    require_op = bool(body['requireOperatorTotp']) if 'requireOperatorTotp' in body else before['requireOperatorTotp']
    if require_op and not require_totp:
        if 'requireOperatorTotp' in body:
            return jsonify({'error': '운영자 2FA 의무화는 관리자 2FA 의무화와 함께 켜야 합니다'}), 400
        require_op = False
    me = storage.get_user_by_username(_current_username())
    if require_totp and not (me and me['totp_enabled']):
        return jsonify({'error': '먼저 지금 계정의 2단계 인증(2FA)을 설정한 뒤에 의무화를 켤 수 있습니다'}), 400
    ip = request.remote_addr
    if nets and not validation.ip_allowed(ip, nets):
        return jsonify({'error': f'지금 접속 중인 IP({ip})가 목록에 없어 저장하면 바로 차단됩니다. '
                                 '이 IP 또는 대역을 함께 넣어주세요'}), 400
    if hours and not validation.admin_time_allowed(hours, datetime.now(), ip):
        return jsonify({'error': f"지금({datetime.now().strftime('%H:%M')})이 허용 시간({_hours_text(hours)})이 아니라 "
                                 '저장하면 바로 접속이 끊깁니다. 지금 시각이 들어가게 정해주세요'}), 400
    if device['mode'] == 'block':
        ev = device_trust.evaluate(ip)
        if not device_trust.is_trusted(ev, device):
            return jsonify({'error': f'{device_trust.explain(ev)}. 저장하면 이 PC에서 중요 작업을 할 수 없게 됩니다. '
                                     '이 PC부터 고치거나 서버 PC에서 설정해주세요'}), 400
    device_before = device_trust.get_settings()
    alerts_before = login_watch.get_settings()
    storage.set_security_policy(require_totp, nets, require_op, hours, max_hours)
    login_watch.set_settings(login_alerts)
    device_trust.set_settings(device)
    if device_before != device:
        audit('DEVICE_TRUST_CHANGED', details=_diff_str(device_before, device, tuple(device)))
    if alerts_before != login_alerts:
        audit('LOGIN_ALERT_SETTINGS_CHANGED', details=_diff_str(alerts_before, login_alerts, tuple(login_alerts)))
    after = storage.get_security_policy()
    flat = lambda p: {k: (', '.join(v) if isinstance(v, list) else
                          ((_hours_text(v) if v['enabled'] else '꺼짐') if isinstance(v, dict) else v)) for k, v in p.items()}
    audit('SECURITY_POLICY_CHANGED', details=_diff_str(flat(before), flat(after), tuple(after)) or '변경 없음')
    return jsonify({'ok': True, **after, 'loginAlerts': login_alerts, 'deviceTrust': device})


@app.get('/api/security/logins')
@require_role('ADMIN')
def api_security_logins():
    sessions = login_guard.list_sessions(app.config['PERMANENT_SESSION_LIFETIME'].total_seconds(),
                                         storage.get_security_policy()['sessionMaxHours'] * 3600)
    devices = {ip: device_trust.evaluate(ip) for ip in {s['ip'] for s in sessions}}
    for s in sessions:
        ev = devices[s['ip']]
        s['device'] = {'state': ev['state'], 'label': device_trust.LABELS[ev['state']], 'name': ev['name'], 'reasons': ev['reasons']}
    return jsonify({'pending': login_guard.list_pending(), 'current': session.get('sid'), 'sessions': sessions})


def _decide_login(rid, approve):
    p = login_guard.decide(rid, approve, _current_username())
    if not p:
        return jsonify({'error': '이미 처리됐거나 시간이 지난 요청입니다'}), 404
    audit('LOGIN_APPROVED' if approve else 'LOGIN_DENIED', target=p['username'], details=f"ip={p['ip']}, 번호 {p['code']}")
    return jsonify({'ok': True})


@app.post('/api/security/logins/<rid>/approve')
@require_role('ADMIN')
@require_step_up
def api_approve_login(rid):
    return _decide_login(rid, True)


# 거절과 세션 종료는 막는 쪽이라 본인 확인을 다시 묻지 않는다 -- 급할 때 바로 할 수 있어야 한다.
@app.post('/api/security/logins/<rid>/deny')
@require_role('ADMIN')
def api_deny_login(rid):
    return _decide_login(rid, False)


@app.post('/api/security/sessions/<sid>/end')
@require_role('ADMIN')
def api_end_session(sid):
    ended = login_guard.end_session(sid, 'ended_by_admin')
    if not ended:
        return jsonify({'error': '이미 끝난 세션입니다'}), 404
    audit('SESSION_ENDED', target=ended['username'], details=f"ip={ended['ip']}")
    return jsonify({'ok': True})


@app.post('/api/users/<int:user_id>/totp/reset')
@require_role('OPERATOR')
@require_step_up
def api_admin_reset_totp(user_id):
    """5-1 "인증 초기화 절차": for a lost/wiped device, not a routine
    toggle -- wipes the target's secret and recovery codes entirely (they
    re-enroll from scratch next login) and bumps session_version to kick
    any session that might already be compromised right along with it,
    same reasoning as a forced password reset. Same admin-protection rule
    as every other per-user action here: an OPERATOR can reset a VIEWER/
    OPERATOR's 2FA, only an ADMIN can reset another ADMIN's."""
    target = storage.get_user_by_id(user_id)
    if not target:
        return jsonify({'error': 'not found'}), 404
    if _operator_blocked_on_admin_target(target['role']):
        return jsonify({'error': '운영자는 관리자(ADMIN) 계정을 변경할 수 없습니다'}), 403
    storage.disable_totp(user_id)
    storage.bump_session_version(target['username'])
    audit('TOTP_RESET', target=target['username'])
    return jsonify({'ok': True})


# ------------------------------------------------------- 5-2 API 토큰 --
@app.get('/api/tokens')
@require_role('VIEWER')
def api_list_tokens():
    # Each user manages their own tokens; an ADMIN can additionally pass
    # ?all=1 for an account-wide view (oversight, matching how /api/users
    # is itself OPERATOR+-only) -- an ordinary user never sees another
    # user's tokens (not even their names), only their own.
    if _current_role() == 'ADMIN' and request.args.get('all') == '1':
        return jsonify({'tokens': storage.list_api_tokens()})
    user = storage.get_user_by_username(_current_username())
    return jsonify({'tokens': storage.list_api_tokens(user['id'])})


@app.post('/api/tokens')
@require_role('VIEWER')
@require_step_up
def api_create_token():
    body = request.get_json(force=True)
    name = (body.get('name') or '').strip()
    scope = (body.get('scope') or 'VIEWER').upper()
    if not name or len(name) > 80:
        return jsonify({'error': '토큰 이름을 입력해주세요 (80자 이하)'}), 400
    # 최소 권한 원칙: a token's scope can never exceed ADMIN (tokens are for
    # programmatic/API access, not full account administration -- see this
    # route's module comment) nor exceed the creating user's own current
    # role, so a VIEWER can't mint themselves an OPERATOR-scoped token.
    if scope not in ('VIEWER', 'OPERATOR'):
        return jsonify({'error': '토큰 권한 범위는 VIEWER 또는 OPERATOR여야 합니다 (ADMIN 범위 토큰은 발급할 수 없습니다)'}), 400
    if storage.ROLE_RANK.get(scope, 0) > storage.ROLE_RANK.get(_current_role(), 0):
        return jsonify({'error': '자신의 권한보다 높은 범위의 토큰은 발급할 수 없습니다'}), 403
    expires_days = body.get('expiresDays')
    expires_at = None
    if expires_days not in (None, ''):
        expires_days = validation.clamp_int(expires_days, 1, 3650, None)
        if expires_days is None:
            return jsonify({'error': '만료일은 1~3650일 사이여야 합니다'}), 400
        expires_at = int(time.time() * 1000) + expires_days * 86400 * 1000
    user = storage.get_user_by_username(_current_username())
    token_id, token = storage.create_api_token(user['id'], name, scope, expires_at)
    audit('API_TOKEN_CREATED', target=str(token_id), details=f"{name} scope={scope}")
    # The plaintext token is returned exactly once, here -- storage only
    # ever keeps hash_token(token). There is no endpoint that can show it
    # again; losing it means revoking and issuing a new one.
    return jsonify({'ok': True, 'id': token_id, 'token': token})


@app.delete('/api/tokens/<int:token_id>')
@require_role('VIEWER')
def api_revoke_api_token(token_id):
    row = storage.get_api_token(token_id)
    if not row:
        return jsonify({'error': 'not found'}), 404
    user = storage.get_user_by_username(_current_username())
    if row['user_id'] != user['id'] and _current_role() != 'ADMIN':
        return jsonify({'error': 'forbidden'}), 403
    storage.revoke_api_token(token_id)
    audit('API_TOKEN_REVOKED', target=str(token_id), details=row['name'])
    return jsonify({'ok': True})


@app.post('/api/tokens/<int:token_id>/rotate')
@require_role('VIEWER')
@require_step_up
def api_rotate_token(token_id):
    """토큰 재발급 및 회전 정책: revokes the old token and issues a brand-new
    one under the same name/scope/expiry-from-now -- the standard "rotate"
    UX (old one stops working the instant the new one is shown), rather
    than a window where both are simultaneously valid."""
    row = storage.get_api_token(token_id)
    if not row:
        return jsonify({'error': 'not found'}), 404
    user = storage.get_user_by_username(_current_username())
    if row['user_id'] != user['id'] and _current_role() != 'ADMIN':
        return jsonify({'error': 'forbidden'}), 403
    if row['revoked_at']:
        return jsonify({'error': '이미 폐기된 토큰입니다'}), 400
    storage.revoke_api_token(token_id)
    new_expires_at = None
    if row['expires_at']:
        new_expires_at = int(time.time() * 1000) + (row['expires_at'] - row['created_at'])
    new_id, new_token = storage.create_api_token(row['user_id'], row['name'], row['scope'], new_expires_at)
    audit('API_TOKEN_ROTATED', target=f"{token_id}->{new_id}", details=row['name'])
    return jsonify({'ok': True, 'id': new_id, 'token': new_token})


@app.get('/api/tokens/<int:token_id>/usage')
@require_role('VIEWER')
def api_token_usage(token_id):
    row = storage.get_api_token(token_id)
    if not row:
        return jsonify({'error': 'not found'}), 404
    user = storage.get_user_by_username(_current_username())
    if row['user_id'] != user['id'] and _current_role() != 'ADMIN':
        return jsonify({'error': 'forbidden'}), 403
    limit = validation.clamp_int(request.args.get('limit'), 1, 200, 50)
    return jsonify({'usage': storage.load_api_token_usage(token_id, limit)})


# ------------------------------------------------------------------ API --
def serialize_device(d, global_thresholds=None, groups_cache=None):
    entity = {k: v for k, v in state.LIVE.get(d['id'], {}).items() if not k.startswith('_')}
    f = {k: v for k, v in d['fields'].items() if k != 'community'}
    base = {
        'id': d['id'], 'category': d['category'], 'name': d['name'], 'mode': d['mode'],
        'ip': d['ip'], 'origin': 'local' if d['id'] == LOCAL_ID else 'user',
        'createdAt': d['created_at'],
    }
    base.update(f)
    base.update(entity)
    base['maintenance'] = {
        'enabled': bool(d.get('maintenance_enabled')),
        'start': d.get('maintenance_start'),
        'end': d.get('maintenance_end'),
        'reason': d.get('maintenance_reason'),
    }
    # Device status management pass: a persisted, always-consistent 5-value
    # collection-health status (정상/주의/장애/미수집/알 수 없음) plus the
    # timestamps/counters it's derived from -- separate from `status` above
    # (which stays exactly as it was: the existing resource/reachability
    # severity that topology colors, KPI counts, etc. already depend on).
    base['collectionState'] = storage.compute_collection_state(d)
    base['lastSuccessAt'] = d.get('last_success_at')
    base['lastCollectedAt'] = d.get('last_collected_at')
    base['lastFailureAt'] = d.get('last_failure_at')
    base['consecutiveFailures'] = d.get('consecutive_failures') or 0
    base['lastFailureReason'] = d.get('last_failure_reason')
    # Agent management pass: only meaningful for mode=='agent' devices, but
    # harmless (just null) to include for every other mode.
    if d['mode'] == 'agent':
        base['agentVersion'] = d.get('agent_version')
        base['agentOs'] = d.get('agent_os')
        base['agentStartedAt'] = d.get('agent_started_at')
        base['agentReportedIp'] = d.get('agent_reported_ip')
        base['agentLastError'] = d.get('agent_last_error')
        base['agentLatestVersion'] = storage.AGENT_VERSION
        base['agentClock'] = report_clock.status('dev:' + d['id'])
    # 2-2: the fully-resolved (device > group > global > fallback) thresholds
    # this device is actually being evaluated against right now -- so the
    # frontend's status bars/gauges can color by the same numbers the
    # backend's incidents fire on, instead of each duplicating the old
    # hardcoded 75/90/80/92/80/92 independently of whatever's configured.
    base['resolvedThresholds'] = thresholds.resolve_thresholds(d, global_thresholds, groups_cache)
    # 신규 기능(2026-10-16, "표준 MIB와 제조사별 확장 MIB를 분리"): SNMP로
    # 수집하는 장비에 한해, 지금 실제로 적용된 벤더 프로필과 그 프로필이
    # 쓰는 OID들의 표준/벤더 구분을 같이 내려줌 -- 화면에서 "이 CPU%는
    # 표준 HOST-RESOURCES-MIB에서 왔다" vs "제조사 전용 확장(CISCO-PROCESS-
    # MIB 등)에서 왔다"를 바로 볼 수 있게. entity.get('sysDescr')는 아직
    # 한 번도 못 붙은 장비면 비어있을 수 있어 resolve_profile이 그냥
    # vendor_profile(기본 'generic')만으로 떨어지는데, 그것도 정확한 동작.
    if d['mode'] == 'snmp':
        mib_profile = snmp_profiles.resolve_profile(d.get('vendor_profile'), entity.get('sysDescr'))
        base['mibProfile'] = {'name': mib_profile['name'], **snmp_profiles.profile_mib_summary(mib_profile['name'])}
    return base


@app.get('/api/state')
@require_role('VIEWER')
def api_state():
    global_thresholds = thresholds.get_global_thresholds()
    groups_cache = {g['name']: g for g in storage.load_device_groups()}
    with state.LOCK:
        devices = storage.load_devices()
        out = {'servers': [], 'dbs': [], 'nets': [], 'facs': []}
        key_map = {'server': 'servers', 'db': 'dbs', 'net': 'nets', 'fac': 'facs'}
        for d in devices:
            out[key_map[d['category']]].append(serialize_device(d, global_thresholds, groups_cache))
    conn = storage.get_db()
    incidents = conn.execute('SELECT * FROM incidents ORDER BY id DESC LIMIT 200').fetchall()
    conn.close()
    out['incidents'] = [dict(r) for r in incidents]
    out['serverInfo'] = {'lanIp': storage.get_lan_ip(), 'port': PORT}
    grant = getattr(g, 'elevation', None)
    out['me'] = {'role': _current_role(), 'elevation': grant and {'id': grant['id'], 'expiresAt': grant['expires_at']}}
    if _current_role() == 'ADMIN':
        out['pendingLogins'] = login_guard.pending_count()
        out['pendingElevations'] = access.pending_count()
        out['quarantineProposals'] = quarantine_proposals.open_count()
    # Phase 7 LLDP groundwork (collector/lldp.py) has been populating this
    # table every 300s for any registered 'net' device all along; this is the
    # first thing that actually reads it back out, for the topology map to
    # draw those auto-discovered links alongside the manually-drawn ones.
    out['deviceLinks'] = storage.load_device_links()
    # 토플로지 1단계(2026-12-21): 지도에 그릴 실제 연결(LLDP/CDP + MAC 표 추정).
    topo = topology.summary()
    out['topoLinks'] = topo['links']
    # 토플로지 2단계: 스위치별 아래에 물린 단말 수 + PC 에이전트 보안 요약(숫자만).
    out['topoPcs'] = topo['pcs']
    return jsonify(out)


@app.get('/api/system/health')
@require_role('VIEWER')
def api_system_health():
    return jsonify(health.get_health())


# 신규 기능(2026-10-16, "먹통(hang) 감지") -- ops\supervisor.ps1은 지금까지
# python.exe/caddy.exe 프로세스가 "완전히 죽었는지"만 보고 재시작을
# 판단했음: APScheduler 작업이 교착되거나 Flask 자체가 응답만 느려지고
# 안 죽어 있으면 그 프로세스는 계속 "살아있음"으로 보여 재시작이 전혀
# 안 걸렸음(실제로 겪은 문제). supervisor.ps1은 PowerShell 스크립트라
# 로그인 세션을 들고 다닐 수 없으므로, 위 /api/system/health와 같은
# 데이터를 인증 없이 폴링할 수 있는 창구가 필요함. 이미 이 파일에 있는
# /api/public/*와 같은 "의도적으로 require_role 없음" 정책 + 같은 IP
# 레이트리밋을 그대로 적용, collectorLastError.message(예외 텍스트가
# 어떤 내용을 담고 있을지 확신할 수 없음)는 내려주지 않고 up/down
# 요약만 노출 -- supervisor가 재시작 여부를 판단하는 데 필요한 전부.
PUBLIC_HEALTH_COLLECTOR_STALE_SEC = 120


@app.get('/api/system/health-public')
def api_system_health_public():
    if _public_rate_limited(request.remote_addr):
        return jsonify({'error': 'rate_limited'}), 429
    # supervisor는 이 응답이 3번 연속(30초 간격) 비정상이면 백엔드를 강제로
    # 죽인다. collector 기준을 화면용(30초)과 같게 두면 DB가 잠깐 잠기거나
    # (새벽 보존 작업 등) PC가 잠시 느려져 수집이 30초만 밀려도 재시작돼,
    # 재시작으로 풀리지도 않는 일시적 지연에 메모리 상태만 잃었다
    # (운영 2026-11-22/12-03/12-15). 진짜 교착만 잡도록 여기서만 넉넉하게.
    h = health.get_health(collector_stale_sec=PUBLIC_HEALTH_COLLECTOR_STALE_SEC)
    # 신규(2026-10-17, "마지막 정상 실행 시각과 작업 지연을 확인한다"):
    # scheduler/alerts도 같이 노출 -- supervisor.ps1의 먹통 감지가 이
    # 둘(배치 작업/알림 엔진)의 교착까지 알아채고 재시작할 수 있도록
    # (이전엔 collector만 봐서, 장비 polling은 멀쩡한데 알림 엔진만
    # 멈춘 경우는 전혀 못 잡았음). caddy/disk는 여기 안 넣는다 --
    # 이 둘은 Flask 프로세스를 재시작해도 해결이 안 되는 문제라
    # (Caddy는 별도 프로세스, 디스크는 재시작과 무관) 자동 재시작
    # 판단에 섞으면 의미 없는 재시작만 반복될 수 있음.
    return jsonify({'web': h['web'], 'database': h['database'], 'collector': h['collector'],
                     'scheduler': h['scheduler'], 'alerts': h['alerts']})


@app.post('/api/discovery/scan')
@require_role('OPERATOR')
def api_discovery_scan():
    body = request.get_json(force=True)
    range_text = (body.get('range') or '').strip()
    started_at = int(time.time() * 1000)
    try:
        host_count = len(discovery.parse_range(range_text))
        results = discovery.scan(range_text)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        app_logger.exception('network scan failed')
        return jsonify({'error': f'스캔 중 오류가 발생했습니다: {e}'}), 500
    existing_ips = {d['ip'] for d in storage.load_devices() if d.get('ip')}
    for r in results:
        r['alreadyRegistered'] = r['ip'] in existing_ips
    finished_at = int(time.time() * 1000)
    scan_id = storage.save_discovery_scan(range_text, _current_username(), started_at, finished_at,
                                           host_count, results)
    audit('NETWORK_SCAN', target=range_text, details=f'{len(results)}대 발견')
    return jsonify({'scanId': scan_id, 'results': results})


@app.get('/api/discovery/scans')
@require_role('OPERATOR')
def api_discovery_scans():
    return jsonify({'scans': storage.load_discovery_scans()})


@app.get('/api/discovery/scans/<int:scan_id>')
@require_role('OPERATOR')
def api_discovery_scan_detail(scan_id):
    detail = storage.load_discovery_scan_detail(scan_id)
    if not detail:
        return jsonify({'error': 'not found'}), 404
    return jsonify(detail)


@app.post('/api/devices/test-snmp')
@require_role('OPERATOR')
def api_test_snmp():
    """Standalone SNMP connectivity test for the registration form's "연결
    테스트" button -- lets the user confirm credentials/reachability before
    committing to registration, using the exact same majority-vote probe
    (and the exact same SNMPv3 validation) that registration itself gates
    on below, so a passing test reliably predicts a passing registration.
    Nothing is persisted here -- this never touches the devices table.
    """
    if not SNMP_AVAILABLE:
        return jsonify({'error': 'SNMP 라이브러리(pysnmp)가 서버에 설치되어 있지 않습니다'}), 400
    body = request.get_json(force=True)
    ip = (body.get('ip') or '').strip()
    if not ip or not validation.is_valid_host(ip):
        return jsonify({'error': 'IP 주소 또는 호스트명 형식이 올바르지 않습니다'}), 400
    version = body.get('snmpVersion') or 'v2c'
    port = body.get('snmpPort') or 161
    if not validation.is_valid_port(port):
        return jsonify({'error': 'port는 1~65535 사이의 숫자여야 합니다'}), 400
    community = (body.get('community') or '').strip() or 'public'
    v3_username = body.get('snmpv3Username')
    v3_auth_protocol = body.get('snmpv3AuthProtocol')
    v3_auth_password = body.get('snmpv3AuthPassword')
    v3_priv_protocol = body.get('snmpv3PrivProtocol')
    v3_priv_password = body.get('snmpv3PrivPassword')
    if version == 'v3':
        v3_err = validation.validate_snmpv3_params(
            v3_username, v3_auth_protocol, v3_auth_password, v3_priv_protocol, v3_priv_password,
            require_username=True)
        if v3_err:
            return jsonify({'error': v3_err}), 400
    ok, successes, attempts = snmp_collector.test_connection(
        ip, version, community, port, v3_username,
        v3_auth_protocol, v3_auth_password, v3_priv_protocol, v3_priv_password)
    # Logged, but deliberately without any secret -- ip and pass/fail only.
    audit('TEST_SNMP', target=ip, details=f'{"성공" if ok else "실패"} ({successes}/{attempts})')
    if not ok:
        cred_hint = '사용자명/인증·개인정보 보호 정보' if version == 'v3' else 'Community 문자열'
        return jsonify({'ok': False, 'error': f'"{ip}"에서 SNMP 응답을 받지 못했습니다 ({attempts}회 중 {successes}회만 응답). {cred_hint}/버전/포트를 확인해주세요.'})
    return jsonify({'ok': True, 'message': f'"{ip}"에서 SNMP 응답을 확인했습니다 ({successes}/{attempts}회 성공).'})


def _agent_install_info(fields, lan_ip, token):
    """Agent-mode 등록/토큰재발급 응답에 들어가는 다운로드 링크+설치 명령어를
    장비의 OS(fields.os, 등록 폼의 "OS" 선택란)에 맞춰 돌려준다.

    Windows/Linux 공통 문제: 예전엔 OS를 무엇으로 선택하든 항상 Windows
    전용 InfraSightAgent.exe(PyInstaller로 빌드한 Windows PE 바이너리) 다운로드
    링크와 "InfraSightAgent.exe --server ..." 명령어만 보여줬다 -- Linux를
    선택해도 똑같은 안내가 나왔다는 뜻. agent.py 자체는 IS_WINDOWS 분기로
    Windows/Linux 둘 다 실제로 동작하도록 이미 잘 만들어져 있었는데(자동
    시작도 Linux는 crontab @reboot으로 구현돼 있음), 배포 파이프라인이
    .exe 하나만 빌드하고 프론트엔드/백엔드 전부 그 사실을 확인한 적이
    없었던 게 원인 -- Linux로 등록해도 실제로는 설치가 불가능했다.

    os='linux'일 때는 Windows의 "InfraSightAgent.exe 원클릭 설치"와 같은
    구조로 agentInstallerUrl(이 장비의 server/token이 내장된 agent.py,
    /download/installer/<token>이 OS를 보고 자동으로 분기)을 내려준다
    -- 받은 파일 하나만 실행하면 타이핑 없이 끝난다. agentDownloadUrl/
    agentCommand는 "원본 그대로 + 직접 명령어 입력" 보조 경로로 계속
    제공(사이드카 설정 파일만 예외 -- exe 전용 구조라 생략).

    agentOneLinerCommand(사용자 요청, 2026-11-10: "모니터링 서버에서
    에이전트 파일을 받아서 등록한 서버로 옮겨서 설치해야 하는데, 서버에서
    바로 받아서 설치할 수 있게 가능해?"): agentInstallerUrl 자체는 이미
    "등록한 그 장비에서 직접 열면" 타이핑 없이 끝나도록 만들어져 있었지만
    (/download/installer/<token>이 @require_role 없이 공개된 이유가 바로
    이거다), 상대 경로라 admin의 브라우저가 아닌 등록 대상 장비(특히 GUI
    없는 Windows Server Core/헤드리스 Linux)에서 그대로 쓸 수가 없었다 --
    그래서 실제로는 "내 PC에서 받아서 USB/공유폴더로 옮기는" 수동 과정이
    굳어져 있었던 것. 이 서버(InfraSight)의 LAN IP를 이미 agentCommand가
    쓰고 있으므로(아래), 같은 절대 URL로 "다운로드 + 즉시 실행"까지 한
    줄로 묶은 명령어를 추가로 내려줘서, 등록 대상 장비의 PowerShell/SSH
    터미널(RDP 등으로 원격 접속한 상태)에 그대로 붙여넣으면 USB/공유폴더
    없이 바로 설치가 끝나게 한다.

    agentInstallerAbsoluteUrl(같은 요청의 후속 질문, "등록할 서버에서
    웹으로 접속해서 설치 파일을 받을 수는 없어?"): 터미널/PowerShell이
    아니라 그냥 등록 대상 장비의 웹 브라우저 주소창에 붙여넣어도 되는
    절대 URL 자체도 따로 내려준다 -- agentInstallerUrl은 상대경로라
    admin 자신의 현재 페이지 origin을 기준으로만 열리므로(그 origin이
    항상 이 LAN IP:PORT라는 보장이 없음 -- 다른 호스트명/리버스프록시로
    접속했을 수도 있음), 다른 PC의 주소창에 그대로 붙여넣어도 반드시
    맞는 주소가 되도록 LAN IP 기준 절대 URL을 명시적으로 만들어 둔다."""
    os_field = (fields.get('os') or '').strip().lower()
    server_url = f'http://{lan_ip}:{PORT}'
    installer_url = f'{server_url}/download/installer/{token}'
    if os_field == 'linux':
        return {
            'agentOs': 'linux',
            'agentInstallerUrl': f'/download/installer/{token}',
            'agentInstallerAbsoluteUrl': installer_url,
            'agentDownloadUrl': '/download/agent-source',
            # psutil 설치는 명령에 넣지 않는다(2026-12-20): 최신 Ubuntu/Debian은
            # "pip install"을 막아서(PEP 668) 명령이 거기서 멈췄다. 이제
            # agent.py(_ensure_psutil)가 배포판에 맞는 방법으로 직접 설치한다.
            'agentCommand': f"python3 agent.py --server {server_url} --token {token} --install-startup",
            'agentOneLinerCommand': (
                f"curl -fsSL \"{installer_url}\" -o InfraSightAgent.py "
                f"&& python3 InfraSightAgent.py"
            ),
        }
    return {
        'agentOs': 'windows',
        'agentDownloadUrl': '/download/agent',
        'agentInstallerUrl': f'/download/installer/{token}',
        'agentInstallerAbsoluteUrl': installer_url,
        'agentConfigUrl': f'/download/config/{token}',
        'agentCommand': f"InfraSightAgent.exe --server {server_url} --token {token} --install-startup",
        'agentOneLinerCommand': (
            f"Invoke-WebRequest \"{installer_url}\" -OutFile \"$env:TEMP\\InfraSightAgent.exe\"; "
            f"& \"$env:TEMP\\InfraSightAgent.exe\""
        ),
    }


def _register_device_core(category, name, mode, ip, fields):
    """All the validation/connectivity-check/creation logic for registering
    one device, shared by the single-device route (api_register_device)
    below and the network bulk-import route (api_bulk_import_network
    devices) -- extracted so the Excel-upload path gets exactly the same
    safety checks (name/IP validation, live ping/SNMP connectivity test,
    credential handling, scheduler wiring, audit log) as registering one
    device by hand, instead of a second, drifting copy of them.

    Returns (status_code, resp_dict) -- the route wrappers just
    jsonify(resp_dict), status_code. 200/resp with an 'id' means success;
    any other code means resp['error'] is the reason, same shape the
    frontend's register form has always handled."""
    name = (name or '').strip()
    ip = (ip or '').strip() or None
    fields = dict(fields or {})
    if category not in ('server', 'db', 'net', 'fac') or mode not in ('agent', 'ping', 'snmp') or not name:
        return 400, {'error': 'invalid payload'}
    # Security hardening Phase C sections 12/18: name is used verbatim in a
    # per-device installer filename and title -- validating the character set
    # here is what actually prevents any downstream injection through it, not
    # escaping on the display side alone.
    if not validation.is_safe_name(name):
        return 400, {'error': '장비 이름에 사용할 수 없는 문자가 포함되어 있습니다 (특수문자 &|<>^%"\'` 등 제외, 80자 이하)'}
    if mode in ('ping', 'snmp') and not ip:
        return 400, {'error': 'ip required for this mode'}
    # Also closes the ping-argument-injection gap (collector/ping_collector.py
    # passes ip straight into a subprocess arg list; a leading '-' would
    # otherwise be read as a ping flag rather than a target).
    if ip and not validation.is_valid_host(ip):
        return 400, {'error': 'IP 주소 또는 호스트명 형식이 올바르지 않습니다'}
    if mode == 'snmp' and not SNMP_AVAILABLE:
        return 400, {'error': 'SNMP 라이브러리(pysnmp)가 서버에 설치되어 있지 않습니다'}
    port_field = fields.get('port')
    if port_field not in (None, '') and not validation.is_valid_port(port_field):
        return 400, {'error': 'port는 1~65535 사이의 숫자여야 합니다'}
    snmp_port = fields.get('snmpPort')
    if snmp_port not in (None, '') and not validation.is_valid_port(snmp_port):
        return 400, {'error': 'snmpPort는 1~65535 사이의 숫자여야 합니다'}
    ssh_port_field = fields.get('sshPort')
    if ssh_port_field not in (None, '') and not validation.is_valid_port(ssh_port_field):
        return 400, {'error': 'sshPort는 1~65535 사이의 숫자여야 합니다'}
    # 2-1: group is still just a free-text fields.group string (see
    # storage.py's device_groups docstring for why), but it's rendered and
    # matched the same way a device name is, so it gets the same charset/
    # length validation here rather than accepting literally anything.
    group_field = (fields.get('group') or '').strip()
    if group_field:
        if len(group_field) > 60 or not validation.is_safe_name(group_field):
            return 400, {'error': '그룹 이름에 사용할 수 없는 문자가 포함되어 있습니다 (60자 이하)'}
        fields['group'] = group_field
    if 'tags' in fields:
        try:
            fields['tags'] = validation.validate_tags(fields['tags'])
        except ValueError as e:
            return 400, {'error': str(e)}
        if not fields['tags']:
            del fields['tags']
    if 'servicePorts' in fields:
        try:
            fields['servicePorts'] = validation.validate_service_ports(fields['servicePorts'])
        except ValueError as e:
            return 400, {'error': str(e)}
        if not fields['servicePorts']:
            del fields['servicePorts']
    if 'thresholds' in fields:
        try:
            fields['thresholds'] = validation.validate_thresholds(fields['thresholds'])
        except ValueError as e:
            return 400, {'error': str(e)}
        if not fields['thresholds']:
            del fields['thresholds']
    # 이미 등록된 장비(같은 IP, 또는 IP가 없으면 같은 이름)면 여기서 바로
    # 막는다 -- 전에는 그런 검사가 전혀 없어서, 같은 장비를 실수로 또
    # 등록하거나(특히 일괄등록 엑셀을 두 번 올리는 경우) 똑같은 대상이
    # 중복 등록되는 문제가 있었음. find_device_by_name_or_ip는 원래 LLDP
    # 이웃 상관관계용으로 만든 함수지만 매칭 로직(IP 우선, 없으면 이름)이
    # 정확히 여기 필요한 것과 같아 그대로 재사용한다. 연결 테스트(핑/SNMP
    # 실측, 아래)보다 먼저 두어 중복인 경우 그 몇 초짜리 실측을 건너뛴다.
    # 단일 등록/일괄등록(bulk-import) 둘 다 이 함수를 그대로 거치므로 이
    # 검사 하나로 양쪽 다 적용된다.
    dup_id = storage.find_device_by_name_or_ip(name=name, ip=ip)
    if dup_id:
        dup_device = storage.load_device(dup_id)
        dup_name = dup_device['name'] if dup_device else name
        if ip and dup_device and dup_device.get('ip') == ip:
            return 409, {'error': f'이미 등록된 IP입니다 ("{dup_name}"로 등록되어 있습니다)'}
        return 409, {'error': f'이미 등록된 이름입니다: "{dup_name}"'}
    if mode == 'ping':
        # Registering a device that's already unreachable just guarantees an
        # immediate "위험" incident with nothing anyone can do about it from
        # here -- almost always a typo'd IP. Check reachability up front with
        # the exact same port-or-ICMP logic the ongoing monitor uses (a DB
        # engine's known port, or fields['port'] if the form set one -- both
        # already validated above -- falling back to plain ping).
        #
        # A single attempt isn't enough: a flaky/intermittent device (weak
        # wifi, power-saving network mode, etc.) can easily win one ping out
        # of several tries, which let one straight through here despite it
        # failing almost every real poll afterward. Require the majority of
        # a few quick attempts to succeed instead of just one.
        check_port = ping_collector.DB_PORTS.get(fields.get('engine')) if category == 'db' else port_field
        attempts, needed = 3, 2
        successes = sum(1 for _ in range(attempts) if ping_collector._attempt(ip, check_port or None, timeout_s=1.5)[0])
        if successes < needed:
            return 400, {'error': f'"{ip}"에 연결할 수 없습니다 ({attempts}회 중 {successes}회만 응답). IP 주소를 확인해주세요. 응답이 불안정해도 꼭 등록해야 한다면 SNMP나 Agent 방식을 이용해주세요.'}
    # Generic length cap on every free-text field value -- these are all
    # display-only (already HTML-escaped on the frontend) so this is just a
    # sanity bound against absurd payloads, not itself an XSS control.
    for k, v in list(fields.items()):
        if isinstance(v, str) and len(v) > 200:
            fields[k] = v[:200]
    # Phase 3: the community string is a credential, so it goes to the
    # credentials table, not into this device's fields JSON blob.
    community = fields.pop('community', None)
    # Phase 7: SNMPv3 secrets (username stays informational, but is still a
    # credential -- kept out of fields alongside the auth/priv passwords).
    v3_username = fields.pop('snmpv3Username', None)
    v3_auth_protocol = fields.pop('snmpv3AuthProtocol', None)
    v3_auth_password = fields.pop('snmpv3AuthPassword', None)
    v3_priv_protocol = fields.pop('snmpv3PrivProtocol', None)
    v3_priv_password = fields.pop('snmpv3PrivPassword', None)
    # device_control.py(인터페이스 shutdown/재부팅)용 SSH/Telnet 로그인
    # 정보도 같은 이유(credential이지 장비 메타데이터가 아님)로 fields
    # JSON 블롭에서 꺼낸다 -- 이걸 빼먹으면 비밀번호가 credentials 테이블의
    # Fernet 암호화 없이 devices.fields 안에 평문으로 저장되는 보안 문제가
    # 생긴다(api_update_device는 이미 이렇게 처리하고 있었는데, 신규 등록
    # 경로에는 빠져 있던 것을 추가함).
    ssh_username = fields.pop('sshUsername', None)
    ssh_password = fields.pop('sshPassword', None)
    # 빈 비밀번호로 로그인하는 실제 장비가 있어(실측 확인) ssh_password가
    # falsy(''/None)인 것만으로는 "자격증명 입력 안 함"과 "진짜 빈 비밀번호
    # 등록"을 구분할 수 없다 -- 화면이 체크박스로 후자를 명시할 때만 이
    # 플래그를 같이 보낸다.
    ssh_password_explicit = bool(fields.pop('sshPasswordExplicit', False))
    ssh_enable_password = fields.pop('sshEnablePassword', None)
    # 실제 장비를 직접 조작(인터페이스 shutdown/재부팅)할 수 있게 되는
    # 자격증명이라, 장비 등록 자체는 OPERATOR+ 권한이어도 이 자격증명만은
    # ADMIN만 등록 가능하도록 서버에서 한 번 더 막는다(화면의 ADMIN
    # 전용 숨김은 UX일 뿐, 실제 경계는 여기).
    if (ssh_password or ssh_password_explicit) and storage.ROLE_RANK.get(_current_role(), -1) < storage.ROLE_RANK.get('ADMIN'):
        return 400, {'error': 'SSH/Telnet 자격증명은 ADMIN 권한만 등록할 수 있습니다.'}
    vendor_profile = fields.pop('vendorProfile', None)
    if mode == 'snmp':
        snmp_version = fields.get('snmpVersion') or 'v2c'
        snmp_port_val = fields.get('snmpPort') or 161
        if snmp_version == 'v3':
            v3_err = validation.validate_snmpv3_params(
                v3_username, v3_auth_protocol, v3_auth_password, v3_priv_protocol, v3_priv_password,
                require_username=True)
            if v3_err:
                return 400, {'error': v3_err}
        # Same reasoning as the ping check above: one lucky reply out of a
        # flaky device isn't good enough evidence to register on.
        ok, successes, attempts = snmp_collector.test_connection(
            ip, snmp_version, community or 'public', snmp_port_val, v3_username,
            v3_auth_protocol, v3_auth_password, v3_priv_protocol, v3_priv_password)
        if not ok:
            cred_hint = '사용자명/인증·개인정보 보호 정보' if snmp_version == 'v3' else 'Community 문자열'
            return 400, {'error': f'"{ip}"에서 SNMP 응답을 받지 못했습니다 ({attempts}회 중 {successes}회만 응답). {cred_hint}/버전/포트를 확인해주세요. 응답이 없어도 꼭 등록해야 한다면 Ping이나 Agent 방식을 이용해주세요.'}
    device_id = uuid.uuid4().hex[:10]
    token = secrets.token_hex(16) if mode == 'agent' else None
    conn = storage.get_db()
    created_at = int(time.time() * 1000)
    # Security hardening Phase C section 10: the token is never written to
    # the devices.token column -- only its SHA-256 hash. The plaintext exists
    # for exactly as long as this one response body, then it's gone from the
    # server for good (the agent's own config.json is the only place it's
    # kept from here on).
    conn.execute('INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES (?,?,?,?,?,?,?,?)',
                 (device_id, category, name, mode, ip, None, json.dumps(fields), created_at))
    conn.commit()
    conn.close()
    if token:
        storage.set_device_token_hash(device_id, token)
    if community:
        storage.set_credential(device_id, 'snmp_community', community)
    storage.set_credential(device_id, 'snmpv3_username', v3_username)
    storage.set_credential(device_id, 'snmpv3_auth_protocol', v3_auth_protocol)
    storage.set_credential(device_id, 'snmpv3_auth_password', v3_auth_password)
    storage.set_credential(device_id, 'snmpv3_priv_protocol', v3_priv_protocol)
    storage.set_credential(device_id, 'snmpv3_priv_password', v3_priv_password)
    if ssh_password or ssh_password_explicit:
        storage.set_credential(device_id, 'ssh_password', ssh_password or '')
        storage.set_credential(device_id, 'ssh_username', ssh_username or '')
        if ssh_enable_password:
            storage.set_credential(device_id, 'ssh_enable_password', ssh_enable_password)
    if vendor_profile:
        storage.set_vendor_profile(device_id, vendor_profile)
    device_row = storage.load_device(device_id)
    with state.LOCK:
        state.ensure_entity(device_row)
    scheduler.add_device_job(device_row)
    storage.add_incident('info', name, storage.category_label(category), f"신규 장비 등록 완료 ({name})")
    has_credential = bool(community or v3_username or v3_auth_password or v3_priv_password)
    audit('REGISTER_DEVICE', target=device_id, details=f"{name} (SNMP 인증정보 포함)" if has_credential else name)
    resp = {'id': device_id}
    if token:
        _remember_recent_agent_token(device_id, token)
        lan_ip = storage.get_lan_ip()
        resp['token'] = token
        # Relative, not absolute-http -- the dashboard may now be loaded over
        # https://...:8443 via the Phase E Caddy proxy, and a browser blocks
        # (or silently drops) a download link that points at a plain-http
        # origin from an https page ("insecure download" blocking). A
        # relative URL resolves against whatever origin the browser is
        # actually on -- https:8443 through Caddy, or http:5057 direct --
        # and Caddy forwards /download/* to this same backend either way.
        # agentCommand's host:port is unaffected by the above: that's the
        # address the agent *process* itself connects back to (a plain HTTP
        # client, not a browser), so it must stay the direct backend
        # host:port, not a relative path. OS-aware (Windows .exe vs Linux
        # python3 agent.py) -- see _agent_install_info's own docstring.
        resp.update(_agent_install_info(fields, lan_ip, token))
    return 200, resp


@app.post('/api/devices')
@require_role('OPERATOR')
def api_register_device():
    body = request.get_json(force=True)
    status_code, resp = _register_device_core(
        body.get('category'), body.get('name'), body.get('mode'), body.get('ip'), body.get('fields') or {})
    return jsonify(resp), status_code


# --------------------------------------------- 네트워크 장비 엑셀 일괄 등록 --
MAX_BULK_IMPORT_ROWS = 100


@app.get('/download/network-bulk-template')
@require_role('OPERATOR')
def download_network_bulk_template():
    data, filename = network_bulk_import.build_template_xlsx()
    import io
    return send_file(io.BytesIO(data),
                      mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                      as_attachment=True, download_name=filename)


@app.post('/api/devices/bulk-import/network')
@require_role('OPERATOR')
def api_bulk_import_network_devices():
    """엑셀 파일 하나로 네트워크(NMS) 장비를 여러 대 한 번에 등록한다. 행
    하나당 _register_device_core를 한 번씩 그대로 호출하므로, 개별 등록과
    정확히 같은 검증/실측 연결 테스트(ping 또는 SNMP)를 거친다 -- 그래서
    장비가 많으면 응답이 느릴 수 있다 (행마다 최대 몇 초씩 실측하므로)."""
    f = request.files.get('file')
    if not f or not f.filename:
        return jsonify({'error': '엑셀 파일을 선택해주세요'}), 400
    try:
        rows = network_bulk_import.parse_xlsx(f.read())
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    if len(rows) > MAX_BULK_IMPORT_ROWS:
        return jsonify({'error': f'한 번에 최대 {MAX_BULK_IMPORT_ROWS}대까지 등록할 수 있습니다 (파일에 {len(rows)}행). 파일을 나눠서 다시 시도해주세요'}), 400

    results = []
    success_count = 0
    for row in rows:
        if row['parseError']:
            results.append({'rowNum': row['rowNum'], 'name': row['name'], 'ok': False, 'error': row['parseError']})
            continue
        fields = {'type': row['nettype'] or '기타'}
        if row['group']:
            fields['group'] = row['group']
        if row['mode'] == 'snmp':
            fields['community'] = row['community'] or 'public'
            fields['snmpPort'] = row['snmpPort'] or 161
            fields['snmpVersion'] = row['snmpVersion']
        status_code, resp = _register_device_core('net', row['name'], row['mode'], row['ip'], fields)
        ok = status_code == 200
        if ok:
            success_count += 1
        results.append({'rowNum': row['rowNum'], 'name': row['name'], 'ok': ok,
                         'error': None if ok else resp.get('error'), 'id': resp.get('id') if ok else None})
    audit('BULK_IMPORT_NETWORK_DEVICES', details=f'{success_count}/{len(rows)} 성공')
    return jsonify({'total': len(rows), 'successCount': success_count, 'results': results})


@app.get('/api/devices/export/network')
@require_role('ADMIN')
def api_export_network_devices():
    """등록된 네트워크 장비 전체를, 위 bulk-import 엔드포인트가 그대로 받아
    들일 수 있는 동일한 엑셀 양식으로 내보낸다 -- 이 PC에 등록된 네트워크
    장비들을 그대로 다른 PC의 InfraSight로 옮길 때 쓴다 (다운로드한 파일을
    편집 없이 그 PC의 "엑셀로 일괄 등록"에 바로 올리면 끝).

    ADMIN 전용인 이유: SNMP Community 문자열(사실상 비밀번호)이 평문으로
    담긴 파일을 만들어내는 기능이라, 일괄 등록(OPERATOR+)보다 더 민감하다.

    SNMPv3 장비와 Agent 장비는 내보내기에서 빠진다 -- 둘 다 이 엑셀 양식
    자체가 표현 못 하는 정보가 필요해서(v3는 사용자명/인증·암호화 프로토콜/
    비밀번호, Agent는 토큰 발급 + 해당 PC에서의 설치) 애초에 bulk-import가
    지원하지 않는 범위와 정확히 같다."""
    devices = [d for d in storage.load_devices() if d['category'] == 'net']
    rows = []
    skipped = 0
    for d in devices:
        fields = d.get('fields') or {}
        mode = d['mode']
        if mode not in network_bulk_import.SUPPORTED_MODES:
            skipped += 1  # Agent 모드 네트워크 장비는 등록 화면 자체가 안 만들지만, 혹시 몰라 방어적으로 건너뜀
            continue
        row = {'name': d['name'], 'ip': d['ip'] or '', 'type': fields.get('type'), 'group': fields.get('group'), 'mode': mode}
        if mode == 'snmp':
            snmp_version = fields.get('snmpVersion') or 'v2c'
            if snmp_version not in network_bulk_import.SUPPORTED_SNMP_VERSIONS:
                skipped += 1
                continue
            row['community'] = storage.get_credential(d['id'], 'snmp_community') or ''
            row['snmpPort'] = fields.get('snmpPort') or 161
            row['snmpVersion'] = snmp_version
        rows.append(row)
    data, filename = network_bulk_import.build_export_xlsx(rows)
    audit('EXPORT_NETWORK_DEVICES', details=f'{len(rows)}대 내보냄, {skipped}대 제외(SNMPv3)')
    import io
    resp = send_file(io.BytesIO(data),
                      mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                      as_attachment=True, download_name=filename)
    resp.headers['X-Export-Skipped-Count'] = str(skipped)
    return resp


@app.put('/api/devices/<device_id>')
@require_role('OPERATOR')
def api_update_device(device_id):
    device_row = storage.load_device(device_id)
    if not device_row or device_id == LOCAL_ID:
        return jsonify({'error': 'device not found'}), 404
    body = request.get_json(force=True)
    name = (body.get('name') or '').strip()
    ip = (body.get('ip') or '').strip() or None
    fields = body.get('fields') or {}
    mode = device_row['mode']  # category/mode are fixed at registration time -- not editable here
    if not name:
        return jsonify({'error': 'invalid payload'}), 400
    if not validation.is_safe_name(name):
        return jsonify({'error': '장비 이름에 사용할 수 없는 문자가 포함되어 있습니다 (특수문자 &|<>^%"\'` 등 제외, 80자 이하)'}), 400
    if mode in ('ping', 'snmp') and not ip:
        return jsonify({'error': 'ip required for this mode'}), 400
    if ip and not validation.is_valid_host(ip):
        return jsonify({'error': 'IP 주소 또는 호스트명 형식이 올바르지 않습니다'}), 400
    snmp_port = fields.get('snmpPort')
    if snmp_port not in (None, '') and not validation.is_valid_port(snmp_port):
        return jsonify({'error': 'snmpPort는 1~65535 사이의 숫자여야 합니다'}), 400
    ssh_port_field = fields.get('sshPort')
    if ssh_port_field not in (None, '') and not validation.is_valid_port(ssh_port_field):
        return jsonify({'error': 'sshPort는 1~65535 사이의 숫자여야 합니다'}), 400
    # 등록(api_register_device)엔 있던 중복 이름/IP 검사가 이 수정 라우트엔
    # 없었음 -- 이름을 바꿔서 기존 다른 장비와 같은 이름/IP가 되는 경로가
    # 그대로 뚫려 있었고, 이게 LLDP 이웃 매칭(find_device_by_name_or_ip를
    # 그대로 재사용)이 가끔 엉뚱한 장비에 링크를 거는 실제 원인이었음. 등록
    # 때와 똑같은 검사를 그대로 재사용(exclude_id로 자기 자신은 제외).
    dup_id = storage.find_device_by_name_or_ip(name=name, ip=ip, exclude_id=device_id)
    if dup_id:
        dup_device = storage.load_device(dup_id)
        dup_name = dup_device['name'] if dup_device else name
        if ip and dup_device and dup_device.get('ip') == ip:
            return jsonify({'error': f'이미 등록된 IP입니다 ("{dup_name}"로 등록되어 있습니다)'}), 409
        return jsonify({'error': f'이미 등록된 이름입니다: "{dup_name}"'}), 409
    group_field = (fields.get('group') or '').strip()
    if group_field:
        if len(group_field) > 60 or not validation.is_safe_name(group_field):
            return jsonify({'error': '그룹 이름에 사용할 수 없는 문자가 포함되어 있습니다 (60자 이하)'}), 400
        fields['group'] = group_field
    if 'tags' in fields:
        try:
            fields['tags'] = validation.validate_tags(fields['tags'])
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
        if not fields['tags']:
            del fields['tags']
    if 'servicePorts' in fields:
        try:
            fields['servicePorts'] = validation.validate_service_ports(fields['servicePorts'])
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
        if not fields['servicePorts']:
            del fields['servicePorts']
    if (group_field != ((device_row.get('fields') or {}).get('group') or '') and _current_role() != 'ADMIN'
            and access.user_scope(_current_username()) is not None):
        return jsonify({'error': '담당 장비가 정해진 계정은 장비의 그룹을 바꿀 수 없습니다'}), 403
    old_thresholds = (device_row.get('fields') or {}).get('thresholds')
    if 'thresholds' in fields:
        try:
            fields['thresholds'] = validation.validate_thresholds(fields['thresholds'])
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
        if not fields['thresholds']:
            del fields['thresholds']
    new_thresholds = fields.get('thresholds')
    for k, v in list(fields.items()):
        if isinstance(v, str) and len(v) > 200:
            fields[k] = v[:200]
    # Credential fields are never sent back to the client on load (see
    # api_agent_info / the register endpoint's own comments), so an edit
    # form always starts these blank. Only overwrite the stored secret when
    # the admin actually typed a new value here -- an empty submission means
    # "leave it as-is", not "erase it".
    community = fields.pop('community', None)
    v3_username = fields.pop('snmpv3Username', None)
    v3_auth_protocol = fields.pop('snmpv3AuthProtocol', None)
    v3_auth_password = fields.pop('snmpv3AuthPassword', None)
    v3_priv_protocol = fields.pop('snmpv3PrivProtocol', None)
    v3_priv_password = fields.pop('snmpv3PrivPassword', None)
    # 인터페이스 shutdown/재부팅(device_control.py) 자동화용 SSH/Telnet
    # 로그인 정보 -- SNMP community/v3와 완전히 같은 패턴(credentials
    # 테이블, 빈 값 제출은 "그대로 유지"). sshUsername은 일부러 빈 문자열도
    # 허용(사용자 이름 없이 비밀번호만 쓰는 구형 장비 대비, 실측 확인된
    # 케이스) -- 그래서 다른 필드와 달리 "비어있으면 저장 안 함"을 적용하지
    # 않고, sshPassword가 새로 입력된 경우에만 username도 같이 (빈 값
    # 포함) 덮어쓴다.
    ssh_username = fields.pop('sshUsername', None)
    ssh_password = fields.pop('sshPassword', None)
    # 빈 비밀번호로 로그인하는 실제 장비가 있어(실측 확인) ssh_password가
    # falsy(''/None)인 것만으로는 "변경 안 함"과 "진짜 빈 비밀번호로 갱신"을
    # 구분할 수 없다 -- 화면이 체크박스로 후자를 명시할 때만 이 플래그를
    # 같이 보낸다.
    ssh_password_explicit = bool(fields.pop('sshPasswordExplicit', False))
    ssh_enable_password = fields.pop('sshEnablePassword', None)
    if (ssh_password or ssh_password_explicit) and storage.ROLE_RANK.get(_current_role(), -1) < storage.ROLE_RANK.get('ADMIN'):
        return jsonify({'error': 'SSH/Telnet 자격증명은 ADMIN 권한만 등록할 수 있습니다.'}), 400
    if mode == 'snmp' and (v3_username or v3_auth_protocol or v3_auth_password or v3_priv_protocol or v3_priv_password):
        v3_err = validation.validate_snmpv3_params(
            v3_username, v3_auth_protocol, v3_auth_password, v3_priv_protocol, v3_priv_password,
            require_username=False, partial=True)
        if v3_err:
            return jsonify({'error': v3_err}), 400
    conn = storage.get_db()
    conn.execute('UPDATE devices SET name=?, ip=?, fields=? WHERE id=?',
                 (name, ip, json.dumps(fields), device_id))
    conn.commit()
    conn.close()
    if new_thresholds != old_thresholds:
        storage.record_threshold_change('device', device_id, _current_username(), old_thresholds, new_thresholds)
        # 2-2 completion criterion: a changed threshold must affect alert
        # handling immediately, not just on this device's next "crossing" --
        # clearing the sustain/prev-incident trackers here means the very
        # next poll re-evaluates from a clean slate against the new values,
        # instead of still counting time accrued under the old threshold or
        # staying silent because the old thresholds already fired this
        # incident once.
        thresholds.clear_sustain_state(device_id)
    if community:
        storage.set_credential(device_id, 'snmp_community', community)
    if v3_username:
        storage.set_credential(device_id, 'snmpv3_username', v3_username)
    if v3_auth_protocol:
        storage.set_credential(device_id, 'snmpv3_auth_protocol', v3_auth_protocol)
    if v3_auth_password:
        storage.set_credential(device_id, 'snmpv3_auth_password', v3_auth_password)
    if v3_priv_protocol:
        storage.set_credential(device_id, 'snmpv3_priv_protocol', v3_priv_protocol)
    if v3_priv_password:
        storage.set_credential(device_id, 'snmpv3_priv_password', v3_priv_password)
    if ssh_password or ssh_password_explicit:
        storage.set_credential(device_id, 'ssh_password', ssh_password or '')
        storage.set_credential(device_id, 'ssh_username', ssh_username or '')
        if ssh_enable_password:
            storage.set_credential(device_id, 'ssh_enable_password', ssh_enable_password)
    before_summary = {'name': device_row['name'], 'ip': device_row['ip'], **(device_row['fields'] or {})}
    after_summary = {'name': name, 'ip': ip, **fields}
    diff = _diff_str(before_summary, after_summary, set(before_summary) | set(after_summary))
    has_credential = bool(community or v3_username or v3_auth_password or v3_priv_password)
    detail_parts = [diff] if diff else []
    if has_credential:
        detail_parts.append('SNMP 인증정보 변경됨')
    audit('UPDATE_DEVICE', target=device_id, details='; '.join(detail_parts) or name)
    return jsonify({'ok': True, 'id': device_id})


@app.delete('/api/devices/<device_id>')
@require_role('OPERATOR')
@require_step_up
def api_delete_device(device_id):
    if device_id == LOCAL_ID:
        return jsonify({'error': 'cannot delete local device'}), 400
    scheduler.remove_device_job(device_id)
    # Bug fixed 2026-10-16: devices + credentials used to be two separate
    # connections/transactions (this one, then a second one inside
    # storage.delete_credentials()). An exception between them left the
    # device gone but its SNMP/SSH credentials orphaned in the DB -- the
    # bulk-delete route below already shares one connection for exactly this
    # reason; this single-device route now does too. Also cleans up
    # device_links rows naming this device (either side) -- previously
    # nothing ever deleted a link, so a removed device's old topology edges
    # stayed in the table forever as orphans.
    conn = storage.get_db()
    try:
        conn.execute('DELETE FROM devices WHERE id=?', (device_id,))
        conn.execute('DELETE FROM credentials WHERE device_id=?', (device_id,))
        conn.execute('DELETE FROM device_links WHERE from_device_id=? OR to_device_id=?', (device_id, device_id))
        conn.execute('DELETE FROM device_config_backups WHERE device_id=?', (device_id,))
        conn.execute('DELETE FROM agent_report_clock WHERE key=?', ('dev:' + device_id,))
        conn.commit()
    finally:
        conn.close()
    with state.LOCK:
        state.LIVE.pop(device_id, None)
        state.LAST_REPORT.pop(device_id, None)
    audit('DELETE_DEVICE', target=device_id)
    return jsonify({'ok': True})


@app.post('/api/devices/bulk-delete')
@require_role('ADMIN')
@require_step_up
def api_bulk_delete_devices():
    # ADMIN-only on purpose, stricter than the single-device DELETE above
    # (OPERATOR+) -- deleting several devices in one click is much easier to
    # fat-finger than deleting one at a time via its own detail drawer, so
    # this one explicitly needs the higher bar.
    body = request.get_json(silent=True) or {}
    ids = body.get('ids')
    if not isinstance(ids, list) or not ids:
        return jsonify({'error': 'ids 배열이 필요합니다'}), 400
    # One shared connection/transaction for the whole batch, not one per
    # device as this originally did (including inside delete_credentials()
    # and audit()'s own write_audit() call -- 3 separate connect/commit/
    # close cycles per device). Each one briefly takes SQLite's single
    # writer lock, racing the live polling scheduler's own metric writes;
    # confirmed live that selecting enough devices at once made this slow
    # enough to actually exceed get_db()'s 10s lock-wait timeout and return
    # a raw 500 partway through. Batching into one transaction cuts that
    # 3x-per-device lock contention down to twice total for the real DB
    # writes (once for devices+credentials+audit rows, once implicitly via
    # the security file-trail calls below, which touch no DB at all).
    from applog import security_logger, safe_log_value
    username = _current_username()
    source_ip = request.remote_addr
    deleted, skipped = [], []
    conn = storage.get_db()
    try:
        for device_id in ids:
            if not isinstance(device_id, str):
                continue
            if device_id == LOCAL_ID:
                skipped.append(device_id)
                continue
            scheduler.remove_device_job(device_id)
            cur = conn.execute('DELETE FROM devices WHERE id=?', (device_id,))
            conn.execute('DELETE FROM agent_report_clock WHERE key=?', ('dev:' + device_id,))
            if cur.rowcount == 0:
                skipped.append(device_id)
                continue
            conn.execute('DELETE FROM credentials WHERE device_id=?', (device_id,))
            conn.execute('DELETE FROM device_links WHERE from_device_id=? OR to_device_id=?', (device_id, device_id))
            conn.execute('DELETE FROM device_config_backups WHERE device_id=?', (device_id,))
            audit_chain.append(conn, username, 'DELETE_DEVICE', device_id, int(time.time() * 1000), source_ip, None)
            with state.LOCK:
                state.LIVE.pop(device_id, None)
                state.LAST_REPORT.pop(device_id, None)
            deleted.append(device_id)
        summary = f"{len(deleted)}건 삭제, {len(skipped)}건 건너뜀"
        audit_chain.append(conn, username, 'BULK_DELETE_DEVICES', None, int(time.time() * 1000), source_ip, summary)
        conn.commit()
    finally:
        conn.close()
    for device_id in deleted:
        security_logger.info('user=%s action=%s target=%s ip=%s details=%s',
                              safe_log_value(username), safe_log_value('DELETE_DEVICE'), safe_log_value(device_id),
                              safe_log_value(source_ip), safe_log_value(None))
    security_logger.info('user=%s action=%s target=%s ip=%s details=%s',
                          safe_log_value(username), safe_log_value('BULK_DELETE_DEVICES'), safe_log_value(None),
                          safe_log_value(source_ip), safe_log_value(summary))
    return jsonify({'ok': True, 'deletedCount': len(deleted), 'deletedIds': deleted, 'skippedIds': skipped})


@app.post('/api/devices/bulk-group')
@require_role('OPERATOR')
def api_bulk_set_device_group():
    """네트워크 화면의 그룹 탭에 장비를 끌어 놓거나 "그룹 지정" 버튼으로 여러 장비의 그룹을 한 번에 바꾼다
    (2026-12-24 요청: "30개 네트워크 장비를 하위그룹으로 나누고 싶다"). 장비 수정(api_update_device)에서 그룹만
    바꾸는 것과 같은 권한(OPERATOR)·같은 이름 규칙. 그룹 이름이 비어 있으면 그룹을 뺀다(미지정).
    담당 장비가 정해진 운영자는 require_role()이 이미 막는다(장비 하나를 가리키는 주소가 아니므로).
    일괄 삭제와 같은 이유로 DB 쓰기와 감사 기록을 한 트랜잭션에 모은다(장비마다 따로 쓰면 수집 기록과 잠금 경쟁)."""
    body = request.get_json(silent=True) or {}
    ids = body.get('ids')
    group = body.get('group')
    if not isinstance(ids, list) or not ids or len(ids) > 2000 or not all(isinstance(x, str) for x in ids):
        return jsonify({'error': 'ids 배열이 필요합니다'}), 400
    if group is not None and not isinstance(group, str):
        return jsonify({'error': '그룹 이름 형식이 올바르지 않습니다'}), 400
    group = (group or '').strip()
    if group and (len(group) > 60 or not validation.is_safe_name(group)):
        return jsonify({'error': '그룹 이름에 사용할 수 없는 문자가 포함되어 있습니다 (60자 이하)'}), 400
    from applog import security_logger
    username = _current_username()
    source_ip = request.remote_addr
    elevation = getattr(g, 'elevation', None)
    suffix = f" [임시 {elevation['to_role']} 권한]" if elevation else ''
    now_ms = int(time.time() * 1000)
    moved, unchanged, skipped, logs = [], [], [], []
    conn = storage.get_db()
    try:
        for device_id in dict.fromkeys(ids):
            row = conn.execute('SELECT fields FROM devices WHERE id=?', (device_id,)).fetchone()
            if not row:   # 서버 자신(LOCAL_ID)도 서버 목록에 나오므로 그룹은 정할 수 있다
                skipped.append(device_id)
                continue
            fields = json.loads(row['fields'] or '{}')
            old = (fields.get('group') or '').strip()
            if old == group:
                unchanged.append(device_id)
                continue
            if group:
                fields['group'] = group
            else:
                fields.pop('group', None)
            conn.execute('UPDATE devices SET fields=? WHERE id=?', (json.dumps(fields), device_id))
            details = _diff_str({'group': old or None}, {'group': group or None}, {'group'}) + suffix
            audit_chain.append(conn, username, 'UPDATE_DEVICE', device_id, now_ms, source_ip, details)
            logs.append(('UPDATE_DEVICE', device_id, details))
            moved.append(device_id)
        if moved:
            summary = f"{len(moved)}대 -> {group or '그룹 없음'}" + suffix
            audit_chain.append(conn, username, 'BULK_SET_DEVICE_GROUP', None, now_ms, source_ip, summary)
            logs.append(('BULK_SET_DEVICE_GROUP', None, summary))
        conn.commit()
    finally:
        conn.close()
    # 그룹 임계치가 다를 수 있으니 옮긴 장비는 지속시간 판정을 새로 시작한다(장비 임계치를 바꿀 때와 같은 이유)
    for device_id in moved:
        thresholds.clear_sustain_state(device_id)
    # 장비 등록 > 그룹 관리와 같은 그룹이 되도록, 여기서 처음 쓴 그룹 이름은 정식 그룹(device_groups)으로도 만든다
    # (안 그러면 그룹 관리 목록에 "미관리"로 뜬다). 2026-12-24 요청: "장비 그룹이랑 호환되게 해줘"
    group_created = False
    if group and moved and group not in {x['name'] for x in storage.load_device_groups()}:
        try:
            storage.create_device_group(group, None)
            group_created = True
            audit('CREATE_GROUP', target=group, details='장비 목록 화면에서 장비를 옮기며 만듦')
        except ValueError:
            pass  # 그 사이 다른 곳에서 같은 이름을 만들었으면 그대로 쓴다
    for action, target, details in logs:
        security_logger.info('user=%s action=%s target=%s ip=%s details=%s',
                              safe_log_value(username), safe_log_value(action), safe_log_value(target),
                              safe_log_value(source_ip), safe_log_value(details))
    return jsonify({'ok': True, 'movedCount': len(moved), 'movedIds': moved,
                    'unchangedIds': unchanged, 'skippedIds': skipped, 'group': group, 'groupCreated': group_created})


# ------------------------------------------------------------- 2-1 groups --
@app.get('/api/groups')
@require_role('VIEWER')
def api_list_groups():
    """A group's membership/status isn't DB-static (status comes from
    state.LIVE, same as /api/state), so this is computed here each call
    rather than stored -- the device_groups table only holds the catalog
    (which names exist, their description), not any per-group rollup."""
    with state.LOCK:
        devices = storage.load_devices()
        serialized = [serialize_device(d) for d in devices]
    catalog = {g['name']: g for g in storage.load_device_groups()}
    by_name = defaultdict(list)
    for e in serialized:
        g = e.get('group')
        if g:
            by_name[g].append(e)
    conn = storage.get_db()
    out = []
    for name in sorted(set(catalog) | set(by_name)):
        members = by_name.get(name, [])
        status_counts = {'good': 0, 'warn': 0, 'crit': 0}
        for m in members:
            if m.get('status') in status_counts:
                status_counts[m['status']] += 1
        ids = [m['id'] for m in members]
        if ids:
            ph = ','.join('?' * len(ids))
            open_incidents = conn.execute(
                f"SELECT COUNT(*) c FROM incidents WHERE device_id IN ({ph}) AND status IN ('open','ack')", ids).fetchone()['c']
            total_incidents = conn.execute(
                f"SELECT COUNT(*) c FROM incidents WHERE device_id IN ({ph})", ids).fetchone()['c']
        else:
            open_incidents = total_incidents = 0
        meta = catalog.get(name)
        out.append({
            'name': name, 'description': meta['description'] if meta else None,
            'managed': name in catalog, 'deviceCount': len(members),
            'statusCounts': status_counts, 'openIncidents': open_incidents, 'totalIncidents': total_incidents,
            'thresholds': meta['thresholds'] if meta else None,
        })
    conn.close()
    return jsonify({'groups': out, 'netGroupOrder': storage.get_net_group_order()})


@app.put('/api/net-group-order')
@require_role('OPERATOR')
def api_set_net_group_order():
    """네트워크 화면 그룹 탭 순서 저장(탭을 끌어서 바꿈). 이름 목록만 받는다 -- 그룹 자체는 바꾸지 않는다."""
    body = request.get_json(force=True, silent=True) or {}
    order = body.get('order')
    if not isinstance(order, list) or len(order) > storage.NET_GROUP_ORDER_MAX:
        return jsonify({'error': f'order는 그룹 이름 목록이어야 합니다 ({storage.NET_GROUP_ORDER_MAX}개 이하)'}), 400
    clean = []
    for x in order:
        name = x.strip() if isinstance(x, str) else ''
        if not name or len(name) > 60 or not validation.is_safe_name(name):
            return jsonify({'error': '그룹 이름에 사용할 수 없는 문자가 포함되어 있습니다'}), 400
        if name not in clean:
            clean.append(name)
    storage.set_net_group_order(clean)
    audit('REORDER_NET_GROUPS', target='네트워크 그룹 순서', details=' > '.join(clean[:30]) + (' ...' if len(clean) > 30 else ''))
    return jsonify({'ok': True, 'order': clean})


@app.post('/api/groups')
@require_role('OPERATOR')
def api_create_group():
    body = request.get_json(force=True)
    name = (body.get('name') or '').strip()
    description = (body.get('description') or '').strip() or None
    if not name or len(name) > 60:
        return jsonify({'error': '그룹 이름을 입력해주세요 (60자 이하)'}), 400
    if not validation.is_safe_name(name):
        return jsonify({'error': '그룹 이름에 사용할 수 없는 문자가 포함되어 있습니다'}), 400
    try:
        storage.create_device_group(name, description)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    audit('CREATE_GROUP', target=name)
    return jsonify({'ok': True})


@app.put('/api/groups/<string:name>')
@require_role('OPERATOR')
def api_update_group(name):
    body = request.get_json(force=True)
    new_name = (body.get('name') or '').strip() or None
    description = body.get('description')
    if new_name and new_name != name:
        if len(new_name) > 60 or not validation.is_safe_name(new_name):
            return jsonify({'error': '그룹 이름에 사용할 수 없는 문자가 포함되어 있습니다 (60자 이하)'}), 400
        try:
            moved = storage.rename_device_group(name, new_name)
            access.rename_group(name, new_name)
        except ValueError as e:
            return jsonify({'error': str(e)}), 400
        if description is not None:
            storage.update_device_group_description(new_name, description.strip() or None)
        order = storage.get_net_group_order()
        if name in order:   # 네트워크 탭 순서도 새 이름으로 (자리 그대로)
            storage.set_net_group_order([new_name if x == name else x for x in order])
        audit('UPDATE_GROUP', target=name, details=f'renamed to {new_name} ({moved}대 장비 함께 변경)')
        return jsonify({'ok': True, 'devicesRenamed': moved})
    if description is not None:
        storage.update_device_group_description(name, description.strip() or None)
    audit('UPDATE_GROUP', target=name, details='description updated')
    return jsonify({'ok': True, 'devicesRenamed': 0})


@app.delete('/api/groups/<string:name>')
@require_role('OPERATOR')
def api_delete_group(name):
    count = storage.count_devices_in_group(name)
    if count > 0:
        return jsonify({'error': f'이 그룹에 {count}대의 장비가 속해 있어 삭제할 수 없습니다. 먼저 장비들의 그룹을 변경해주세요.'}), 400
    storage.delete_device_group(name)
    access.rename_group(name, None)
    audit('DELETE_GROUP', target=name)
    return jsonify({'ok': True})


# ---------------------------------------------------------- 2-2 thresholds --
@app.get('/api/thresholds/global')
@require_role('VIEWER')
def api_get_global_thresholds():
    return jsonify(thresholds.get_global_thresholds())


@app.put('/api/thresholds/global')
@require_role('OPERATOR')
def api_set_global_thresholds():
    body = request.get_json(force=True)
    try:
        cleaned = validation.validate_thresholds(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    old = thresholds.get_global_thresholds()
    thresholds.set_global_thresholds(cleaned)
    storage.record_threshold_change('global', 'global', _current_username(), old, thresholds.get_global_thresholds())
    # Global default changes every device that has no device/group override
    # for a given field, so there's no single device_id to target -- reset
    # every device's sustain window the same way api_update_device does for
    # one device, so the new default takes effect on the next poll instead
    # of continuing to count under the old one.
    for d in storage.load_devices():
        thresholds.clear_sustain_state(d['id'])
    audit('UPDATE_GLOBAL_THRESHOLDS')
    return jsonify({'ok': True})


@app.put('/api/groups/<string:name>/thresholds')
@require_role('OPERATOR')
def api_set_group_thresholds(name):
    group = storage.get_device_group(name)
    if not group:
        return jsonify({'error': '그룹을 찾을 수 없습니다'}), 404
    body = request.get_json(force=True)
    try:
        cleaned = validation.validate_thresholds(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    old = group.get('thresholds')
    storage.set_device_group_thresholds(name, cleaned or None)
    storage.record_threshold_change('group', name, _current_username(), old, cleaned or None)
    for d in storage.load_devices():
        if (d.get('fields') or {}).get('group') == name:
            thresholds.clear_sustain_state(d['id'])
    audit('UPDATE_GROUP_THRESHOLDS', target=name)
    return jsonify({'ok': True})


@app.get('/api/thresholds/history')
@require_role('VIEWER')
def api_threshold_history():
    scope = request.args.get('scope') or None
    scope_id = request.args.get('scopeId') or None
    limit = validation.clamp_int(request.args.get('limit'), 1, 200, 50)
    return jsonify({'history': storage.load_threshold_history(scope, scope_id, limit)})


# ---------------------------------------------------------- 2-3 maintenance windows --
@app.get('/api/maintenance/windows')
@require_role('VIEWER')
def api_list_maintenance_windows():
    now_dt = datetime.now()
    out = []
    for w in storage.load_maintenance_windows():
        target_ids = maintenance.resolve_target_device_ids(w)
        is_active, _, _ = maintenance.window_occurrence_bounds(w, now_dt) if w.get('enabled') else (False, None, None)
        out.append({**w, 'targetDeviceCount': len(target_ids), 'activeNow': is_active})
    return jsonify({'windows': out})


@app.post('/api/maintenance/windows')
@require_role('OPERATOR')
def api_create_maintenance_window():
    body = request.get_json(force=True)
    try:
        cleaned = validation.validate_maintenance_window(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    if cleaned['scope'] == 'device':
        if not storage.load_device(cleaned['scope_id']):
            return jsonify({'error': '대상 장비를 찾을 수 없습니다'}), 404
    else:
        if not storage.get_device_group(cleaned['scope_id']):
            return jsonify({'error': '대상 그룹을 찾을 수 없습니다'}), 404
    window_id = storage.create_maintenance_window(
        cleaned['scope'], cleaned['scope_id'], cleaned['kind'], cleaned['start_at'], cleaned['end_at'],
        cleaned['weekday'], cleaned['start_time'], cleaned['end_time'], cleaned['reason'], _current_username())
    audit('CREATE_MAINTENANCE_WINDOW', target=str(window_id), details=f"{cleaned['scope']}:{cleaned['scope_id']}")
    return jsonify({'ok': True, 'id': window_id})


@app.put('/api/maintenance/windows/<int:window_id>/enabled')
@require_role('OPERATOR')
def api_set_maintenance_window_enabled(window_id):
    window = storage.get_maintenance_window(window_id)
    if not window:
        return jsonify({'error': 'not found'}), 404
    body = request.get_json(force=True)
    enabled = bool(body.get('enabled'))
    storage.set_maintenance_window_enabled(window_id, enabled)
    if not enabled:
        # A disabled window must let go of any device it currently has in
        # maintenance -- otherwise that device would be stuck "점검 중"
        # forever, since tick() only ever looks at *enabled* windows to
        # decide when to turn a device back off.
        for d in storage.devices_owned_by_window(window_id):
            storage.set_maintenance(d['id'], False, window_id=None, started_by='scheduler')
    audit('SET_MAINTENANCE_WINDOW_ENABLED', target=str(window_id), details=f"enabled={enabled}")
    return jsonify({'ok': True})


@app.delete('/api/maintenance/windows/<int:window_id>')
@require_role('OPERATOR')
def api_delete_maintenance_window(window_id):
    for d in storage.devices_owned_by_window(window_id):
        storage.set_maintenance(d['id'], False, window_id=None, started_by='scheduler')
    storage.delete_maintenance_window(window_id)
    audit('DELETE_MAINTENANCE_WINDOW', target=str(window_id))
    return jsonify({'ok': True})


# --------------------------------------------- 소프트웨어 라이선스 자산관리 --
def _license_matched_devices(license_name):
    """license_name is matched case-insensitively as a substring against
    each agent device's live installedPrograms[].name (not persisted to the
    DB -- same live-only data agent_collector.record_report stores into
    state.LIVE, so this is recomputed on every call rather than cached)."""
    needle = license_name.strip().lower()
    matched = []
    for d in storage.load_devices():
        if d.get('mode') != 'agent':
            continue
        entity = state.LIVE.get(d['id'], {})
        programs = entity.get('installedPrograms') or []
        if any(needle in (p.get('name') or '').lower() for p in programs):
            matched.append({'id': d['id'], 'name': d['name']})
    return matched


_LICENSE_EXPIRING_SOON_MS = 30 * 24 * 3600 * 1000  # 30 days


@app.get('/api/licenses')
@require_role('VIEWER')
def api_list_licenses():
    now_ms = int(time.time() * 1000)
    out = []
    for lic in storage.load_licenses():
        matched = _license_matched_devices(lic['name'])
        expires_at = lic.get('expires_at')
        out.append({
            **lic,
            'inUse': len(matched),
            'matchedDevices': matched,
            'expired': bool(expires_at) and expires_at < now_ms,
            'expiringSoon': bool(expires_at) and now_ms <= expires_at <= now_ms + _LICENSE_EXPIRING_SOON_MS,
        })
    return jsonify({'licenses': out})


@app.post('/api/licenses')
@require_role('OPERATOR')
def api_create_license():
    body = request.get_json(force=True)
    try:
        cleaned = validation.validate_license(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    license_id = storage.create_license(
        cleaned['name'], cleaned['quantity'], cleaned['vendor'], cleaned['expires_at'], cleaned['note'],
        _current_username())
    audit('CREATE_LICENSE', target=str(license_id), details=cleaned['name'])
    return jsonify({'ok': True, 'id': license_id})


@app.put('/api/licenses/<int:license_id>')
@require_role('OPERATOR')
def api_update_license(license_id):
    if not storage.get_license(license_id):
        return jsonify({'error': 'not found'}), 404
    body = request.get_json(force=True)
    try:
        cleaned = validation.validate_license(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    storage.update_license(
        license_id, cleaned['name'], cleaned['quantity'], cleaned['vendor'], cleaned['expires_at'], cleaned['note'])
    audit('UPDATE_LICENSE', target=str(license_id), details=cleaned['name'])
    return jsonify({'ok': True})


@app.delete('/api/licenses/<int:license_id>')
@require_role('OPERATOR')
def api_delete_license(license_id):
    if not storage.get_license(license_id):
        return jsonify({'error': 'not found'}), 404
    storage.delete_license(license_id)
    audit('DELETE_LICENSE', target=str(license_id))
    return jsonify({'ok': True})


@app.get('/api/maintenance/log')
@require_role('VIEWER')
def api_maintenance_log():
    device_id = request.args.get('deviceId') or None
    limit = validation.clamp_int(request.args.get('limit'), 1, 200, 50)
    log = storage.load_maintenance_log(device_id, limit)
    device_names = {d['id']: d['name'] for d in storage.load_devices()}
    for row in log:
        row['deviceName'] = device_names.get(row['device_id'], row['device_id'])
    return jsonify({'log': log})


# ----------------------------------------------------------- 2-5 알림 에스컬레이션 --
@app.get('/api/escalation/settings')
@require_role('OPERATOR')
def api_get_escalation_settings():
    return jsonify(storage.get_escalation_settings_public())


@app.put('/api/escalation/settings')
@require_role('OPERATOR')
def api_set_escalation_settings():
    body = request.get_json(force=True)
    if body.get('minSeverity') not in (None, 'warn', 'crit'):
        return jsonify({'error': 'minSeverity는 warn 또는 crit이어야 합니다'}), 400
    storage.set_escalation_settings(bool(body.get('enabled', False)), body.get('minSeverity') or 'crit')
    audit('SET_ESCALATION_SETTINGS', details=f"enabled={bool(body.get('enabled', False))}")
    return jsonify({'ok': True})


@app.get('/api/escalation/tiers')
@require_role('VIEWER')
def api_list_escalation_tiers():
    return jsonify({'tiers': storage.load_escalation_tiers()})


@app.post('/api/escalation/tiers')
@require_role('OPERATOR')
def api_create_escalation_tier():
    body = request.get_json(force=True)
    try:
        name, email, timeout_minutes = validation.validate_escalation_tier(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    tier_id = storage.create_escalation_tier(name, email, timeout_minutes)
    audit('CREATE_ESCALATION_TIER', target=str(tier_id), details=f"{name} <{email}>")
    return jsonify({'ok': True, 'id': tier_id})


@app.put('/api/escalation/tiers/<int:tier_id>')
@require_role('OPERATOR')
def api_update_escalation_tier(tier_id):
    body = request.get_json(force=True)
    try:
        name, email, timeout_minutes = validation.validate_escalation_tier(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    if not storage.update_escalation_tier(tier_id, name, email, timeout_minutes, bool(body.get('enabled', True))):
        return jsonify({'error': 'not found'}), 404
    audit('UPDATE_ESCALATION_TIER', target=str(tier_id), details=f"{name} <{email}>")
    return jsonify({'ok': True})


@app.delete('/api/escalation/tiers/<int:tier_id>')
@require_role('OPERATOR')
def api_delete_escalation_tier(tier_id):
    storage.delete_escalation_tier(tier_id)
    audit('DELETE_ESCALATION_TIER', target=str(tier_id))
    return jsonify({'ok': True})


@app.get('/api/escalation/log')
@require_role('VIEWER')
def api_escalation_log():
    incident_id = request.args.get('incidentId')
    incident_id = int(incident_id) if incident_id else None
    limit = validation.clamp_int(request.args.get('limit'), 1, 200, 50)
    return jsonify({'log': storage.load_escalation_log(incident_id, limit)})


# ------------------------------------------------- 3-1 가동률/SLA 리포트 --
_SLA_MAX_RANGE_MS = 370 * 86400 * 1000  # a little over a year -- generous, but not "compute since epoch"


def _sla_range_params():
    """start/end are explicit epoch-ms query params (no implicit "since
    forever" default -- the ticket itself calls out that the measurement
    period must be stated), defaulting to the last 30 days when omitted.
    granularity is optional; its absence means "one number for the whole
    range" rather than a bucketed series."""
    now_ms = int(time.time() * 1000)
    end_ms = validation.clamp_int(request.args.get('end'), 0, now_ms + _SLA_MAX_RANGE_MS, now_ms)
    start_ms = validation.clamp_int(request.args.get('start'), 0, end_ms, end_ms - 30 * 86400 * 1000)
    if end_ms - start_ms > _SLA_MAX_RANGE_MS:
        start_ms = end_ms - _SLA_MAX_RANGE_MS
    granularity = request.args.get('granularity') or None
    if granularity not in (None, 'day', 'week', 'month'):
        granularity = None
    return start_ms, end_ms, granularity


@app.get('/api/sla/settings')
@require_role('VIEWER')
def api_get_sla_settings():
    return jsonify(storage.get_sla_settings_public())


@app.put('/api/sla/settings')
@require_role('OPERATOR')
def api_set_sla_settings():
    body = request.get_json(force=True)
    severities = body.get('downtimeSeverities')
    if not isinstance(severities, list) or not severities or any(s not in ('warn', 'crit') for s in severities):
        return jsonify({'error': 'downtimeSeverities는 warn/crit로만 구성된 목록이어야 합니다'}), 400
    storage.set_sla_settings(severities)
    audit('SET_SLA_SETTINGS', details=','.join(severities))
    return jsonify({'ok': True})


@app.get('/api/sla/device/<device_id>')
@require_role('VIEWER')
def api_sla_device(device_id):
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    start_ms, end_ms, granularity = _sla_range_params()
    report = sla.device_uptime_report(device_row, start_ms, end_ms)
    if granularity:
        report['buckets'] = sla.bucketed_device_report(device_row, start_ms, end_ms, granularity)
    return jsonify(report)


@app.get('/api/sla/group/<string:name>')
@require_role('VIEWER')
def api_sla_group(name):
    members = storage.devices_in_group(name)
    if not members:
        return jsonify({'error': '해당 그룹에 속한 장비가 없습니다'}), 404
    start_ms, end_ms, granularity = _sla_range_params()
    report = sla.group_uptime_report(name, members, start_ms, end_ms)
    if granularity:
        report['buckets'] = [
            sla.group_uptime_report(name, members, b_start, b_end)
            for b_start, b_end in sla._bucket_bounds(start_ms, end_ms, granularity)
            if max(b_start, start_ms) < min(b_end, end_ms)
        ]
    return jsonify(report)


@app.get('/api/sla/overview')
@require_role('VIEWER')
def api_sla_overview():
    """One summary row per device, for the 가동률 리포트 화면's default
    landing table -- the per-device/per-group detail endpoints above are
    for drilling into one target with bucketed history."""
    start_ms, end_ms, _ = _sla_range_params()
    devices = storage.load_devices()
    rows = [sla.device_uptime_report(d, start_ms, end_ms) for d in devices]
    groups = sorted({(d.get('fields') or {}).get('group') for d in devices} - {None})
    # Named group_name, not g -- g is also the Flask request-context object
    # imported at the top of this file (used by the Bearer-token auth path
    # to stash g.api_token_row); shadowing it here would be harmless today
    # (nothing in this loop body touches flask.g) but a landmine for the
    # next edit that does.
    group_rows = [sla.group_uptime_report(group_name, storage.devices_in_group(group_name), start_ms, end_ms) for group_name in groups]
    return jsonify({'periodStart': start_ms, 'periodEnd': end_ms, 'devices': rows, 'groups': group_rows})


# ------------------------------------------------------- 3-2 보고서 내보내기 --
@app.get('/api/reports/export')
@require_role('VIEWER')
def api_export_report():
    report_type = request.args.get('type')
    fmt = request.args.get('format')
    if report_type not in ('incident', 'resource', 'network'):
        return jsonify({'error': 'type은 incident, resource, network 중 하나여야 합니다'}), 400
    if fmt not in ('pdf', 'excel'):
        return jsonify({'error': 'format은 pdf 또는 excel이어야 합니다'}), 400
    start_ms, end_ms, _ = _sla_range_params()
    device_id = (request.args.get('deviceId') or '').strip() or None
    group = (request.args.get('group') or '').strip() or None
    if device_id and not storage.load_device(device_id):
        return jsonify({'error': 'device not found'}), 404
    try:
        data, filename, mimetype = reports.build_report(report_type, fmt, start_ms, end_ms, device_id, group)
    except Exception as e:
        app_logger.exception('report export failed')
        return jsonify({'error': f'보고서 생성에 실패했습니다: {e}'}), 500
    audit('EXPORT_REPORT', details=f'{report_type}/{fmt}')
    import io
    return send_file(io.BytesIO(data), mimetype=mimetype, as_attachment=True, download_name=filename)


# ------------------------------------------------------- 3-3 정기 보고서 발송 --
def _validate_report_schedule_body(body):
    name = (body.get('name') or '').strip()
    if not name or len(name) > 100:
        raise ValueError('보고서 이름을 입력해주세요 (100자 이하)')
    frequency = body.get('frequency')
    if frequency not in ('weekly', 'monthly'):
        raise ValueError('발송 주기는 weekly 또는 monthly여야 합니다')
    report_type = body.get('reportType')
    if report_type not in ('incident', 'resource', 'network'):
        raise ValueError('보고서 종류가 올바르지 않습니다')
    fmt = body.get('format')
    if fmt not in ('pdf', 'excel'):
        raise ValueError('형식은 pdf 또는 excel이어야 합니다')
    recipients = body.get('recipients')
    if not isinstance(recipients, list) or not recipients:
        raise ValueError('발송 대상 이메일을 1개 이상 입력해주세요')
    recipients = [r.strip() for r in recipients if r.strip()]
    if not recipients or any(not validation.is_valid_email(r) for r in recipients):
        raise ValueError('발송 대상 이메일 형식이 올바르지 않습니다')
    device_id = (body.get('deviceId') or '').strip() or None
    group_name = (body.get('group') or '').strip() or None
    if device_id and not storage.load_device(device_id):
        raise ValueError('대상 장비를 찾을 수 없습니다')
    return name, frequency, report_type, fmt, device_id, group_name, recipients


@app.get('/api/reports/schedules')
@require_role('VIEWER')
def api_list_report_schedules():
    return jsonify({'schedules': storage.load_report_schedules()})


@app.post('/api/reports/schedules')
@require_role('OPERATOR')
def api_create_report_schedule():
    body = request.get_json(force=True)
    try:
        name, frequency, report_type, fmt, device_id, group_name, recipients = _validate_report_schedule_body(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    schedule_id = storage.create_report_schedule(name, frequency, report_type, fmt, device_id, group_name, recipients, _current_username())
    audit('CREATE_REPORT_SCHEDULE', target=str(schedule_id), details=f"{name} ({frequency}/{report_type})")
    return jsonify({'ok': True, 'id': schedule_id})


@app.put('/api/reports/schedules/<int:schedule_id>/enabled')
@require_role('OPERATOR')
def api_set_report_schedule_enabled(schedule_id):
    if not storage.get_report_schedule(schedule_id):
        return jsonify({'error': 'not found'}), 404
    body = request.get_json(force=True)
    storage.set_report_schedule_enabled(schedule_id, bool(body.get('enabled')))
    audit('SET_REPORT_SCHEDULE_ENABLED', target=str(schedule_id), details=f"enabled={bool(body.get('enabled'))}")
    return jsonify({'ok': True})


@app.delete('/api/reports/schedules/<int:schedule_id>')
@require_role('OPERATOR')
def api_delete_report_schedule(schedule_id):
    storage.delete_report_schedule(schedule_id)
    audit('DELETE_REPORT_SCHEDULE', target=str(schedule_id))
    return jsonify({'ok': True})


@app.post('/api/reports/schedules/<int:schedule_id>/test')
@require_role('OPERATOR')
def api_test_report_schedule(schedule_id):
    """지금 바로 1회 발송 -- run_due_schedules의 재시도 루프는 타지 않는
    단발성 시도(바로 성공/실패를 알고 싶은 수동 테스트 버튼의 목적에 맞게),
    다만 결과는 동일하게 발송 이력에 기록된다."""
    sched = storage.get_report_schedule(schedule_id)
    if not sched:
        return jsonify({'error': 'not found'}), 404
    now_ms = int(time.time() * 1000)
    smtp_cfg = storage.get_smtp_config()
    if not smtp_cfg:
        # Log this the same way run_due_schedules() logs its own "no SMTP"
        # case -- a delivery attempt that failed before it could even try
        # sending is still a delivery attempt an operator needs to see in
        # the history, not a toast that evaporates the moment this response
        # is dismissed.
        err_msg = 'SMTP 채널이 설정되어 있지 않거나 비활성화 상태입니다'
        storage.record_report_delivery(schedule_id, now_ms, 'failed', err_msg, 0)
        storage.update_report_schedule_last_run(schedule_id, now_ms, 'failed')
        return jsonify({'error': err_msg}), 400
    try:
        ok, err = report_delivery.send_schedule_now(sched, smtp_cfg)
    except Exception as e:
        ok, err = False, f"{type(e).__name__}: {e}"
    storage.record_report_delivery(schedule_id, now_ms, 'success' if ok else 'failed', None if ok else err, 1)
    storage.update_report_schedule_last_run(schedule_id, now_ms, 'success' if ok else 'failed')
    audit('TEST_REPORT_SCHEDULE', target=str(schedule_id), details='ok' if ok else f'failed: {err}')
    if not ok:
        return jsonify({'error': f'발송에 실패했습니다: {err}'}), 502
    return jsonify({'ok': True})


@app.get('/api/reports/delivery-log')
@require_role('VIEWER')
def api_report_delivery_log():
    schedule_id = request.args.get('scheduleId')
    schedule_id = int(schedule_id) if schedule_id else None
    limit = validation.clamp_int(request.args.get('limit'), 1, 200, 50)
    log = storage.load_report_delivery_log(schedule_id, limit)
    schedule_names = {s['id']: s['name'] for s in storage.load_report_schedules()}
    for row in log:
        row['scheduleName'] = schedule_names.get(row['schedule_id'], f"#{row['schedule_id']}")
    return jsonify({'log': log})


# -------------------------------------------- 3-4 외부 공개 상태 페이지 (관리) --
# 아래 /api/public-status/* 는 전부 OPERATOR+ 인증이 필요한 "관리" 라우트다
# (어떤 장비를 공개할지, 공지를 작성/해제하는 행위는 그 자체로 내부 정보를
# 다루는 민감한 작업이므로). 실제 외부에서 호출되는 공개 라우트는 이 섹션
# 아래의 /api/public/* 이며, 그쪽은 의도적으로 require_role이 전혀 없다 --
# collector/public_status.py 모듈 docstring에 "공개 정보와 내부 정보 분리"
# 정책 전체가 적혀 있다.
@app.get('/api/public-status/services')
@require_role('OPERATOR')
def api_list_public_services():
    services = storage.load_public_services()
    device_names = {d['id']: d['name'] for d in storage.load_devices()}
    for s in services:
        s['deviceName'] = device_names.get(s['device_id'], '(삭제된 장비)')
    return jsonify({'services': services})


@app.post('/api/public-status/services')
@require_role('OPERATOR')
def api_create_public_service():
    body = request.get_json(force=True)
    label = (body.get('label') or '').strip()
    device_id = (body.get('deviceId') or '').strip()
    description = (body.get('description') or '').strip() or None
    if not label or len(label) > 80:
        return jsonify({'error': '공개 표시 이름을 입력해주세요 (80자 이하, 장비명이 아닌 서비스명을 권장합니다)'}), 400
    if not storage.load_device(device_id):
        return jsonify({'error': '대상 장비를 찾을 수 없습니다'}), 404
    if description and len(description) > 300:
        return jsonify({'error': '설명은 300자 이하여야 합니다'}), 400
    service_id = storage.create_public_service(label, device_id, description)
    audit('CREATE_PUBLIC_SERVICE', target=str(service_id), details=label)
    return jsonify({'ok': True, 'id': service_id})


@app.put('/api/public-status/services/<int:service_id>')
@require_role('OPERATOR')
def api_update_public_service(service_id):
    if not storage.get_public_service(service_id):
        return jsonify({'error': 'not found'}), 404
    body = request.get_json(force=True)
    label = body.get('label')
    if label is not None:
        label = label.strip()
        if not label or len(label) > 80:
            return jsonify({'error': '공개 표시 이름을 입력해주세요 (80자 이하)'}), 400
    description = body.get('description')
    if description is not None:
        description = description.strip() or None
        if description and len(description) > 300:
            return jsonify({'error': '설명은 300자 이하여야 합니다'}), 400
    enabled = body.get('enabled')
    display_order = body.get('displayOrder')
    storage.update_public_service(service_id, label=label, description=description, enabled=enabled, display_order=display_order)
    audit('UPDATE_PUBLIC_SERVICE', target=str(service_id),
          details=f"enabled={enabled}" if enabled is not None else None)
    return jsonify({'ok': True})


@app.delete('/api/public-status/services/<int:service_id>')
@require_role('OPERATOR')
def api_delete_public_service(service_id):
    storage.delete_public_service(service_id)
    audit('DELETE_PUBLIC_SERVICE', target=str(service_id))
    return jsonify({'ok': True})


_PUBLIC_ANNOUNCEMENT_STATUSES = ('investigating', 'identified', 'monitoring', 'resolved')


@app.get('/api/public-status/announcements')
@require_role('OPERATOR')
def api_list_public_announcements():
    limit = validation.clamp_int(request.args.get('limit'), 1, 200, 50)
    return jsonify({'announcements': storage.load_public_announcements(limit=limit)})


@app.post('/api/public-status/announcements')
@require_role('OPERATOR')
def api_create_public_announcement():
    body = request.get_json(force=True)
    title = (body.get('title') or '').strip()
    bodytext = (body.get('body') or '').strip() or None
    status = body.get('status') or 'investigating'
    service_id = body.get('serviceId')
    if not title or len(title) > 150:
        return jsonify({'error': '공지 제목을 입력해주세요 (150자 이하)'}), 400
    if status not in _PUBLIC_ANNOUNCEMENT_STATUSES:
        return jsonify({'error': 'status가 올바르지 않습니다'}), 400
    if service_id is not None and not storage.get_public_service(service_id):
        return jsonify({'error': '대상 서비스를 찾을 수 없습니다'}), 404
    ann_id = storage.create_public_announcement(service_id, title, bodytext, status, _current_username())
    audit('CREATE_PUBLIC_ANNOUNCEMENT', target=str(ann_id), details=title)
    return jsonify({'ok': True, 'id': ann_id})


@app.put('/api/public-status/announcements/<int:ann_id>')
@require_role('OPERATOR')
def api_update_public_announcement(ann_id):
    body = request.get_json(force=True)
    status = body.get('status')
    if status is not None and status not in _PUBLIC_ANNOUNCEMENT_STATUSES:
        return jsonify({'error': 'status가 올바르지 않습니다'}), 400
    bodytext = body.get('body')
    if not storage.update_public_announcement(ann_id, body=bodytext, status=status):
        return jsonify({'error': 'not found'}), 404
    audit('UPDATE_PUBLIC_ANNOUNCEMENT', target=str(ann_id), details=f"status={status}" if status else None)
    return jsonify({'ok': True})


@app.delete('/api/public-status/announcements/<int:ann_id>')
@require_role('OPERATOR')
def api_delete_public_announcement(ann_id):
    storage.delete_public_announcement(ann_id)
    audit('DELETE_PUBLIC_ANNOUNCEMENT', target=str(ann_id))
    return jsonify({'ok': True})


# -------------------------------------------- 3-4 외부 공개 상태 페이지 (공개) --
# 의도적으로 require_role이 없다 -- 이 두 라우트와 /status 페이지 라우트는
# session을 전혀 읽지 않고, 항상 동일한 (누구나 볼 수 있는) 데이터만
# 반환한다. collector/public_status.py가 실제 필드 단위 분리를 담당한다.
@app.get('/api/public/status')
def api_public_status():
    if _public_rate_limited(request.remote_addr):
        return jsonify({'error': 'rate_limited'}), 429
    return jsonify({'services': public_status.public_services_view()})


@app.get('/api/public/announcements')
def api_public_announcements():
    if _public_rate_limited(request.remote_addr):
        return jsonify({'error': 'rate_limited'}), 429
    return jsonify({'announcements': public_status.public_announcements_view()})


@app.get('/status')
def public_status_page():
    resp = send_from_directory(BASE_DIR, 'status.html')
    resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    return resp


# ---------------------------------------- 로그인 없는 에이전트 설치 페이지 --
# 위 _recent_agent_tokens 주석 참고 -- 등록/재발급 직후 짧은 시간 동안만,
# 로그인 없이 "지금 설치 대기 중인 장비" 목록을 보여주고 각 장비의
# 다운로드 버튼으로 바로 연결한다. /api/public/*와 같은 레이트리밋을
# 그대로 적용.
@app.get('/api/install/pending')
def api_install_pending():
    if _public_rate_limited(request.remote_addr):
        return jsonify({'error': 'rate_limited'}), 429
    return jsonify({'devices': _list_pending_agent_installs()})


@app.get('/install')
def install_page():
    resp = send_from_directory(BASE_DIR, 'install.html')
    resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    return resp


AGENT_REPORT_MAX_CLOCK_SKEW_MS = 5 * 60 * 1000  # 5분


def _with_tls(resp, key, version, agent_state):
    """보고 응답에 암호화 통신 정보를 붙인다(1.9.0 이상, 바뀐 것이 있을 때만). 실패해도 보고는 정상 처리."""
    try:
        t = agent_tls.on_report(key, request.is_secure, version, agent_state)
        if t:
            resp['tls'] = t
    except Exception as e:
        app_logger.warning('에이전트 통신 방식 기록 실패 (%s): %s', key, e)
    return resp


# 암호화되지 않은 통신을 거부할 때도 열어 두는 주소: 새 PC가 설치 파일을 처음 받는 곳(그 PC는 아직
# 이 서버의 인증서를 모른다)과 로그인 없이 보는 상태 페이지.
_PLAIN_HTTP_OPEN = ('/download/', '/install', '/api/install/pending', '/api/agent/info', '/status', '/api/public/', '/assets/',
                    '/api/system/health-public')


@app.before_request
def _loadstats_start():
    g._load_t0 = time.perf_counter()


@app.after_request
def _loadstats_end(resp):
    # 1분마다 app.log에 남기는 부하 기록용(collector/loadstats.py) -- 느린 웹 요청 찾기
    t0 = g.get('_load_t0')
    if t0 is not None:
        loadstats.record_request(request.path, time.perf_counter() - t0)
    return resp


@app.before_request
def _refuse_plain_http():
    """보안 화면에서 "암호화되지 않은 통신 거부"를 켰을 때: 다른 PC에서 http(5057)로 직접 온 요청을 막는다.
    서버 PC 자신(상태 확인, 트레이, 패치 헬스체크)은 예외."""
    if request.is_secure or validation.is_loopback(request.remote_addr) or not agent_tls.require_tls():
        return None
    if request.path.startswith(_PLAIN_HTTP_OPEN):
        return None
    if request.path == '/':
        return redirect(f'https://{storage.get_lan_ip()}:{agent_tls.HTTPS_PORT}/')
    i, _ = agent_tls.info()
    return jsonify({'error': 'tls_required', 'tls': {'url': i['url'], 'ca': i['ca'], 'only': True} if i else None}), 403


@app.post('/api/agent/report')
def api_agent_report():
    body = request.get_json(force=True)
    token = body.get('token') or ''
    device_row = storage.find_device_by_token(token)
    if not device_row:
        return jsonify({'error': 'unknown token'}), 404
    # 신규(2026-10-17, "재전송 방지"): 1.3.1+ 에이전트는 이 보고를 만든
    # 시각(ts)을 같이 보낸다 -- 가로챈 토큰+페이로드를 나중에 그대로 다시
    # 보내는 재전송 공격을, 서버 시계 대비 너무 오래되거나 너무 미래인
    # 요청을 거부하는 식으로 막는다. 구버전 에이전트(ts 필드 없음)는 이
    # 검사를 그냥 건너뛰어 하위 호환 유지 -- 강제 업그레이드 없이 점진적
    # 적용. 정상적인 시계 오차(NTP 미동기화 등)도 고려해 5분으로 넉넉하게.
    # 2026-12-10: 5분 넘게 틀려도 "마지막으로 받은 보고보다 새 시각"이면 받는다 --
    # 몇 달 꺼져 있다 켜진 PC는 시계가 틀어져 있어 전부 거부되던 문제
    # (collector/report_clock.py 설명 참고). 재전송은 여전히 거부.
    try:
        ok, skew = report_clock.check('dev:' + device_row['id'], body.get('ts'))
    except (TypeError, ValueError):
        return jsonify({'error': 'bad ts'}), 400
    if not ok:
        storage.write_audit(None, 'AGENT_REPORT_STALE_REJECTED', target=device_row['id'],
                             details=f'skew={skew}ms', source_ip=request.remote_addr)
        return jsonify({'error': 'stale_report', 'serverTime': int(time.time() * 1000)}), 400
    with state.LOCK:
        entity = state.ensure_entity(device_row)
    # Bug fix: record_report acquires state.LOCK itself now (the code review
    # pass's finding #5 fix) to protect only its actual entity mutation, not
    # the slow bits around it -- calling it while *this* call site still held
    # the same lock around it deadlocked every single agent report (the lock
    # isn't reentrant, so the thread blocked on itself forever). This is
    # exactly scheduler.py's own _run_job pattern: hold the lock only for
    # ensure_entity, release it, then call into the collector unlocked.
    # request.remote_addr (not any client-supplied field) so a device can't
    # misreport its own address -- the real TCP peer, correctly resolved
    # through Caddy too via _TrustedProxyFix above.
    agent_collector.record_report(entity, device_row, body, request.remote_addr)
    metrics.record_entity_metrics(device_row['id'], entity)
    return jsonify(_with_tls({'ok': True}, 'dev:' + device_row['id'], body.get('version'), body.get('tls')))


@app.post('/api/incidents/<int:incident_id>/ack')
@require_role('OPERATOR')
def api_ack_incident(incident_id):
    body = request.get_json(silent=True) or {}
    acknowledged_by = (body.get('by') or '').strip() or _current_username()
    storage.ack_incident(incident_id, acknowledged_by)
    audit('ACK_INCIDENT', target=str(incident_id))
    return jsonify({'ok': True})


@app.put('/api/devices/<device_id>/maintenance')
@require_role('OPERATOR')
def api_set_maintenance(device_id):
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    body = request.get_json(force=True)
    enabled = bool(body.get('enabled'))
    start = body.get('start')
    end = body.get('end')
    reason = (body.get('reason') or '').strip() or None
    storage.set_maintenance(device_id, enabled, start, end, reason, started_by=_current_username())
    audit('SET_MAINTENANCE', target=device_id, details=f"enabled={enabled}")
    return jsonify({'ok': True})


# 사용자 요청: "등록된 장비에 접속 및 설정한 이력을 볼 수 있게 해달라" --
# 처음엔 장비 상세창에 카드로 넣었다가, "상세창에 하지 말고 이벤트/장애
# 관리에 만들어달라"는 후속 요청으로 그 화면(view-incidents)의 "미해결"
# 옆에 별도 탭으로 옮겼고, 이어서 "관리자만 볼 수 있게 해달라"는 요청으로
# ADMIN 전용으로 바뀜(index.html 쪽 탭 버튼도 CURRENT_ROLE==='ADMIN'일
# 때만 보임 -- 여기서도 같은 등급으로 한 번 더 막는다). 이 action 목록은
# audit_log(InfraSight 사이트를 거친 작업)만 추려내는 용도 -- 이어서
# "PuTTY로 직접 접속했는데 접속이력이 보이질 않아"라는 요청으로 추가된
# device_access_log(장비 syslog 기반 접속 기록, collector/
# syslog_listener.py)는 그 자체로 전부 접속 이력이라 별도 필터가 필요
# 없고, storage.load_device_history()가 둘을 UNION으로 합쳐서 돌려준다.
DEVICE_HISTORY_ACTIONS = (
    'REGISTER_DEVICE', 'UPDATE_DEVICE', 'DELETE_DEVICE', 'BULK_DELETE_DEVICES',
    'SET_VENDOR_PROFILE', 'SET_MAINTENANCE',
    'INTERFACE_SHUTDOWN', 'INTERFACE_SHUTDOWN_FAILED',
    'INTERFACE_NO_SHUTDOWN', 'INTERFACE_NO_SHUTDOWN_FAILED',
    'DEVICE_REBOOT', 'DEVICE_REBOOT_FAILED',
    'AGENT_TOKEN_REISSUE', 'AGENT_TOKEN_REVOKE', 'TEST_SNMP',
)


@app.get('/api/devices/history')
@require_role('ADMIN')
def api_devices_history():
    limit = validation.clamp_int(request.args.get('limit'), 1, 200, 50)
    # 사용자 요청("접속/설정이력 ... 1/2/3/4 이런식으로 표시할 수 있게
    # 해줘")으로 ts 커서 기반 "더 보기" 대신 통상적인 offset 페이지네이션으로
    # 전환 -- storage.load_device_history()의 offset/limit 설명 참고.
    offset = validation.clamp_int(request.args.get('offset'), 0, 10_000_000, 0)
    q = (request.args.get('q') or '').strip() or None
    entries = storage.load_device_history(limit=limit, offset=offset, actions=DEVICE_HISTORY_ACTIONS, q=q)
    total = storage.count_device_history(actions=DEVICE_HISTORY_ACTIONS, q=q)
    return jsonify({'entries': entries, 'total': total})


@app.get('/api/devices/<device_id>/metrics')
@require_role('VIEWER')
def api_device_metrics(device_id):
    metric = request.args.get('metric', 'cpu')
    granularity = request.args.get('granularity', 'raw')
    if granularity not in ('raw', '5m', '1h'):
        return jsonify({'error': 'granularity must be raw, 5m, or 1h'}), 400
    since_ms = request.args.get('since', type=int)
    limit = validation.clamp_int(request.args.get('limit', 500, type=int), 1, 5000, default=500)
    points = storage.load_metric_history(device_id, metric, granularity, since_ms, limit)
    return jsonify({'deviceId': device_id, 'metric': metric, 'granularity': granularity, 'points': points})


@app.put('/api/devices/<device_id>/vendor-profile')
@require_role('OPERATOR')
def api_set_vendor_profile(device_id):
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    body = request.get_json(force=True)
    profile = body.get('profile') or 'generic'
    # 기존엔 ('generic','cisco','ups') 하드코딩 목록이라 이후 추가된 hp/
    # aruba-cx/dell/juniper/hp-comware/cisco-nxos가 전부 수동 등록 API로는
    # 선택 불가능했음(새 프로필 추가할 때마다 여기도 같이 고쳐야 하는 걸
    # 깜빡하기 쉬운 구조) -- snmp_profiles.PROFILES를 그대로 참조해서 새
    # 프로필이 생기면 자동으로 여기도 같이 열리게 함.
    if profile not in snmp_profiles.PROFILES:
        return jsonify({'error': 'unknown profile'}), 400
    storage.set_vendor_profile(device_id, profile)
    audit('SET_VENDOR_PROFILE', target=device_id, details=profile)
    return jsonify({'ok': True})


def _patch_interface_admin_status(device_id, if_name, admin_up):
    """shutdown/no-shutdown 명령이 실제 장비에서 성공했다고 CLI 출력으로
    이미 확인된 직후 호출 -- 다음 폴링 틱(최대 20초 뒤일 수 있는 extended
    필드 갱신)을 기다리지 않고, 화면에 바로 반영되게 메모리 캐시를 직접
    앞당겨 고친다. entity['interfaces']는 매 기본 폴링 틱(2초)마다 새로
    만들어지지만 그 안의 adminStatus 값은 ext_cache['adminStatus'](extended
    틱에서만 갱신)에서 그대로 읽어오므로(snmp_collector.py:1014/1045),
    그 캐시만 먼저 바꿔두면 "다음 2초 틱"에 바로 올바른 값으로 다시
    그려진다 -- _force_extended_repoll()이 그 뒤에 실제 재확인(SNMP 재조회)
    까지 해주니, 이건 "확정된 CLI 성공 결과를 화면에 선반영"하는 것이지
    추측이 아니다."""
    with state.LOCK:
        entity = state.LIVE.get(device_id)
        if entity is None:
            return
        idx = next((f.get('idx') for f in (entity.get('interfaces') or []) if f.get('name') == if_name), None)
        if idx is None:
            return
        ext_cache = entity.setdefault('_extCache', {})
        ext_cache.setdefault('adminStatus', {})[idx] = '1' if admin_up else '2'


def _force_extended_repoll(device_id):
    """shutdown/no-shutdown/reboot 직후 호출 -- interface adminStatus는
    snmp_collector.py의 EXTENDED_POLL_INTERVAL_SEC(20초)로만 갱신되는
    "느린" 필드라(장비 부하를 줄이려고 일부러 2초 틱보다 느리게 돎), 명령을
    성공시켜도 화면의 Up/Down·비활성화 표시가 최대 20초까지 안 바뀌는
    것처럼 보인다는 사용자 보고로 추가함. _extendedLastRun을 0으로 되돌려
    놓으면 "20초 지났는지" 판정(snmp_collector.py:866)이 바로 다음 정기
    폴링 틱(기본 2초 간격)에서 참이 되어, 새 폴링 작업을 따로 만들지 않고
    기존 주기 그대로 다음 틱에 바로 adminStatus를 다시 읽어오게 만든다."""
    with state.LOCK:
        entity = state.LIVE.get(device_id)
        if entity is not None:
            entity['_extendedLastRun'] = 0


def _control_profile_name(device_row):
    """snmp_profiles.resolve_profile과 같은 방식(수동 vendor_profile 우선,
    없으면 sysDescr 자동 감지)으로 '지금 이 장비에 실제로 적용된 벤더
    이름'을 구한다 -- base['mibProfile'] 계산(위 serialize_device)과 동일한
    근거. device_control.PROFILES의 키 이름은 snmp_profiles.PROFILES와
    일부러 똑같이 맞춰뒀다."""
    entity = state.LIVE.get(device_row['id'], {})
    resolved = snmp_profiles.resolve_profile(device_row.get('vendor_profile'), entity.get('sysDescr'))
    return resolved['name']


# 인터페이스 shutdown/재부팅: 이 프로젝트가 지금까지 만든 그 어떤 기능보다
# 실제 장비에 영향이 크다(데이터가 아니라 운영 트래픽이 끊김) -- 장비 일괄
# 삭제(bulk-delete)가 "실수로 여러 개 선택" 위험 때문에 OPERATOR가 아니라
# ADMIN으로 올라간 전례(위 bulk-delete 주석)가 있는데, 이건 그 위험에 더해
# "실제 통신 차단"까지 더해지므로 ADMIN 전용으로 시작한다.
@app.post('/api/devices/<device_id>/interfaces/<path:if_name>/shutdown')
@require_role('ADMIN')
@require_step_up
def api_interface_shutdown(device_id, if_name):
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    try:
        output = device_control.shutdown_interface(device_row, _control_profile_name(device_row), if_name)
    except device_control.DeviceControlError as e:
        audit('INTERFACE_SHUTDOWN_FAILED', target=device_id, details=f'{if_name}: {e}')
        return jsonify({'error': str(e)}), 400
    _patch_interface_admin_status(device_id, if_name, admin_up=False)
    _force_extended_repoll(device_id)
    audit('INTERFACE_SHUTDOWN', target=device_id, details=if_name)
    return jsonify({'ok': True, 'output': output})


@app.post('/api/devices/<device_id>/interfaces/<path:if_name>/no-shutdown')
@require_role('ADMIN')
@require_step_up
def api_interface_no_shutdown(device_id, if_name):
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    try:
        output = device_control.bring_up_interface(device_row, _control_profile_name(device_row), if_name)
    except device_control.DeviceControlError as e:
        audit('INTERFACE_NO_SHUTDOWN_FAILED', target=device_id, details=f'{if_name}: {e}')
        return jsonify({'error': str(e)}), 400
    _patch_interface_admin_status(device_id, if_name, admin_up=True)
    _force_extended_repoll(device_id)
    audit('INTERFACE_NO_SHUTDOWN', target=device_id, details=if_name)
    return jsonify({'ok': True, 'output': output})


# 인터페이스를 하나씩 눌러서 비활성화/활성화하기 번거롭다는 사용자 요청으로
# 추가한 일괄 제어. URL을 /interfaces/<path:if_name>/shutdown과 겹치지 않게
# "/interfaces-bulk/..."로 따로 둔다 -- <path:if_name>은 그 뒤에 리터럴
# '/shutdown'이 와야만 매치되므로, 만약 /interfaces/bulk-shutdown처럼
# 세그먼트를 하나만 둔다면 그 라우트와는 안 겹치지만 헷갈릴 수 있어 아예
# 접두사를 분리했다.
@app.post('/api/devices/<device_id>/interfaces-bulk/shutdown')
@require_role('ADMIN')
@require_step_up
def api_interface_bulk_shutdown(device_id):
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    body = request.get_json(silent=True) or {}
    if_names = body.get('ifNames')
    if not isinstance(if_names, list) or not if_names:
        return jsonify({'error': 'ifNames가 비어 있습니다.'}), 400
    try:
        output = device_control.shutdown_interfaces(device_row, _control_profile_name(device_row), if_names)
    except device_control.DeviceControlError as e:
        audit('INTERFACE_SHUTDOWN_FAILED', target=device_id, details=f'{", ".join(if_names)}: {e}')
        return jsonify({'error': str(e)}), 400
    for if_name in if_names:
        _patch_interface_admin_status(device_id, if_name, admin_up=False)
    _force_extended_repoll(device_id)
    audit('INTERFACE_SHUTDOWN', target=device_id, details=', '.join(if_names))
    return jsonify({'ok': True, 'output': output})


@app.post('/api/devices/<device_id>/interfaces-bulk/no-shutdown')
@require_role('ADMIN')
@require_step_up
def api_interface_bulk_no_shutdown(device_id):
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    body = request.get_json(silent=True) or {}
    if_names = body.get('ifNames')
    if not isinstance(if_names, list) or not if_names:
        return jsonify({'error': 'ifNames가 비어 있습니다.'}), 400
    try:
        output = device_control.bring_up_interfaces(device_row, _control_profile_name(device_row), if_names)
    except device_control.DeviceControlError as e:
        audit('INTERFACE_NO_SHUTDOWN_FAILED', target=device_id, details=f'{", ".join(if_names)}: {e}')
        return jsonify({'error': str(e)}), 400
    for if_name in if_names:
        _patch_interface_admin_status(device_id, if_name, admin_up=True)
    _force_extended_repoll(device_id)
    audit('INTERFACE_NO_SHUTDOWN', target=device_id, details=', '.join(if_names))
    return jsonify({'ok': True, 'output': output})


@app.post('/api/devices/<device_id>/reboot')
@require_role('ADMIN')
@require_step_up
def api_device_reboot(device_id):
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    body = request.get_json(silent=True) or {}
    save_first = body.get('saveConfigFirst', True)
    try:
        output = device_control.reboot_device(device_row, _control_profile_name(device_row), save_config_first=save_first)
    except device_control.DeviceControlError as e:
        audit('DEVICE_REBOOT_FAILED', target=device_id, details=str(e))
        return jsonify({'error': str(e)}), 400
    _force_extended_repoll(device_id)
    audit('DEVICE_REBOOT', target=device_id, details=f'saveConfigFirst={save_first}')
    return jsonify({'ok': True, 'output': output})


# ------------------------------------------- 네트워크 장비 설정 자동 백업 --
@app.get('/api/config-backup/settings')
@require_role('VIEWER')
def api_get_config_backup_settings():
    settings = storage.get_config_backup_settings()
    return jsonify({'enabled': settings['enabled'], 'intervalHours': settings['intervalHours']})


@app.put('/api/config-backup/settings')
@require_role('ADMIN')
def api_set_config_backup_settings():
    # ADMIN 전용: 켜는 순간부터 등록된 모든 네트워크 장비에 저장된 SSH/
    # Telnet 계정으로 사람 확인 없이 주기적으로 자동 로그인하기 시작하는
    # 설정이라, 인터페이스 shutdown/재부팅과 같은 등급으로 둔다(위
    # api_interface_shutdown 주석 참고).
    body = request.get_json(force=True)
    try:
        cleaned = validation.validate_config_backup_settings(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    storage.set_config_backup_settings(cleaned['enabled'], cleaned['interval_hours'])
    audit('SET_CONFIG_BACKUP_SETTINGS', details=f"enabled={cleaned['enabled']} intervalHours={cleaned['interval_hours']}")
    return jsonify({'ok': True})


@app.get('/api/devices/<device_id>/config-backups')
@require_role('VIEWER')
def api_list_config_backups(device_id):
    if not storage.load_device(device_id):
        return jsonify({'error': 'device not found'}), 404
    limit = validation.clamp_int(request.args.get('limit'), 1, 200, 50)
    rows = storage.load_config_backups(device_id, limit)
    # content는 목록에서는 뺀다(전체 설정 텍스트가 수천 줄일 수 있어
    # 목록 응답이 쓸데없이 커짐) -- 필요하면 아래 단건 조회로 받는다.
    out = [{k: v for k, v in r.items() if k != 'content'} for r in rows]
    device_row = storage.load_device(device_id)
    return jsonify({'backups': out, 'fileDir': config_backup.backup_file_dir(device_row['name'])})


# 설정 원문에는 SNMP Community와 비밀번호 해시가 그대로 들어 있어, 내용이 나가는 네 곳(단건·비교·
# 보기/다운로드·zip)은 ADMIN 전용이다. 백업 시각/성공 여부만 주는 위 목록은 VIEWER도 본다.
@app.get('/api/devices/<device_id>/config-backups/<int:backup_id>')
@require_role('ADMIN')
def api_get_config_backup(device_id, backup_id):
    row = storage.get_config_backup(backup_id)
    if not row or row['device_id'] != device_id:
        return jsonify({'error': 'not found'}), 404
    return jsonify(row)


@app.get('/api/devices/<device_id>/config-backups/diff')
@require_role('ADMIN')
def api_diff_config_backups(device_id):
    """두 백업 버전 비교(?to=<id>[&from=<id>][&full=1]). from을 안 주면 to
    바로 이전 버전과 비교. 같은 장비의 백업끼리만 비교할 수 있다(다른
    장비 id를 섞어 남의 설정을 읽어가는 것 방지 -- 단건 조회와 같은 검사)."""
    to_id = validation.clamp_int(request.args.get('to'), 1, 2**62)
    if to_id is None:
        return jsonify({'error': 'to is required'}), 400
    to_row = storage.get_config_backup(to_id)
    if not to_row or to_row['device_id'] != device_id or not to_row.get('content'):
        return jsonify({'error': 'not found'}), 404
    from_id = validation.clamp_int(request.args.get('from'), 1, 2**62)
    if from_id is not None:
        from_row = storage.get_config_backup(from_id)
        if not from_row or from_row['device_id'] != device_id or not from_row.get('content'):
            return jsonify({'error': 'not found'}), 404
    else:
        from_row = storage.get_previous_config_backup_content(device_id, to_row['captured_at'])
        if not from_row:
            return jsonify({'error': '이 백업이 최초 백업이라 비교할 이전 버전이 없습니다'}), 404
    context = None if request.args.get('full') == '1' else 3
    result = config_backup.diff_configs(from_row['content'], to_row['content'], context=context)
    meta = lambda r: {'id': r['id'], 'captured_at': r['captured_at']}
    return jsonify({'from': meta(from_row), 'to': meta(to_row), **result})


@app.get('/api/devices/<device_id>/config-backups/<int:backup_id>/raw')
@require_role('ADMIN')
def api_get_config_backup_raw(device_id, backup_id):
    # 새 탭으로 열면 평문 설정 파일 그대로 보이게(JSON으로 안 감쌈) --
    # 프론트에서 별도 모달을 만들지 않고 window.open()만으로 "보기/저장"이
    # 되게 하려는 용도.
    row = storage.get_config_backup(backup_id)
    if not row or row['device_id'] != device_id or not row.get('content'):
        return jsonify({'error': 'not found'}), 404
    device_row = storage.load_device(device_id)
    name = device_row['name'] if device_row else device_id
    # ?download=1이면 "다운로드" 버튼용(첨부 파일로 저장), 아니면 "보기"(새 탭
    # 평문). 파일 이름은 서버에 남는 .cfg 사본과 똑같이(장비명_날짜-시각.cfg).
    # 예전엔 장비 이름을 헤더에 그대로 넣었는데, "주니퍼"처럼 한글 이름은
    # HTTP 헤더(latin-1)로 인코딩되지 않아 waitress가 응답을 못 보낼 수 있다 --
    # 영문 대체 이름(filename=) + 원래 이름(RFC 5987 filename*=UTF-8'')을 함께
    # 보내 브라우저가 한글 이름 그대로 저장하게 한다.
    fname = os.path.basename(config_backup.backup_file_path(name, row['captured_at']))
    ascii_name = ''.join(c if (c.isascii() and (c.isalnum() or c in '._-')) else '_' for c in fname)
    disposition = 'attachment' if request.args.get('download') == '1' else 'inline'
    resp = Response(row['content'], mimetype='text/plain; charset=utf-8')
    resp.headers['Content-Disposition'] = (
        f"{disposition}; filename=\"{ascii_name}\"; filename*=UTF-8''{urllib.parse.quote(fname)}")
    return resp


@app.get('/api/config-backups/export.zip')
@require_role('ADMIN')
def api_export_config_backups_zip():
    """전체(또는 ?device=<id> 한 장비) config 백업을 zip 하나로. 권한은 /raw와
    같은 ADMIN이고, 한 번에 전부 가져가는 동작이라 감사 로그도 남긴다."""
    device_id = request.args.get('device') or None
    if device_id is not None and not storage.load_device(device_id):
        return jsonify({'error': 'device not found'}), 404
    data, count = config_backup.build_backups_zip(device_id)
    if not count:
        return jsonify({'error': '내려받을 config 백업이 없습니다'}), 404
    audit('CONFIG_BACKUP_EXPORT_ZIP', target=device_id or 'ALL', details=f'{count} files')
    ts = datetime.now().strftime('%Y%m%d-%H%M%S')
    if device_id:
        fname = f"{config_backup.safe_file_part(storage.load_device(device_id)['name'])}_config-backups_{ts}.zip"
    else:
        fname = f'InfraSight_config-backups_{ts}.zip'
    ascii_name = ''.join(c if (c.isascii() and (c.isalnum() or c in '._-')) else '_' for c in fname)
    resp = Response(data, mimetype='application/zip')
    resp.headers['Content-Disposition'] = (
        f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{urllib.parse.quote(fname)}")
    return resp


@app.post('/api/devices/<device_id>/config-backups/run')
@require_role('OPERATOR')
def api_run_config_backup(device_id):
    # 조회 전용 CLI 명령이라(device_control.fetch_running_config) 상태를
    # 바꾸는 interface shutdown/reboot(ADMIN 전용)과 달리 OPERATOR로 충분.
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    if device_row.get('category') != 'net':
        return jsonify({'error': '네트워크 장비만 설정 백업을 지원합니다'}), 400
    before = storage.get_last_config_backup_attempt_at(device_id)
    config_backup.backup_one_device(device_row)
    latest = storage.load_config_backups(device_id, limit=1)
    row = latest[0] if latest else None
    if row and row['captured_at'] != before and not row['success']:
        audit('CONFIG_BACKUP_RUN_FAILED', target=device_id, details=row.get('error') or '')
        return jsonify({'error': row.get('error') or '설정 백업에 실패했습니다'}), 400
    audit('CONFIG_BACKUP_RUN', target=device_id)
    return jsonify({'ok': True, 'backup': {k: v for k, v in (row or {}).items() if k != 'content'}})


@app.post('/api/devices/<device_id>/token/reissue')
@require_role('OPERATOR')
@require_step_up
def api_reissue_token(device_id):
    device_row = storage.load_device(device_id)
    if not device_row or device_row['mode'] != 'agent':
        return jsonify({'error': 'agent 모드 장비만 토큰을 재발급할 수 있습니다'}), 400
    new_token = secrets.token_hex(16)
    storage.set_device_token_hash(device_id, new_token)
    _remember_recent_agent_token(device_id, new_token)
    with state.LOCK:
        state.LAST_REPORT.pop(device_id, None)  # old token's freshness no longer applies
    audit('AGENT_TOKEN_REISSUE', target=device_id)
    lan_ip = storage.get_lan_ip()
    resp = {'token': new_token}
    # See the matching comment in _agent_install_info: relative URLs resolve
    # against whatever origin (https:8443 via Caddy, or http:5057 direct)
    # the browser making this request is actually on. OS-aware.
    resp.update(_agent_install_info(device_row['fields'], lan_ip, new_token))
    return jsonify(resp)


@app.post('/api/devices/<device_id>/token/revoke')
@require_role('OPERATOR')
def api_revoke_token(device_id):
    device_row = storage.load_device(device_id)
    if not device_row or device_row['mode'] != 'agent':
        return jsonify({'error': 'agent 모드 장비만 토큰을 폐기할 수 있습니다'}), 400
    storage.revoke_device_token(device_id)
    with state.LOCK:
        state.LAST_REPORT.pop(device_id, None)
    audit('AGENT_TOKEN_REVOKE', target=device_id)
    return jsonify({'ok': True})


@app.get('/api/topology/links')
@require_role('VIEWER')
def api_topology_links():
    # Phase 7 groundwork (directive section 31): LLDP-discovered links,
    # exposed for a future topology upgrade. The rendered map still uses the
    # existing hub-and-spoke layout untouched.
    return jsonify({'links': storage.load_device_links(), 'discovered': topology.discovered_links()})


@app.get('/api/topology/layout')
@require_role('VIEWER')
def api_get_topology_layout():
    return jsonify(storage.get_topology_layout())


@app.put('/api/topology/layout')
@require_role('OPERATOR')
def api_set_topology_layout():
    # 신규 기능(2026-10-16, "수동 토폴로지 배치 정보를 자동 갱신 중
    # 보존"): index.html의 saveTopoLayout()이 로컬 저장과 같이 호출하는
    # fire-and-forget PUT -- 다른 설정 저장 라우트들과 같은 패턴으로
    # OPERATOR 이상만 쓰기 허용(VIEWER는 조회만, 자기 브라우저에선 여전히
    # localStorage로 로컬 배치는 가능하지만 서버에는 안 올라감).
    body = request.get_json(force=True)
    if not isinstance(body, dict):
        return jsonify({'error': 'layout은 객체여야 합니다'}), 400
    if len(body) > 2000:
        return jsonify({'error': '노드가 너무 많습니다'}), 400
    cleaned = {}
    for node_id, pos in body.items():
        if not isinstance(node_id, str) or len(node_id) > 200 or not isinstance(pos, dict):
            continue
        x = validation.clamp_float(pos.get('x'), -100000, 100000)
        y = validation.clamp_float(pos.get('y'), -100000, 100000)
        if x is None or y is None:
            continue
        cleaned[node_id] = {'x': x, 'y': y}
    storage.set_topology_layout(cleaned)
    return jsonify({'ok': True})


TOPO_ICONS = {'router', 'switch', 'server', 'db', 'firewall', 'cloud', 'monitor', 'ups', 'alert', 'question'}


def _clean_topo_id(v, limit=200):
    return v if isinstance(v, str) and 0 < len(v) <= limit else None


@app.get('/api/topology/state')
@require_role('VIEWER')
def api_get_topology_state():
    return jsonify(storage.get_topology_state())


@app.put('/api/topology/state')
@require_role('OPERATOR')
def api_set_topology_state():
    # 토플로지 1단계(2026-12-21): 위치뿐 아니라 아이콘 크기, 직접 추가한 아이콘,
    # 직접 그린 연결선, 숨긴 연결선/장비도 서버에 저장 -- 어느 PC에서 열어도 같은 지도.
    # 화면(index.html queueTopoStateSave)이 고칠 때마다 전체를 보낸다.
    body = request.get_json(force=True, silent=True)
    if not isinstance(body, dict):
        return jsonify({'error': '형식이 잘못되었습니다'}), 400
    layout = body.get('layout')
    if isinstance(layout, dict):
        if len(layout) > 2000:
            return jsonify({'error': '노드가 너무 많습니다'}), 400
        cleaned = {}
        for node_id, pos in layout.items():
            if not _clean_topo_id(node_id) or not isinstance(pos, dict):
                continue
            x = validation.clamp_float(pos.get('x'), -100000, 100000)
            y = validation.clamp_float(pos.get('y'), -100000, 100000)
            if x is not None and y is not None:
                cleaned[node_id] = {'x': x, 'y': y}
        storage.set_topology_layout(cleaned)
    extras = {}
    sizes = body.get('sizes')
    extras['sizes'] = {k: validation.clamp_int(v, 28, 96, 52) for k, v in list(sizes.items())[:2000]
                       if _clean_topo_id(k)} if isinstance(sizes, dict) else {}
    nodes = []
    for c in (body.get('customNodes') or [])[:200] if isinstance(body.get('customNodes'), list) else []:
        if not isinstance(c, dict) or not _clean_topo_id(c.get('id'), 100):
            continue
        nodes.append({'id': c['id'], 'label': str(c.get('label') or '')[:60],
                      'icon': c.get('icon') if c.get('icon') in TOPO_ICONS else 'question',
                      'x': validation.clamp_float(c.get('x'), -100000, 100000, 0),
                      'y': validation.clamp_float(c.get('y'), -100000, 100000, 0)})
    extras['customNodes'] = nodes
    links = []
    for pair in (body.get('customLinks') or [])[:1000] if isinstance(body.get('customLinks'), list) else []:
        if isinstance(pair, list) and len(pair) == 2 and all(_clean_topo_id(p) for p in pair):
            links.append([pair[0], pair[1]])
    extras['customLinks'] = links
    for key in ('hiddenLinks', 'hiddenNodes'):
        vals = body.get(key)
        extras[key] = [v for v in vals[:2000] if _clean_topo_id(v, 401)] if isinstance(vals, list) else []
    storage.set_topology_extras(extras)
    return jsonify({'ok': True})


TOPO_PLAN_MAX = 30
TOPO_PLAN_MAX_BYTES = 1_900_000   # 요청 크기 제한(2MB) 안쪽. 큰 그림은 화면이 올리기 전에 줄인다.


def _plan_image_info(data):
    """그림 파일 종류와 크기(가로, 세로)를 파일 앞부분에서 직접 읽는다(PNG/JPEG/WebP만).
    확장자·브라우저가 보낸 종류는 믿지 않는다. 모르는 형식이면 None."""
    if len(data) < 32:
        return None
    if data[:8] == b'\x89PNG\r\n\x1a\n' and data[12:16] == b'IHDR':
        return 'image/png', int.from_bytes(data[16:20], 'big'), int.from_bytes(data[20:24], 'big')
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        kind = data[12:16]
        if kind == b'VP8X':
            return 'image/webp', int.from_bytes(data[24:27], 'little') + 1, int.from_bytes(data[27:30], 'little') + 1
        if kind == b'VP8L' and data[20] == 0x2f:
            bits = int.from_bytes(data[21:25], 'little')
            return 'image/webp', (bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1
        if kind == b'VP8 ' and data[23:26] == b'\x9d\x01\x2a':
            return 'image/webp', int.from_bytes(data[26:28], 'little') & 0x3fff, int.from_bytes(data[28:30], 'little') & 0x3fff
        return None
    if data[:3] == b'\xff\xd8\xff':
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xff:
                return None
            marker = data[i + 1]
            if marker in (0xd8, 0x01) or 0xd0 <= marker <= 0xd7:
                i += 2
                continue
            seg = int.from_bytes(data[i + 2:i + 4], 'big')
            if marker in (0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf):
                return 'image/jpeg', int.from_bytes(data[i + 7:i + 9], 'big'), int.from_bytes(data[i + 5:i + 7], 'big')
            i += 2 + seg
        return None
    return None


def _clean_plan_text(v, limit=60):
    return ' '.join(str(v or '').split())[:limit]


def _clean_plan_positions(raw, width, height):
    if not isinstance(raw, dict) or len(raw) > 2000:
        return None
    out = {}
    for node_id, pos in raw.items():
        if not _clean_topo_id(node_id) or not isinstance(pos, dict):
            continue
        x = validation.clamp_float(pos.get('x'), 0, width)
        y = validation.clamp_float(pos.get('y'), 0, height)
        if x is not None and y is not None:
            out[node_id] = {'x': round(x, 1), 'y': round(y, 1)}
    return out


@app.get('/api/topology/plans')
@require_role('VIEWER')
def api_topology_plans():
    # 토플로지 도면(2026-12-21): 층·건물 도면 그림 위에 장비를 놓아 보는 화면. 목록에는 그림 바이트를 빼고 준다.
    return jsonify({'plans': storage.topo_plan_list()})


@app.get('/api/topology/plans/<int:plan_id>/image')
@require_role('VIEWER')
def api_topology_plan_image(plan_id):
    got = storage.topo_plan_image(plan_id)
    if not got:
        return jsonify({'error': '도면이 없습니다'}), 404
    mime, data, image_at = got
    resp = Response(data, mimetype=mime)
    # 그림을 바꾸면 주소(?v=image_at)가 바뀌므로 하루 동안 다시 받지 않게 한다(로그인한 사람만 받음 -> private).
    resp.headers['Cache-Control'] = 'private, max-age=86400'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Content-Disposition'] = 'inline'
    return resp


@app.post('/api/topology/plans')
@require_role('OPERATOR')
def api_topology_plan_add():
    f = request.files.get('file')
    if not f:
        return jsonify({'error': '도면 그림 파일을 골라 주세요'}), 400
    data = f.read(TOPO_PLAN_MAX_BYTES + 1)
    if len(data) > TOPO_PLAN_MAX_BYTES:
        return jsonify({'error': '그림 파일이 너무 큽니다(1.9MB까지)'}), 400
    info = _plan_image_info(data)
    if not info:
        return jsonify({'error': 'PNG, JPG, WebP 그림만 올릴 수 있습니다. PDF·CAD 도면은 그림 파일로 저장해서 올려 주세요'}), 400
    mime, width, height = info
    if not (16 <= width <= 10000 and 16 <= height <= 10000):
        return jsonify({'error': '그림 크기를 읽을 수 없거나 너무 큽니다(가로·세로 10000픽셀까지)'}), 400
    name = _clean_plan_text(request.form.get('name')) or '도면'
    grp = _clean_plan_text(request.form.get('group'))
    if len(storage.topo_plan_list()) >= TOPO_PLAN_MAX:
        return jsonify({'error': f'도면은 {TOPO_PLAN_MAX}개까지 올릴 수 있습니다'}), 400
    plan_id = storage.topo_plan_add(name, grp, mime, data, width, height)
    audit('TOPO_PLAN_ADD', target=name, details=f'{width}x{height} {len(data)//1024}KB')
    return jsonify({'ok': True, 'plan': storage.topo_plan_get(plan_id)})


@app.put('/api/topology/plans/<int:plan_id>')
@require_role('OPERATOR')
def api_topology_plan_update(plan_id):
    plan = storage.topo_plan_get(plan_id)
    if not plan:
        return jsonify({'error': '도면이 없습니다'}), 404
    body = request.get_json(force=True, silent=True)
    if not isinstance(body, dict):
        return jsonify({'error': '형식이 잘못되었습니다'}), 400
    name = _clean_plan_text(body['name']) if 'name' in body else None
    if name is not None and not name:
        return jsonify({'error': '도면 이름을 적어 주세요'}), 400
    grp = _clean_plan_text(body['group']) if 'group' in body else None
    positions = None
    if 'positions' in body:
        positions = _clean_plan_positions(body['positions'], plan['width'], plan['height'])
        if positions is None:
            return jsonify({'error': '장비 위치 형식이 잘못되었습니다'}), 400
    storage.topo_plan_update(plan_id, name=name, grp=grp, positions=positions)
    if (name is not None and name != plan['name']) or (grp is not None and grp != plan['group']):
        # 위치 이동은 끌 때마다 저장되므로 감사 로그에는 이름·그룹 변경만 남긴다.
        audit('TOPO_PLAN_RENAME', target=plan['name'], details=f"{plan['name']} -> {name or plan['name']}, 그룹 {grp if grp is not None else plan['group']}")
    return jsonify({'ok': True, 'plan': storage.topo_plan_get(plan_id)})


@app.delete('/api/topology/plans/<int:plan_id>')
@require_role('OPERATOR')
def api_topology_plan_delete(plan_id):
    plan = storage.topo_plan_get(plan_id)
    if not plan or not storage.topo_plan_delete(plan_id):
        return jsonify({'error': '도면이 없습니다'}), 404
    audit('TOPO_PLAN_DELETE', target=plan['name'])
    return jsonify({'ok': True})


@app.get('/api/mac-search')
@require_role('VIEWER')
def api_mac_search():
    """네트워크 화면 검색창에서 MAC/IP를 넣으면 어느 스위치 어느 포트에 있는지 찾는다(읽기 전용)."""
    q = (request.args.get('q') or '')[:64]
    return jsonify(storage.search_mac_table(q))


@app.get('/api/devices/<device_id>/mac-table')
@require_role('VIEWER')
def api_device_mac_table(device_id):
    # 신규 기능(2026-10-16): 'net' 카테고리 SNMP 장비의 BRIDGE-MIB/
    # Q-BRIDGE-MIB 기반 MAC/VLAN 수집 (collector/snmp_collector.py의
    # _collect_mac_vlan_table 주석 참고 -- VLAN은 그 MAC이 보인 포트의
    # PVID 기반 근사치). 읽기 전용이라 /api/topology/links와 같은 등급.
    device_row = storage.load_device(device_id)
    if not device_row:
        return jsonify({'error': 'device not found'}), 404
    # PC 찾기(2026-12-10)와 같이 추가: 수집한 ARP(모든 장비 합침)로 각 MAC의 IP를
    # 붙여서, 포트맵 상세의 "학습된 MAC 주소" 옆에 IP도 보이게 한다.
    entries = storage.load_mac_table(device_id)
    ip_map = storage.load_mac_ip_map()
    # 2026-12-27(현장 "맥주소, ip가 보이는데 달라"): 연결된 스위치(Nexus 등)의 VLAN 인터페이스 MAC은
    # IP가 장비 관리 IP와 달라서 네트워크 장비로 표시되지 않았다 -- MAC으로도 장비를 찾고(netDevice),
    # HSRP/VRRP/GLBP 게이트웨이 가상 MAC은 따로 표시(gw).
    from collector import topology as _topo
    try:
        owners = _topo.net_mac_owners(storage.load_net_devices_brief(), ip_map, storage.load_device_identities())
    except Exception:
        owners = {}
    for e in entries:
        e['ip'] = ip_map.get(e['mac'])
        owner = owners.get(str(e['mac'] or '').lower())
        if owner and owner != device_id:
            e['netDevice'] = owner
        gw = _topo.virtual_gateway_kind(e['mac'])
        if gw:
            e['gw'] = gw
    # 2026-12-29: 포트 너머(다른 스위치 뒤)의 MAC 표시 -- 포트맵이 기본으로 "직접 연결만" 보여준다
    try:
        _topo.classify_device_macs(device_id, entries, owners)
    except Exception:
        pass
    return jsonify({'entries': entries})


# ------------------------------------------------------- PC 에이전트 (2단계) --
# collector/pc_agents.py 참고. 공용 등록 키 하나로 500대를 설치: 관리자가
# /download/pc-agent/<키> 로 받은 InfraSightAgent.exe(서버 주소+등록 키 내장)를
# 각 PC에서 실행하면, PC가 /api/pc-agent/enroll로 스스로 등록하고 자기 토큰을
# 받아 이후 /api/pc-agent/report로 1분마다 보고한다(로그인 세션 없음 --
# 기존 /api/agent/report와 같은 방식, 토큰/등록 키로만 인증).
def _pc_key_ok(key):
    real = storage.get_pc_enroll_key(create=False)
    return bool(real and key and secrets.compare_digest(str(key), real))


@app.get('/download/pc-agent/<key>')
def download_pc_agent(key):
    if _public_rate_limited(request.remote_addr):
        return jsonify({'error': 'too many requests'}), 429
    if not _pc_key_ok(key):
        return jsonify({'error': 'invalid key'}), 404
    resp = _pc_agent_installer_response(key)
    if resp is None:
        return jsonify({'error': '에이전트 실행 파일이 서버에 없습니다. 패치(Patch.exe)를 적용해주세요.'}), 500
    return resp


# ---- 짧은 설치 주소 + 설치 번호 (2026-12-21) ----
# 사용자 요청("토큰 주소를 외우기가 힘들어"): 긴 등록 키 주소 대신 http://서버:5057/agent 를 열고
# 관리자 화면에 보이는 6자리 번호를 넣으면 같은 설치 파일을 받는다. 번호는 정해진 시간 뒤 끝나고,
# 한 PC(IP)에서 틀리게 5번 넣으면 10분 막고, 전체로 30번 틀리면 번호를 없앤다(아무 번호나 넣어 보기 방지).
PC_INSTALL_CODE_KEY = 'pc_install_code'
PC_INSTALL_CODE_HOURS = (1, 8, 24, 72)
PC_INSTALL_CODE_IP_FAILS = 5
PC_INSTALL_CODE_IP_BLOCK_SEC = 600
PC_INSTALL_CODE_TOTAL_FAILS = 30
_install_code_fails = {}          # ip -> [실패 시각들]
_install_code_lock = threading.Lock()


def _pc_install_code():
    """지금 쓸 수 있는 설치 번호 {'code','expiresAt','fails'} 또는 None(없거나 끝남)."""
    try:
        cur = json.loads(storage.get_setting(PC_INSTALL_CODE_KEY) or 'null')
    except ValueError:
        return None
    if not isinstance(cur, dict) or not cur.get('code') or int(cur.get('expiresAt') or 0) <= int(time.time() * 1000):
        return None
    return cur


def _install_code_ip_blocked(ip, now):
    with _install_code_lock:
        fails = [t for t in _install_code_fails.get(ip, []) if now - t < PC_INSTALL_CODE_IP_BLOCK_SEC]
        _install_code_fails[ip] = fails
        if not fails:
            _install_code_fails.pop(ip, None)
        return len(fails) >= PC_INSTALL_CODE_IP_FAILS


def _install_code_failed(ip, now):
    with _install_code_lock:
        _install_code_fails.setdefault(ip, []).append(now)
    cur = _pc_install_code()
    if cur:
        cur['fails'] = int(cur.get('fails') or 0) + 1
        if cur['fails'] >= PC_INSTALL_CODE_TOTAL_FAILS:
            storage.set_setting(PC_INSTALL_CODE_KEY, 'null')
            storage.write_audit(None, 'PC_INSTALL_CODE_LOCKED', details=f'틀린 번호 {cur["fails"]}번 -> 설치 번호 없앰',
                                source_ip=ip)
        else:
            storage.set_setting(PC_INSTALL_CODE_KEY, json.dumps(cur))


def _agent_short_page(msg='', ok=False):
    color = '#15803d' if ok else '#b91c1c'
    note = f'<p style="color:{color};font-weight:600">{html.escape(msg)}</p>' if msg else ''
    body = f"""<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>InfraSight PC 에이전트 설치</title></head>
<body style="font-family:'Malgun Gothic',sans-serif;background:#0f172a;color:#e2e8f0;display:flex;justify-content:center;padding:60px 16px">
<form method="post" action="/agent" style="background:#fff;color:#0f172a;border-radius:12px;padding:28px 30px;max-width:420px;width:100%;box-shadow:0 10px 40px rgba(0,0,0,.4)">
<h2 style="margin:0 0 8px;font-size:20px">InfraSight PC 에이전트 설치</h2>
<p style="margin:0 0 16px;font-size:14px;color:#475569;line-height:1.6">관리자에게 받은 <b>설치 번호 6자리</b>를 넣으면 설치 파일을 받습니다. 받은 파일을 더블클릭해서 설치하세요.</p>
{note}
<input name="code" inputmode="numeric" autocomplete="off" maxlength="12" placeholder="설치 번호" autofocus
 style="width:100%;box-sizing:border-box;font-size:26px;letter-spacing:6px;text-align:center;padding:10px;border:2px solid #cbd5e1;border-radius:8px">
<button type="submit" style="margin-top:14px;width:100%;padding:12px;font-size:16px;font-weight:700;border:0;border-radius:8px;background:#4f46e5;color:#fff;cursor:pointer">설치 파일 받기</button>
</form></body></html>"""
    resp = Response(body, mimetype='text/html')
    resp.headers['Cache-Control'] = 'no-store'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    return resp


def _pc_agent_installer_response(key):
    exe_path = _agent_exe_path()
    if not os.path.exists(exe_path):
        return None
    payload = _agent_payload(enroll=key, mode='pc')
    with open(exe_path, 'rb') as f:
        exe_bytes = f.read()
    resp = Response(exe_bytes + _AGENT_CONFIG_MARKER + payload, mimetype='application/octet-stream')
    resp.headers['Content-Disposition'] = 'attachment; filename="InfraSightPCAgent.exe"'
    return resp


@app.get('/agent')
def agent_short_page():
    if _public_rate_limited(request.remote_addr):
        return jsonify({'error': 'too many requests'}), 429
    return _agent_short_page()


@app.post('/agent')
def agent_short_download():
    ip = request.remote_addr
    if _public_rate_limited(ip):
        return jsonify({'error': 'too many requests'}), 429
    now = time.time()
    if _install_code_ip_blocked(ip, now):
        return _agent_short_page('번호를 여러 번 틀려서 10분 동안 막혔습니다. 잠시 뒤 다시 해 주세요.'), 429
    code = ''.join(ch for ch in str(request.form.get('code') or '') if ch.isdigit())[:12]
    cur = _pc_install_code()
    if not cur or not code or not secrets.compare_digest(code, str(cur['code'])):
        _install_code_failed(ip, now)
        return _agent_short_page('설치 번호가 맞지 않거나 사용 기간이 끝났습니다. 관리자에게 번호를 다시 받아 주세요.'), 403
    key = storage.get_pc_enroll_key()
    resp = _pc_agent_installer_response(key)
    if resp is None:
        return _agent_short_page('서버에 에이전트 설치 파일이 없습니다. 관리자에게 알려 주세요.'), 500
    with _install_code_lock:
        _install_code_fails.pop(ip, None)
    app_logger.info('PC 에이전트 설치 파일(설치 번호로) 전송: %s', ip)
    return resp


@app.post('/api/pc-agents/install-code')
@require_role('ADMIN')
def api_pc_agents_install_code():
    body = request.get_json(silent=True) or {}
    try:
        hours = int(body.get('hours') or 8)
    except (TypeError, ValueError):
        hours = 0
    if hours not in PC_INSTALL_CODE_HOURS:
        return jsonify({'error': '사용 기간이 올바르지 않습니다'}), 400
    code = f'{secrets.randbelow(900000) + 100000}'
    storage.set_setting(PC_INSTALL_CODE_KEY, json.dumps({'code': code, 'expiresAt': int(time.time() * 1000) + hours * 3600_000, 'fails': 0}))
    audit('PC_INSTALL_CODE_CREATE', details=f'{hours}시간')
    return api_pc_agents_setup()


@app.delete('/api/pc-agents/install-code')
@require_role('ADMIN')
def api_pc_agents_install_code_delete():
    storage.set_setting(PC_INSTALL_CODE_KEY, 'null')
    audit('PC_INSTALL_CODE_DELETE')
    return api_pc_agents_setup()


@app.post('/api/pc-agent/enroll')
def api_pc_agent_enroll():
    if _public_rate_limited(request.remote_addr):
        return jsonify({'error': 'too many requests'}), 429
    body = request.get_json(silent=True) or {}
    if not _pc_key_ok(body.get('key')):
        storage.write_audit(None, 'PC_AGENT_ENROLL_REJECTED', target=str(body.get('hostname') or '')[:100],
                            details='invalid enroll key', source_ip=request.remote_addr)
        return jsonify({'error': 'invalid enroll key'}), 403
    hostname = str(body.get('hostname') or '').strip()[:100]
    if not hostname:
        return jsonify({'error': 'hostname required'}), 400
    token = secrets.token_urlsafe(24)
    pc_id = storage.enroll_pc_agent(str(body.get('machineId') or '')[:100] or None, hostname,
                                    pc_locator.normalize_mac(str(body.get('mac') or '')), str(body.get('os') or '')[:100], token)
    storage.write_audit(None, 'PC_AGENT_ENROLL', target=pc_id, details=hostname, source_ip=request.remote_addr)
    return jsonify({'token': token, 'pcId': pc_id})


@app.post('/api/pc-agent/report')
def api_pc_agent_report():
    body = request.get_json(silent=True) or {}
    pc_row = storage.find_pc_by_token(body.get('token'))
    if not pc_row:
        return jsonify({'error': 'unknown token'}), 404
    try:
        ok, skew = report_clock.check('pc:' + pc_row['id'], body.get('ts'))   # 서버 에이전트 보고와 같은 규칙
    except (TypeError, ValueError):
        return jsonify({'error': 'bad ts'}), 400
    if not ok:
        return jsonify({'error': 'stale_report', 'serverTime': int(time.time() * 1000)}), 400
    body.pop('token', None)
    tls_state = body.pop('tls', None)
    body['_clockSkewMs'] = skew
    watch_events = body.pop('watchEvents', None)
    resp = pc_agents.ingest_report(pc_row, body, request.remote_addr)
    # 위험 감시 (1.10.0~): 저장에 실패하면 ok를 주지 않아 에이전트가 다음 보고 때 다시 보낸다
    if pc_watch.supported(body.get('agentVersion')):
        try:
            if watch_events:
                pc_watch.ingest(dict(pc_row, hostname=body.get('hostname') or pc_row.get('hostname')), watch_events, request.remote_addr, skew or 0)
            resp['watch'] = pc_watch.agent_config(pc_row['id'])
        except Exception as e:
            app_logger.warning('PC 위험 감시 처리 실패 (%s): %s', pc_row.get('id'), e)
            resp['ok'] = not watch_events
    # 상태 아이콘 (1.8.0~): 이 PC에 아이콘을 띄울지(그룹별 설정) + 보안 점검 요약. 실패해도 보고 자체는 정상 처리
    try:
        resp['tray'] = pc_groups.tray_for(pc_row.get('group_id'), (body.get('net') or {}).get('ip') or request.remote_addr,
                                          body.get('hostname') or pc_row.get('hostname'))
        resp['security'] = pc_security.tray_summary(pc_row['id'])
    except Exception as e:
        app_logger.warning('PC 상태 아이콘 정보 실패 (%s): %s', pc_row.get('id'), e)
    _with_tls(resp, 'pc:' + pc_row['id'], body.get('agentVersion'), tls_state)
    offer = pc_agents.update_offer(pc_row['id'], body.get('agentVersion'), _agent_exe_path())
    if offer:
        resp['update'] = offer
        app_logger.info('PC 에이전트 업데이트 안내: %s(%s) %s -> %s', pc_row.get('hostname'), request.remote_addr,
                        body.get('agentVersion'), offer['version'])
    return jsonify(resp)


@app.post('/api/pc-agent/threat-list')
def api_pc_agent_threat_list():
    """PC 안에서 비교할 악성 IP 목록 (등록된 PC만)."""
    if not storage.find_pc_by_token((request.get_json(silent=True) or {}).get('token')):
        return jsonify({'error': 'unknown token'}), 404
    return jsonify(threat_ip.agent_list() if pc_watch.get_settings()['threat'] else {'rev': None, 'nets': []})


@app.get('/api/pc-watch')
@require_role('VIEWER')
def api_pc_watch():
    return jsonify(pc_watch.status())


@app.post('/api/pc-watch/ack')
@require_role('OPERATOR')
def api_pc_watch_ack():
    body = request.get_json(force=True) or {}
    items = None if body.get('all') is True else [(str(body.get('pcId') or ''), str(body.get('key') or ''))]
    n = pc_watch.acknowledge(items, _current_username())
    audit('PC_WATCH_ACK', target=None if items is None else items[0][0], details=f'{n}건' if items is None else items[0][1][:200])
    return jsonify(pc_watch.status())


@app.put('/api/pc-watch/settings')
@require_role('ADMIN')
@require_step_up
def api_pc_watch_settings():
    before = pc_watch.get_settings()
    after = pc_watch.set_settings(request.get_json(force=True) or {})
    flat = lambda s: {**s, 'blockExempt': ', '.join(s['blockExempt'])}
    audit('PC_WATCH_SETTINGS', details=_diff_str(flat(before), flat(after), tuple(after)) or '변경 없음')
    return jsonify(pc_watch.status())


@app.post('/api/pc-watch/block-preview')
@require_role('ADMIN')
def api_pc_watch_block_preview():
    """금지 프로그램 자동 종료를 켜거나 목록을 바꾸기 전에 어떤 프로그램이 종료되는지 보여준다(읽기만)."""
    try:
        return jsonify({'words': pc_watch.block_preview((request.get_json(force=True) or {}).get('words'))})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400


@app.put('/api/pc-agents/rollout')
@require_role('ADMIN')
@require_step_up
def api_pc_agents_rollout():
    body = request.get_json(force=True) or {}
    pilots = body.get('pilots')
    if pilots is not None and not isinstance(pilots, list):
        return jsonify({'error': '시험 PC 목록 형식이 올바르지 않습니다'}), 400
    r = pc_agents.set_rollout(_agent_exe_path(), body.get('pilotFirst'), pilots, body.get('approve') is True)
    audit('PC_AGENT_ROLLOUT', details=f"시험 먼저 {'켬' if r['pilotFirst'] else '끔'} · 시험 PC {len(r['pilots'])}대 · 전체 적용 {r['approved']}")
    return jsonify(pc_agents.version_summary(_agent_exe_path()))


@app.post('/api/pc-agent/update')
def api_pc_agent_update_download():
    """에이전트 자동 업데이트용 exe (설정 내장 없음 -- 설치된 PC는 config.json을 이미 갖고 있다).
    등록된 PC 토큰으로만 받을 수 있다."""
    body = request.get_json(silent=True) or {}
    pc_row = storage.find_pc_by_token(body.get('token'))
    if not pc_row:
        return jsonify({'error': 'unknown token'}), 404
    exe_path = _agent_exe_path()
    if not os.path.exists(exe_path):
        return jsonify({'error': 'no agent build'}), 404
    app_logger.info('PC 에이전트 업데이트 파일 전송: %s(%s)', pc_row.get('hostname'), request.remote_addr)
    return send_file(exe_path, mimetype='application/octet-stream', as_attachment=True,
                     download_name='InfraSightAgent.exe', max_age=0)


@app.get('/api/pc-agents/versions')
@require_role('VIEWER')
def api_pc_agents_versions():
    return jsonify(pc_agents.version_summary(_agent_exe_path()))


OVERVIEW_PC_ATTENTION = 5


@app.get('/api/pc-agents/overview')
@require_role('VIEWER')
def api_pc_agents_overview():
    """전체 현황 화면의 PC 에이전트 카드: 개수 요약 + 손봐야 할 PC 몇 대만 (500대여도 응답이 작게)."""
    ov = pc_security.overview()
    ver = pc_agents.version_summary(_agent_exe_path())
    online = sum(1 for p in ov['pcs'] if p['online'])
    bad = [p for p in ov['pcs'] if p['status'] in ('crit', 'warn')]
    bad.sort(key=lambda p: (p['status'] != 'crit', not p['online']))   # 위험 먼저, 그 안에서 켜진 PC 먼저
    return jsonify({
        'total': ov['counts']['total'], 'online': online, 'offline': ov['counts']['total'] - online,
        'security': {k: ov['counts'].get(k, 0) for k in ('good', 'warn', 'crit', 'unknown')},
        'latestVersion': ver['latestVersion'], 'outdated': ver['outdated'], 'needsManual': ver['needsManual'],
        'attentionTotal': len(bad),
        'attention': [{'hostname': p['hostname'], 'user': p['user'], 'ip': p['ip'], 'online': p['online'],
                       'status': p['status'],
                       'problems': [f['title'] for f in p['findings'] if f.get('level') in ('crit', 'warn')][:3]}
                      for p in bad[:OVERVIEW_PC_ATTENTION]]})


@app.put('/api/pc-agents/auto-update')
@require_role('ADMIN')
def api_pc_agents_auto_update():
    enabled = bool((request.get_json(force=True) or {}).get('enabled'))
    pc_agents.set_auto_update(enabled)
    audit('PC_AGENT_AUTO_UPDATE', details='켬' if enabled else '끔')
    return jsonify(pc_agents.version_summary(_agent_exe_path()))


@app.get('/api/pc-agents')
@require_role('VIEWER')
def api_pc_agents_list():
    items = pc_groups.annotate(pc_agents.list_summaries())
    build = pc_agents.latest_build(_agent_exe_path()) or {}     # PC 찾기 목록의 "구버전" 표시 기준
    return jsonify({'items': items, 'online': sum(1 for i in items if i['online']), 'total': len(items),
                    'latestVersion': build.get('version')})


# ---- PC 그룹 (부서·위치) -------------------------------------------------------
@app.get('/api/pc-groups')
@require_role('VIEWER')
def api_pc_groups_list():
    return jsonify(pc_groups.overview(pc_groups.annotate(pc_agents.list_summaries())))


@app.post('/api/pc-groups/preview')
@require_role('ADMIN')
def api_pc_groups_preview():
    try:
        return jsonify(pc_groups.preview(request.get_json(force=True) or {}, pc_groups.annotate(pc_agents.list_summaries())))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400


def _pc_group_save(group_id):
    try:
        fields = pc_groups.normalize(request.get_json(force=True) or {})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    if group_id is None and len(storage.pc_group_list()) >= pc_groups.MAX_GROUPS:
        return jsonify({'error': f'그룹은 {pc_groups.MAX_GROUPS}개까지 만들 수 있습니다'}), 400
    try:
        gid = storage.pc_group_save(group_id, fields)
    except sqlite3.IntegrityError:
        return jsonify({'error': '같은 이름의 그룹이 이미 있습니다'}), 400
    pc_groups.invalidate()
    audit('PC_GROUP_CREATE' if group_id is None else 'PC_GROUP_UPDATE', target=str(gid),
          details=f"{fields['name']} (IP 대역 {len(fields['cidrs'].split()) if fields['cidrs'] else 0}, "
                  f"이름 패턴 {len(fields['host_patterns'].split()) if fields['host_patterns'] else 0}, "
                  f"알림 메일 {len(fields['alert_emails'].split()) if fields['alert_emails'] else 0})")
    return jsonify(dict(pc_groups.overview(pc_groups.annotate(pc_agents.list_summaries())), savedId=gid))


@app.post('/api/pc-groups')
@require_role('ADMIN')
def api_pc_groups_create():
    return _pc_group_save(None)


@app.put('/api/pc-groups/<int:group_id>')
@require_role('ADMIN')
def api_pc_groups_update(group_id):
    if not any(g['id'] == group_id for g in storage.pc_group_list()):
        return jsonify({'error': 'not found'}), 404
    return _pc_group_save(group_id)


@app.delete('/api/pc-groups/<int:group_id>')
@require_role('ADMIN')
def api_pc_groups_delete(group_id):
    g = next((g for g in storage.pc_group_list() if g['id'] == group_id), None)
    if not g:
        return jsonify({'error': 'not found'}), 404
    storage.pc_group_delete(group_id)
    pc_groups.invalidate()
    audit('PC_GROUP_DELETE', target=str(group_id), details=g['name'])
    return jsonify(pc_groups.overview(pc_groups.annotate(pc_agents.list_summaries())))


@app.put('/api/pc-groups/tray-default')
@require_role('ADMIN')
def api_pc_groups_tray_default():
    """PC 상태 아이콘 기본값 (그룹이 "기본 따름"이거나 그룹 없는 PC). PC는 다음 보고(1분 안)에 반영."""
    enabled = bool((request.get_json(force=True) or {}).get('enabled'))
    pc_groups.set_tray_default(enabled)
    audit('PC_TRAY_DEFAULT', details='켬' if enabled else '끔')
    return jsonify(pc_groups.overview(pc_groups.annotate(pc_agents.list_summaries())))


@app.post('/api/pc-groups/assign')
@require_role('OPERATOR')
def api_pc_groups_assign():
    """PC 그룹 직접 지정: groupId 숫자=그 그룹, 0=그룹 없음, null=자동 배정(IP/이름 규칙)으로 되돌림."""
    body = request.get_json(force=True) or {}
    ids = body.get('ids')
    if not isinstance(ids, list) or not ids:
        return jsonify({'error': '그룹을 정할 PC를 골라주세요'}), 400
    gid = body.get('groupId')
    if gid is not None:
        try:
            gid = int(gid)
        except (TypeError, ValueError):
            return jsonify({'error': 'groupId가 올바르지 않습니다'}), 400
        if gid != 0 and not any(g['id'] == gid for g in storage.pc_group_list()):
            return jsonify({'error': '없는 그룹입니다'}), 400
    known = {p['id'] for p in storage.list_pc_agents()}
    targets = [str(i) for i in ids[:2000] if str(i) in known]
    n = storage.pc_set_group(targets, gid)
    label = '자동 배정' if gid is None else ('그룹 없음' if gid == 0 else
                                         next(g['name'] for g in storage.pc_group_list() if g['id'] == gid))
    audit('PC_GROUP_ASSIGN', target=label, details=f'{n}대')
    return jsonify({'ok': True, 'count': n})


@app.get('/api/pc-agents/setup')
@require_role('ADMIN')
def api_pc_agents_setup():
    key = storage.get_pc_enroll_key()
    cur = _pc_install_code()
    return jsonify({'installerUrl': f"http://{storage.get_lan_ip()}:{PORT}/download/pc-agent/{key}",
                    'installerPath': f'/download/pc-agent/{key}',
                    'shortUrl': f"http://{storage.get_lan_ip()}:{PORT}/agent",
                    'installCode': {'code': cur['code'], 'expiresAt': cur['expiresAt']} if cur else None})


@app.post('/api/pc-agents/rotate-key')
@require_role('ADMIN')
@require_step_up
def api_pc_agents_rotate_key():
    storage.rotate_pc_enroll_key()
    storage.set_setting(PC_INSTALL_CODE_KEY, 'null')
    audit('PC_AGENT_ENROLL_KEY_ROTATE')
    return api_pc_agents_setup()


@app.get('/api/pc-agents/<pc_id>')
@require_role('VIEWER')
def api_pc_agent_detail(pc_id):
    row = storage.load_pc_agent(pc_id)
    if not row:
        return jsonify({'error': 'not found'}), 404
    return jsonify(pc_agents.pc_detail(row))


@app.post('/api/pc-agents/<pc_id>/check')
@require_role('OPERATOR')
def api_pc_agent_request_check(pc_id):
    if not storage.load_pc_agent(pc_id):
        return jsonify({'error': 'not found'}), 404
    pc_agents.request_check(pc_id)
    audit('PC_AGENT_CHECK_REQUEST', target=pc_id)
    return jsonify({'ok': True, 'message': 'PC가 다음 보고(최대 1분) 때 전체 점검을 실행합니다.'})


@app.post('/api/pc-agents/check-bulk')
@require_role('OPERATOR')
def api_pc_agent_request_check_bulk():
    """PC 보안 현황에서 걸러 낸 여러 PC에 한꺼번에 "지금 점검" 요청 (500대 규모 운영)."""
    ids = (request.get_json(force=True) or {}).get('ids')
    if not isinstance(ids, list) or not ids:
        return jsonify({'error': '점검할 PC를 골라주세요'}), 400
    known = {p['id'] for p in storage.list_pc_agents()}
    targets = [str(i) for i in ids[:2000] if str(i) in known]
    for pc_id in targets:
        pc_agents.request_check(pc_id)
    audit('PC_AGENT_CHECK_REQUEST_BULK', details=f'{len(targets)}대')
    return jsonify({'ok': True, 'count': len(targets)})


@app.get('/api/pc-security')
@require_role('VIEWER')
def api_pc_security_overview():
    """PC 보안 현황 화면: PC별 보안 상태/점수/위반 항목 + 요약."""
    ov = pc_security.overview()
    pc_groups.annotate(ov['pcs'])
    return jsonify(ov)


@app.put('/api/pc-security/policy')
@require_role('ADMIN')
@require_step_up
def api_pc_security_set_policy():
    try:
        policy = pc_security.normalize_policy(request.get_json(force=True) or {})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    before = pc_security.get_policy()
    pc_security.set_policy(policy)
    keys = ('sigMaxDays', 'updateMaxDays', 'requireBitlocker', 'forbiddenPrograms', 'alertOnCrit')
    flat = lambda p: {k: (', '.join(p[k]) if isinstance(p.get(k), list) else p.get(k)) for k in keys}
    audit('PC_SECURITY_POLICY_CHANGED', details=_diff_str(flat(before), flat(policy), keys) or '변경 없음')
    summary = pc_security.reassess_all()
    return jsonify({'ok': True, 'policy': policy, 'reassessed': summary})


# ---- 네트워크 보안 (제로 트러스트 C/D/E, 2026-12-18) ----
@app.get('/api/netsec/devices')
@require_role('VIEWER')
def api_netsec_devices():
    return jsonify(netsec.list_devices())


@app.post('/api/netsec/devices/<mac>/approve')
@require_role('OPERATOR')
def api_netsec_approve(mac):
    body = request.get_json(silent=True) or {}
    try:
        m = netsec.approve(mac, _current_username(), body.get('note'))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except LookupError as e:
        return jsonify({'error': str(e)}), 404
    audit('NAC_DEVICE_APPROVED', target=m, details=(body.get('note') or '')[:200] or None)
    return jsonify({'ok': True})


@app.post('/api/netsec/devices/approve-all')
@require_role('ADMIN')
@require_step_up
def api_netsec_approve_all():
    macs = netsec.approve_all_new(_current_username())
    audit('NAC_DEVICE_APPROVED_ALL', details=f'{len(macs)}대')
    return jsonify({'ok': True, 'count': len(macs)})


@app.delete('/api/netsec/devices/<mac>')
@require_role('ADMIN')
def api_netsec_forget(mac):
    try:
        ok = netsec.forget(mac)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    if not ok:
        return jsonify({'error': 'not found'}), 404
    audit('NAC_DEVICE_FORGOTTEN', target=mac)
    return jsonify({'ok': True})


@app.put('/api/netsec/settings')
@require_role('ADMIN')
@require_step_up
def api_netsec_settings():
    body = request.get_json(force=True) or {}
    before = netsec.get_settings()
    try:
        after = netsec.normalize_settings(body, before)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    netsec.set_settings(after)
    if body.get('restartLearning'):
        after = netsec.restart_learning()
    keys = ('enabled', 'alert', 'learnHours')
    audit('NAC_SETTINGS_CHANGED', details=(_diff_str(before, after, keys) or '변경 없음') +
          (' / 학습 기간 다시 시작' if body.get('restartLearning') else ''))
    return jsonify({'ok': True, 'settings': after, **netsec.learning_state()})


def _quarantine_target_mac(body):
    if body.get('pcId'):
        pc = storage.load_pc_agent(str(body['pcId']))
        if not pc or not pc.get('mac'):
            raise netsec.QuarantineError('이 PC의 MAC 주소를 모릅니다 (PC 에이전트가 MAC을 보고한 적 없음)')
        return pc['mac']
    return body.get('mac') or ''


@app.get('/api/netsec/quarantine')
@require_role('VIEWER')
def api_netsec_quarantine_list():
    return jsonify({'items': netsec.quarantine_list()})


@app.post('/api/netsec/quarantine/preview')
@require_role('ADMIN')
def api_netsec_quarantine_preview():
    body = request.get_json(force=True) or {}
    try:
        plan = netsec.quarantine_plan(_quarantine_target_mac(body), request.remote_addr)
    except netsec.QuarantineError as e:
        return jsonify({'error': str(e)}), 400
    return jsonify(plan)


@app.post('/api/netsec/quarantine')
@require_role('ADMIN')
@require_step_up
def api_netsec_quarantine():
    """기기가 꽂힌 스위치 포트를 꺼서 네트워크에서 떼어낸다 (장비 화면의 포트 차단과 같은 경로)."""
    body = request.get_json(force=True) or {}
    reason = str(body.get('reason') or '').strip()[:200]
    try:
        plan = netsec.quarantine_plan(_quarantine_target_mac(body), request.remote_addr)
    except netsec.QuarantineError as e:
        return jsonify({'error': str(e)}), 400
    qid, error = _shut_for_quarantine(plan, reason)
    if error:
        return error
    return jsonify({'ok': True, 'id': qid, **plan})


def _shut_for_quarantine(plan, reason):
    """계획된 포트를 끄고 격리로 기록한다 -> (격리 번호, 오류 응답). 직접 격리와 제안 승인이 같이 쓴다."""
    device_row = storage.load_device(plan['deviceId'])
    if not device_row:
        return None, (jsonify({'error': '스위치를 찾지 못했습니다'}), 404)
    try:
        device_control.shutdown_interface(device_row, _control_profile_name(device_row), plan['ifName'])
    except device_control.DeviceControlError as e:
        audit('QUARANTINE_FAILED', target=plan['mac'], details=f"{plan['deviceName']} {plan['ifName']}: {e}")
        return None, (jsonify({'error': f'포트를 끄지 못했습니다: {e}'}), 400)
    _patch_interface_admin_status(plan['deviceId'], plan['ifName'], admin_up=False)
    _force_extended_repoll(plan['deviceId'])
    qid = netsec.record_quarantine(plan, reason, _current_username())
    audit('QUARANTINE', target=plan['mac'], details=f"{plan['deviceName']} {plan['ifName']}" + (f' / {reason}' if reason else ''))
    return qid, None


# ---- 위험 PC 격리 제안 (제로 트러스트 2단계, 2026-12-20) ----
@app.get('/api/netsec/proposals')
@require_role('VIEWER')
def api_quarantine_proposals():
    return jsonify(quarantine_proposals.overview())


@app.put('/api/netsec/proposals/settings')
@require_role('ADMIN')
@require_step_up
def api_quarantine_proposal_settings():
    before = quarantine_proposals.get_settings()
    try:
        after = quarantine_proposals.normalize_settings(request.get_json(force=True))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    quarantine_proposals.set_settings(after)
    flat = lambda s: {**s, 'kinds': ', '.join(s['kinds'])}
    audit('QUARANTINE_PROPOSAL_SETTINGS', details=_diff_str(flat(before), flat(after), tuple(after)) or '변경 없음')
    return jsonify({'ok': True, 'settings': after})


@app.post('/api/netsec/proposals/<int:pid>/preview')
@require_role('ADMIN')
def api_quarantine_proposal_preview(pid):
    p = quarantine_proposals.get(pid)
    if not p or p['status'] != 'open':
        return jsonify({'error': '이미 처리된 제안입니다'}), 404
    try:
        return jsonify(netsec.quarantine_plan(p['mac'], request.remote_addr))
    except netsec.QuarantineError as e:
        return jsonify({'error': str(e)}), 400


@app.post('/api/netsec/proposals/<int:pid>/approve')
@require_role('ADMIN')
@require_step_up
def api_quarantine_proposal_approve(pid):
    """body: 관리자가 확인한 계획 {deviceId, ifName, otherMacs}. 그 사이 PC가 다른 포트로 옮겨 갔거나 같은 포트에
    기기가 늘었으면 끄지 않고 다시 확인하게 한다."""
    body = request.get_json(force=True) or {}
    me = _current_username()
    if not quarantine_proposals.claim(pid, me):
        return jsonify({'error': '이미 처리된 제안입니다'}), 404
    p, done = quarantine_proposals.get(pid), False
    try:
        if not quarantine_proposals.current_dangers(p['pc_id']):
            quarantine_proposals.resolved(p)
            done = True
            return jsonify({'error': '그 사이 위험이 해결되어 격리하지 않았습니다'}), 409
        try:
            plan = netsec.quarantine_plan(p['mac'], request.remote_addr)
        except netsec.QuarantineError as e:
            return jsonify({'error': str(e)}), 400
        if (plan['deviceId'], plan['ifName']) != (body.get('deviceId'), body.get('ifName')) or set(plan['otherMacs']) - set(body.get('otherMacs') or []):
            return jsonify({'error': '확인하신 뒤에 이 PC의 연결 위치나 같은 포트의 기기가 바뀌었습니다. 다시 확인해주세요'}), 409
        qid, error = _shut_for_quarantine(plan, '격리 제안 승인: ' + ', '.join(json.loads(p['reasons']))[:180])
        if error:
            return error
        quarantine_proposals.approved(p, me, qid)
        done = True
        return jsonify({'ok': True, 'id': qid, **plan})
    finally:
        if not done:
            quarantine_proposals.unclaim(pid)


@app.post('/api/netsec/proposals/<int:pid>/dismiss')
@require_role('ADMIN')
def api_quarantine_proposal_dismiss(pid):
    period = (request.get_json(force=True) or {}).get('period')
    try:
        p = quarantine_proposals.dismiss(pid, _current_username(), period)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    if not p:
        return jsonify({'error': '이미 처리된 제안입니다'}), 404
    audit('QUARANTINE_PROPOSAL_DISMISSED', target=p['label'], details={'1d': '하루', '7d': '7일', 'forever': '계속'}[period])
    return jsonify({'ok': True})


@app.post('/api/netsec/proposals/<int:pid>/undo-dismiss')
@require_role('ADMIN')
def api_quarantine_proposal_undo(pid):
    p = quarantine_proposals.undo_dismiss(pid)
    if not p:
        return jsonify({'error': '보류 중인 제안이 아닙니다'}), 404
    audit('QUARANTINE_PROPOSAL_DISMISS_UNDONE', target=p['label'])
    return jsonify({'ok': True})


@app.post('/api/netsec/quarantine/<int:qid>/release')
@require_role('ADMIN')
@require_step_up
def api_netsec_quarantine_release(qid):
    body = request.get_json(silent=True) or {}
    q = storage.quarantine_get(qid)
    if not q or q['status'] != 'active':
        return jsonify({'error': '격리 중인 항목이 아닙니다'}), 404
    device_row = storage.load_device(q['device_id'])
    if device_row:
        try:
            device_control.bring_up_interface(device_row, _control_profile_name(device_row), q['if_name'])
        except device_control.DeviceControlError as e:
            audit('QUARANTINE_RELEASE_FAILED', target=q['mac'], details=f"{q['if_name']}: {e}")
            return jsonify({'error': f'포트를 다시 켜지 못했습니다: {e}'}), 400
        _patch_interface_admin_status(q['device_id'], q['if_name'], admin_up=True)
        _force_extended_repoll(q['device_id'])
    netsec.record_release(q, _current_username(), approve_after=bool(body.get('approve')))
    audit('QUARANTINE_RELEASED', target=q['mac'], details=f"{q['if_name']}" + (' / 허용 목록에 추가' if body.get('approve') else '')
          + ('' if device_row else ' / 스위치가 삭제돼 기록만 해제'))
    return jsonify({'ok': True})


@app.get('/api/netsec/snmp')
@require_role('VIEWER')
def api_netsec_snmp():
    return jsonify(netsec.snmp_overview())


@app.get('/api/netsec/config-audit')
@require_role('VIEWER')
def api_netsec_config_audit():
    return jsonify(config_audit.overview())


@app.get('/api/netsec/threats')
@require_role('VIEWER')
def api_threats():
    return jsonify(threat_ip.status(admin=session.get('role') == 'ADMIN'))


@app.put('/api/netsec/threats/settings')
@require_role('ADMIN')
@require_step_up
def api_threats_settings():
    body = request.get_json(force=True) or {}
    before = threat_ip.status()
    after = {'public': bool(body.get('public')), 'alert': bool(body.get('alert'))}
    threat_ip.set_settings(**after)
    audit('THREAT_IP_SETTINGS', details=_diff_str(before, after, ('public', 'alert')) or '변경 없음')
    return jsonify(threat_ip.status(admin=True))


@app.post('/api/netsec/threats/update')
@require_role('ADMIN')
def api_threats_update():
    if not threat_ip.status()['public']:
        return jsonify({'error': '공개 목록 사용을 먼저 켜주세요'}), 400
    if threat_ip.start():
        audit('THREAT_IP_UPDATE')
    return jsonify(threat_ip.status(admin=True))


@app.put('/api/netsec/threats/manual')
@require_role('ADMIN')
@require_step_up
def api_threats_manual():
    try:
        n = threat_ip.save_manual((request.get_json(force=True) or {}).get('text'))
    except threat_ip.ThreatError as e:
        return jsonify({'error': str(e)}), 400
    audit('THREAT_IP_MANUAL', details=f'{n}개')
    return jsonify(threat_ip.status(admin=True))


@app.put('/api/netsec/threats/ignore/<ip>')
@require_role('ADMIN')
@require_step_up
def api_threats_ignore(ip):
    reason = str((request.get_json(force=True) or {}).get('reason') or '').strip()
    try:
        ip = threat_ip.set_ignored(ip, _current_username(), reason or None)
    except threat_ip.ThreatError as e:
        return jsonify({'error': str(e)}), 400
    audit('THREAT_IP_IGNORE' if reason else 'THREAT_IP_UNIGNORE', target=ip, details=reason[:200] or None)
    return jsonify(threat_ip.status(admin=True))


@app.delete('/api/pc-agents/<pc_id>')
@require_role('ADMIN')
@require_step_up
def api_pc_agent_delete(pc_id):
    if not storage.load_pc_agent(pc_id):
        return jsonify({'error': 'not found'}), 404
    storage.delete_pc_agent(pc_id)
    pc_agents.forget(pc_id)
    audit('PC_AGENT_DELETE', target=pc_id)
    return jsonify({'ok': True})


@app.get('/api/pc-insights')
@require_role('VIEWER')
def api_pc_insights():
    """3단계: 지금 이상이 있는 PC 목록과 여러 PC 동시 이상 묶음(collector/pc_correlate.py)."""
    return jsonify(pc_correlate.cached_analyze())


@app.get('/api/pc-locate')
@require_role('VIEWER')
def api_pc_locate():
    """PC 찾기 1단계 (collector/pc_locator.py 참고): IP / PC 이름 / MAC으로
    연결된 스위치·포트와 그 포트·상위 구간 상태, 판정을 돌려준다. 읽기 전용
    (서버에서 대상 IP로 ping 1회, DNS 조회만 함)."""
    q = (request.args.get('q') or '').strip()[:100]
    # 3단계: at=<epoch ms>이면 그 시각 기준(지나간 시점 조회)
    try:
        at_ms = int(request.args.get('at')) if request.args.get('at') else None
    except ValueError:
        return jsonify({'query': q, 'error': '시각 형식이 잘못되었습니다.'}), 400
    try:
        return jsonify(pc_locator.locate(q, at_ms=at_ms))
    except Exception as e:
        app_logger.exception('pc-locate failed for %s', safe_log_value(q))
        return jsonify({'query': q, 'error': f'조회 중 오류가 발생했습니다: {type(e).__name__}'}), 500


# ------------------------------------------------------------------- 4-3 --
# NetFlow/sFlow traffic analysis. Read-only (VIEWER, like /api/state) --
# nothing here writes anything; collector/flow_listener.py's UDP threads and
# the 60s flush job in collector/scheduler.py are what populate the data
# these endpoints read.
_FLOW_RANGE_MS = {'1h': 3600_000, '6h': 6 * 3600_000, '24h': 24 * 3600_000, '7d': 7 * 24 * 3600_000}
# Coarser buckets for a longer range -- a 7-day chart at 1-minute resolution
# would be 10k points for no visual benefit over hourly.
_FLOW_RANGE_BUCKET_MS = {'1h': 60_000, '6h': 5 * 60_000, '24h': 15 * 60_000, '7d': 60 * 60_000}


def _flow_range_params():
    range_key = request.args.get('range') or '1h'
    if range_key not in _FLOW_RANGE_MS:
        range_key = '1h'
    since_ms = int(time.time() * 1000) - _FLOW_RANGE_MS[range_key]
    device_id = (request.args.get('deviceId') or '').strip() or None
    return since_ms, device_id, _FLOW_RANGE_BUCKET_MS[range_key]


@app.get('/api/flow/status')
@require_role('VIEWER')
def api_flow_status():
    return jsonify({'exporters': storage.load_flow_status(),
                     'netflowPort': storage.NETFLOW_PORT, 'sflowPort': storage.SFLOW_PORT})


@app.get('/api/flow/summary')
@require_role('VIEWER')
def api_flow_summary():
    since_ms, device_id, _ = _flow_range_params()
    return jsonify(storage.load_flow_summary(device_id, since_ms))


@app.get('/api/flow/timeseries')
@require_role('VIEWER')
def api_flow_timeseries():
    since_ms, device_id, bucket_ms = _flow_range_params()
    return jsonify({'points': storage.load_flow_timeseries(device_id, since_ms, bucket_ms)})


@app.get('/api/flow/protocols')
@require_role('VIEWER')
def api_flow_protocols():
    since_ms, device_id, _ = _flow_range_params()
    return jsonify({'protocols': storage.load_flow_protocols(device_id, since_ms)})


@app.get('/api/flow/top-talkers')
@require_role('VIEWER')
def api_flow_top_talkers():
    since_ms, device_id, _ = _flow_range_params()
    limit = validation.clamp_int(request.args.get('limit'), 1, 50, default=10)
    return jsonify({'pairs': storage.load_flow_top_pairs(device_id, since_ms, limit)})


@app.get('/api/settings/smtp')
@require_role('OPERATOR')
def api_get_smtp_settings():
    return jsonify(storage.get_smtp_config_public())


@app.put('/api/settings/smtp')
@require_role('OPERATOR')
def api_set_smtp_settings():
    body = request.get_json(force=True)
    host = (body.get('host') or '').strip()
    port = body.get('port')
    username = (body.get('username') or '').strip()
    alert_to = (body.get('alertTo') or '').strip() or username
    if not host or not port or not username:
        return jsonify({'error': 'host, port, username은 필수입니다'}), 400
    if not validation.is_valid_host(host):
        return jsonify({'error': 'host 형식이 올바르지 않습니다'}), 400
    if not validation.is_valid_port(port):
        return jsonify({'error': 'port는 1~65535 사이의 숫자여야 합니다'}), 400
    if not validation.is_valid_email_list(alert_to):
        return jsonify({'error': f'수신 이메일 형식이 올바르지 않습니다 (쉼표로 구분해 최대 {validation.MAX_ALERT_EMAIL_RECIPIENTS}명)'}), 400
    if body.get('minSeverity') not in (None, 'warn', 'crit'):
        return jsonify({'error': 'minSeverity는 warn 또는 crit이어야 합니다'}), 400
    storage.set_smtp_config(
        host=host, port=port, username=username, password=body.get('password') or None,
        use_tls=bool(body.get('useTls', True)), alert_to=alert_to,
        enabled=bool(body.get('enabled', True)), min_severity=body.get('minSeverity') or 'crit',
    )
    audit('SET_SMTP_SETTINGS', details=f"{username}@{host}:{port}")
    return jsonify({'ok': True})


@app.post('/api/settings/smtp/test')
@require_role('OPERATOR')
def api_test_smtp():
    cfg = storage.get_smtp_config()
    if not cfg:
        return jsonify({'error': 'SMTP 설정이 완료되지 않았거나 비활성화 상태입니다'}), 400
    from alerts.email_channel import EmailChannel
    channel = EmailChannel(cfg['host'], cfg['port'], cfg['username'], cfg['password'], cfg['use_tls'])
    ok, err = channel.send(cfg['alert_to'], '[InfraSight] 테스트 알림',
                            'InfraSight 알림 설정이 정상적으로 동작합니다.')
    # 1-2: the manual test button is a single attempt (no retry) -- a user
    # clicking "테스트 발송" wants an immediate pass/fail, not a silent 30s
    # wait while 3 attempts run. Still logged to the same history as the
    # real incident-alert path so "실패 상황의 로그 확인" covers both.
    storage.record_email_alert(int(time.time() * 1000), 'info', 'InfraSight', '테스트 알림 발송',
                                cfg['alert_to'], 'success' if ok else 'failed', None if ok else err, 1)
    # The raw smtplib/SSL error can echo back connection internals (and in
    # principle the account being used) -- keep it in the audit log for the
    # admin to look up server-side, not in the HTTP response body.
    audit('TEST_SMTP', details='ok' if ok else f'failed: {err}')
    if not ok:
        return jsonify({'error': 'SMTP 발송에 실패했습니다. 감사 로그에서 자세한 내용을 확인하세요.'}), 502
    return jsonify({'ok': True})


@app.get('/api/settings/smtp/log')
@require_role('OPERATOR')
def api_smtp_alert_log():
    """1-2: every email alert attempt (장애 알림 + 수동 테스트 발송), success
    and failure alike -- what "알림 성공·실패 로그 저장" means in the UI.
    `error` here is smtplib's own exception text (e.g. "535 Authentication
    failed"), never the password we sent -- same content already stored in
    the audit log for TEST_SMTP, just queryable per-attempt here."""
    return jsonify({'log': storage.load_email_alert_log(limit=100)})


# ---------------------------------------------------------- 2-4 알림 채널 --
def _webhook_settings_endpoints(prefix, channel_label, channel_cls_path):
    """Generic single-webhook channel (one URL + enabled + minSeverity),
    currently just Slack -- this registers the 3 routes for one prefix
    instead of writing the same handler by hand."""

    def get_settings():
        return jsonify(storage.get_webhook_config_public(prefix))

    def set_settings():
        body = request.get_json(force=True)
        url = (body.get('url') or '').strip() or None
        if url and not validation.is_valid_webhook_url(url):
            return jsonify({'error': 'Webhook URL은 https:// 로 시작하는 올바른 주소여야 합니다'}), 400
        if not url and not storage.get_webhook_config_public(prefix)['urlSet']:
            return jsonify({'error': 'Webhook URL을 입력해주세요'}), 400
        if body.get('minSeverity') not in (None, 'warn', 'crit'):
            return jsonify({'error': 'minSeverity는 warn 또는 crit이어야 합니다'}), 400
        storage.set_webhook_config(prefix, url=url, enabled=bool(body.get('enabled', True)),
                                    min_severity=body.get('minSeverity') or 'crit')
        audit(f'SET_{prefix.upper()}_SETTINGS')
        return jsonify({'ok': True})

    def test_send():
        cfg = storage.get_webhook_config(prefix)
        if not cfg:
            return jsonify({'error': f'{channel_label} 설정이 완료되지 않았거나 비활성화 상태입니다'}), 400
        module_name, cls_name = channel_cls_path.rsplit('.', 1)
        import importlib
        channel_cls = getattr(importlib.import_module(module_name), cls_name)
        ok, err = channel_cls().send(cfg['url'], '[InfraSight] 테스트 알림',
                                      'InfraSight 알림 설정이 정상적으로 동작합니다.')
        audit(f'TEST_{prefix.upper()}', details='ok' if ok else f'failed: {err}')
        if not ok:
            return jsonify({'error': f'{channel_label} 발송에 실패했습니다. 감사 로그에서 자세한 내용을 확인하세요.'}), 502
        return jsonify({'ok': True})

    # Flask derives each endpoint's name from the view function's __name__ by
    # default -- since get_settings/set_settings/test_send are redefined
    # fresh (but identically named) on every call to this helper, an
    # explicit endpoint= per route is required or a second call for another
    # channel would collide with this one and Flask would refuse to start.
    app.get(f'/api/settings/{prefix}', endpoint=f'{prefix}_get_settings')(require_role('OPERATOR')(get_settings))
    app.put(f'/api/settings/{prefix}', endpoint=f'{prefix}_set_settings')(require_role('OPERATOR')(set_settings))
    app.post(f'/api/settings/{prefix}/test', endpoint=f'{prefix}_test_send')(require_role('OPERATOR')(test_send))


_webhook_settings_endpoints('slack', 'Slack', 'alerts.slack_channel.SlackChannel')


@app.get('/api/settings/kakao')
@require_role('OPERATOR')
def api_get_kakao_settings():
    return jsonify(storage.get_kakao_config_public())


@app.put('/api/settings/kakao')
@require_role('OPERATOR')
def api_set_kakao_settings():
    body = request.get_json(force=True)
    rest_api_key = (body.get('restApiKey') or '').strip() or None
    client_secret = (body.get('clientSecret') or '').strip() or None
    if rest_api_key and len(rest_api_key) > 100:
        return jsonify({'error': 'REST API 키는 100자 이하여야 합니다'}), 400
    if client_secret and len(client_secret) > 100:
        return jsonify({'error': 'Client Secret은 100자 이하여야 합니다'}), 400
    if not rest_api_key and not storage.get_kakao_config_public()['restApiKeySet']:
        return jsonify({'error': 'REST API 키를 입력해주세요'}), 400
    if body.get('minSeverity') not in (None, 'warn', 'crit'):
        return jsonify({'error': 'minSeverity는 warn 또는 crit이어야 합니다'}), 400
    storage.set_kakao_config(bool(body.get('enabled', False)), rest_api_key, client_secret,
                              body.get('minSeverity') or 'crit')
    audit('SET_KAKAO_SETTINGS')
    return jsonify({'ok': True})


@app.get('/api/settings/kakao/redirect-uri')
@require_role('OPERATOR')
def api_kakao_redirect_uri():
    # The exact value the admin needs to register as a Redirect URI in the
    # Kakao Developers console -- computed from whatever host they're
    # currently viewing this settings page through (localhost vs. the LAN
    # IP give different values, and Kakao requires an exact match), rather
    # than guessed at or hardcoded.
    return jsonify({'redirectUri': request.url_root.rstrip('/') + '/api/kakao/callback'})


@app.get('/api/kakao/authorize')
@require_role('ADMIN')
def api_kakao_authorize():
    rest_api_key = storage.get_setting('kakao_rest_api_key')
    if not rest_api_key:
        return jsonify({'error': 'REST API 키를 먼저 저장해주세요'}), 400
    redirect_uri = request.url_root.rstrip('/') + '/api/kakao/callback'
    params = {
        'response_type': 'code',
        'client_id': rest_api_key,
        'redirect_uri': redirect_uri,
        'scope': 'talk_message',
    }
    return redirect(f'https://kauth.kakao.com/oauth/authorize?{urllib.parse.urlencode(params)}')


@app.get('/api/kakao/callback')
@require_role('ADMIN')
def api_kakao_callback():
    # kakaoReason: a short, human-readable reason appended to the redirect so
    # the frontend can show it directly -- the status text used to just say
    # "감사 로그를 확인하세요" (check the audit log), but there's no screen in
    # this app that actually shows the audit log, so that instruction sent
    # the admin nowhere. The full detail still goes to audit() for anyone
    # who DOES query the DB directly; this is just the user-facing summary.
    code = request.args.get('code')
    oauth_error = request.args.get('error')
    if oauth_error or not code:
        audit('KAKAO_OAUTH_CALLBACK', details=f"failed: {oauth_error or 'no code'}")
        reason = '카카오 로그인 화면에서 취소하셨습니다' if oauth_error == 'access_denied' else (oauth_error or '인가 코드를 받지 못했습니다')
        return redirect(f'/?kakaoAuth=error&kakaoReason={urllib.parse.quote(reason)}')
    redirect_uri = request.url_root.rstrip('/') + '/api/kakao/callback'
    rest_api_key = storage.get_setting('kakao_rest_api_key')
    client_secret = storage.get_credential(storage.SMTP_SYSTEM_ID, 'kakao_client_secret')
    params = {
        'grant_type': 'authorization_code',
        'client_id': rest_api_key,
        'redirect_uri': redirect_uri,
        'code': code,
    }
    if client_secret:
        params['client_secret'] = client_secret
    try:
        req = urllib.request.Request(
            'https://kauth.kakao.com/oauth/token',
            data=urllib.parse.urlencode(params).encode('utf-8'),
            headers={'Content-Type': 'application/x-www-form-urlencoded'}, method='POST')
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode('utf-8'))
        storage.set_kakao_tokens(data['access_token'], data.get('refresh_token'), data.get('expires_in', 21599))
        audit('KAKAO_OAUTH_CALLBACK', details='ok')
        return redirect('/?kakaoAuth=success')
    except urllib.error.HTTPError as e:
        # The raw Kakao error body can include request details -- keep it in
        # the audit log for the admin to look up server-side, same pattern as
        # TEST_SMTP's smtplib error, not in the redirect URL. Kakao's token
        # endpoint returns {"error":"...","error_description":"..."} on
        # failure -- error_description is the actually useful, specific part
        # (e.g. "redirect_uri mismatch") so that's what's surfaced, not the
        # generic HTTP status.
        detail = e.read().decode('utf-8', 'replace')[:300]
        audit('KAKAO_OAUTH_CALLBACK', details=f"failed: HTTP {e.code}: {detail}")
        reason = detail
        try:
            kakao_err = json.loads(detail)
            reason = kakao_err.get('error_description') or kakao_err.get('error') or detail
        except (ValueError, AttributeError):
            pass
        return redirect(f'/?kakaoAuth=error&kakaoReason={urllib.parse.quote(reason[:200])}')
    except Exception as e:
        audit('KAKAO_OAUTH_CALLBACK', details=f"failed: {type(e).__name__}: {e}")
        return redirect(f'/?kakaoAuth=error&kakaoReason={urllib.parse.quote(str(e)[:200])}')


@app.post('/api/settings/kakao/test')
@require_role('OPERATOR')
def api_test_kakao():
    cfg = storage.get_kakao_config()
    if not cfg:
        return jsonify({'error': '카카오 설정이 완료되지 않았거나 비활성화 상태이거나, 계정이 연결되지 않았습니다'}), 400
    from alerts.kakao_channel import KakaoChannel
    ok, err, new_tokens = KakaoChannel().send(cfg, '[InfraSight] 테스트 알림',
                                               'InfraSight 알림 설정이 정상적으로 동작합니다.')
    if new_tokens:
        storage.set_kakao_tokens(new_tokens['access_token'], new_tokens.get('refresh_token'), new_tokens['expires_in'])
    audit('TEST_KAKAO', details='ok' if ok else f'failed: {err}')
    if not ok:
        return jsonify({'error': '카카오톡 발송에 실패했습니다. 감사 로그에서 자세한 내용을 확인하세요.'}), 502
    return jsonify({'ok': True})


@app.post('/api/settings/kakao/disconnect')
@require_role('ADMIN')
def api_kakao_disconnect():
    storage.disconnect_kakao()
    audit('KAKAO_DISCONNECT')
    return jsonify({'ok': True})


@app.get('/api/settings/sms')
@require_role('OPERATOR')
def api_get_sms_settings():
    return jsonify(storage.get_sms_config_public())


@app.put('/api/settings/sms')
@require_role('OPERATOR')
def api_set_sms_settings():
    # SMS도 Kakao와 같은 이유로 구조만 제공한다: 실제 발송에는 유료 SMS 게이트웨이
    # 계정(API 키)과, 국내 기준 사전 등록된 발신번호가 필요하다.
    body = request.get_json(force=True)
    provider = (body.get('provider') or '').strip()
    sender_number = (body.get('senderNumber') or '').strip()
    if len(provider) > 60 or len(sender_number) > 20:
        return jsonify({'error': '입력값이 너무 깁니다'}), 400
    storage.set_sms_config(bool(body.get('enabled', False)), provider, sender_number, body.get('apiKey') or None)
    audit('SET_SMS_SETTINGS')
    return jsonify({'ok': True})


@app.get('/api/settings/kakaobiz')
@require_role('OPERATOR')
def api_get_kakaobiz_settings():
    return jsonify(storage.get_kakaobiz_config_public())


@app.put('/api/settings/kakaobiz')
@require_role('OPERATOR')
def api_set_kakaobiz_settings():
    body = request.get_json(force=True)
    api_key = (body.get('apiKey') or '').strip() or None
    api_secret = (body.get('apiSecret') or '').strip() or None
    pf_id = (body.get('pfId') or '').strip() or None
    template_id = (body.get('templateId') or '').strip() or None
    sender_number = (body.get('senderNumber') or '').strip() or None
    for label, val in (('API 키', api_key), ('API Secret', api_secret), ('발신 프로필 키(pfId)', pf_id),
                        ('템플릿 ID', template_id)):
        if val and len(val) > 100:
            return jsonify({'error': f'{label}는 100자 이하여야 합니다'}), 400
    if sender_number and len(sender_number) > 20:
        return jsonify({'error': '발신번호는 20자 이하여야 합니다'}), 400
    existing = storage.get_kakaobiz_config_public()
    if not api_key and not existing['apiKeySet']:
        return jsonify({'error': 'API 키를 입력해주세요'}), 400
    if not pf_id and not existing['pfId']:
        return jsonify({'error': '발신 프로필 키(pfId)를 입력해주세요'}), 400
    if not template_id and not existing['templateId']:
        return jsonify({'error': '템플릿 ID를 입력해주세요'}), 400
    if not sender_number and not existing['senderNumber']:
        return jsonify({'error': '발신번호를 입력해주세요'}), 400
    if body.get('minSeverity') not in (None, 'warn', 'crit'):
        return jsonify({'error': 'minSeverity는 warn 또는 crit이어야 합니다'}), 400
    storage.set_kakaobiz_config(bool(body.get('enabled', False)), api_key, api_secret, pf_id, template_id,
                                 sender_number, bool(body.get('smsFallback', False)), body.get('minSeverity') or 'crit')
    audit('SET_KAKAOBIZ_SETTINGS')
    return jsonify({'ok': True})


@app.post('/api/settings/kakaobiz/test')
@require_role('OPERATOR')
def api_test_kakaobiz():
    cfg = storage.get_kakaobiz_config()
    if not cfg:
        return jsonify({'error': '카카오 비즈니스 설정이 완료되지 않았거나 비활성화 상태이거나, 등록된 수신자가 없습니다'}), 400
    from alerts.kakao_biz_channel import KakaoBizChannel
    ok, err = KakaoBizChannel().send(cfg, '[InfraSight] 테스트 알림', 'InfraSight 알림 설정이 정상적으로 동작합니다.')
    audit('TEST_KAKAOBIZ', details='ok' if ok else f'failed: {err}')
    if not ok:
        return jsonify({'error': '알림톡 발송에 실패했습니다. 감사 로그에서 자세한 내용을 확인하세요.'}), 502
    return jsonify({'ok': True})


@app.get('/api/kakaobiz/recipients')
@require_role('VIEWER')
def api_list_kakaobiz_recipients():
    return jsonify({'recipients': storage.load_kakaobiz_recipients()})


@app.post('/api/kakaobiz/recipients')
@require_role('OPERATOR')
def api_create_kakaobiz_recipient():
    body = request.get_json(force=True)
    try:
        name, phone = validation.validate_kakaobiz_recipient(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    recipient_id = storage.create_kakaobiz_recipient(name, phone)
    audit('CREATE_KAKAOBIZ_RECIPIENT', target=str(recipient_id), details=f"{name} <{phone}>")
    return jsonify({'ok': True, 'id': recipient_id})


@app.put('/api/kakaobiz/recipients/<int:recipient_id>')
@require_role('OPERATOR')
def api_update_kakaobiz_recipient(recipient_id):
    body = request.get_json(force=True)
    try:
        name, phone = validation.validate_kakaobiz_recipient(body)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    if not storage.update_kakaobiz_recipient(recipient_id, name, phone, bool(body.get('enabled', True))):
        return jsonify({'error': 'not found'}), 404
    audit('UPDATE_KAKAOBIZ_RECIPIENT', target=str(recipient_id), details=f"{name} <{phone}>")
    return jsonify({'ok': True})


@app.delete('/api/kakaobiz/recipients/<int:recipient_id>')
@require_role('OPERATOR')
def api_delete_kakaobiz_recipient(recipient_id):
    storage.delete_kakaobiz_recipient(recipient_id)
    audit('DELETE_KAKAOBIZ_RECIPIENT', target=str(recipient_id))
    return jsonify({'ok': True})


@app.post('/api/system/backup')
@require_role('ADMIN')
def api_trigger_backup():
    backup_dir = os.path.join(BASE_DIR, 'backups')
    try:
        path = storage.backup_database(backup_dir, keep_days=storage.BACKUP_RETENTION_DAYS)
    except Exception as e:
        audit('BACKUP_FAILURE', details=str(e))
        return jsonify({'error': '백업에 실패했습니다. 감사 로그에서 자세한 내용을 확인하세요.'}), 500
    audit('MANUAL_BACKUP', target=os.path.basename(path))
    return jsonify({'ok': True, 'file': os.path.basename(path)})


@app.get('/api/system/backups')
@require_role('ADMIN')
def api_list_backups():
    backup_dir = os.path.join(BASE_DIR, 'backups')
    return jsonify({'backups': storage.list_backups(backup_dir)})


# ----------------------------------- 암호화 백업 (제로 트러스트 2단계, 2026-12-20) --
# 실제 동작은 backup_vault.py. 복구 코드는 만들 때 응답으로 한 번만 나가고 서버 어디에도 남기지 않는다.
def _vault_error(e):
    return jsonify({'error': str(e)}), 400


@app.get('/api/backup/status')
@require_role('ADMIN')
def api_vault_status():
    return jsonify(backup_vault.status())


@app.post('/api/backup/recovery-code')
@require_role('ADMIN')
@require_step_up
def api_vault_new_code():
    code, kid = backup_vault.begin_recovery_code()
    audit('BACKUP_RECOVERY_CODE_CREATED', target=kid)
    resp = jsonify({'code': code, 'kid': kid})
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.post('/api/backup/recovery-code/confirm')
@require_role('ADMIN')
def api_vault_confirm_code():
    try:
        kid = backup_vault.confirm_recovery_code((request.get_json(silent=True) or {}).get('code'))
    except backup_vault.VaultError as e:
        return _vault_error(e)
    audit('BACKUP_RECOVERY_CODE_ACTIVATED', target=kid)
    return jsonify(backup_vault.status())


@app.put('/api/backup/config')
@require_role('ADMIN')
@require_step_up
def api_vault_config():
    b = request.get_json(silent=True) or {}
    try:
        res = backup_vault.save_config(b.get('dest'), b.get('user'), b.get('password'), b.get('keepDays'), bool(b.get('enabled')))
    except backup_vault.VaultError as e:
        return _vault_error(e)
    audit('ENCRYPTED_BACKUP_CONFIG', target=res['dest'], details=f"enabled={res['enabled']} keepDays={res['keepDays']}")
    return jsonify(res)


@app.post('/api/backup/run')
@require_role('ADMIN')
def api_vault_run():
    cfg = backup_vault.get_config()
    if not cfg['pub'] or not cfg['dest']:
        return jsonify({'error': '복구 코드와 저장 위치를 먼저 설정해주세요'}), 400
    user = _current_username()
    if not backup_vault.start('backup', lambda: backup_vault.run_backup(user)):
        return jsonify({'error': '다른 백업 작업이 진행 중입니다'}), 409
    return jsonify({'ok': True})


@app.get('/api/backup/files')
@require_role('ADMIN')
def api_vault_files():
    # 공유 폴더가 응답하지 않으면 오래 걸릴 수 있어 status와 따로 둔다
    try:
        return jsonify({'files': backup_vault.files()})
    except backup_vault.VaultError as e:
        return _vault_error(e)


@app.post('/api/backup/test')
@require_role('ADMIN')
def api_vault_test():
    name = str((request.get_json(silent=True) or {}).get('file') or '')
    if not backup_vault.start('test', lambda: backup_vault.test_file(name)):
        return jsonify({'error': '다른 백업 작업이 진행 중입니다'}), 409
    return jsonify({'ok': True})


@app.post('/api/backup/restore')
@require_role('ADMIN')
@require_step_up
def api_vault_restore():
    name = str((request.get_json(silent=True) or {}).get('file') or '')
    try:
        safety, warning = backup_vault.restore(name)
    except backup_vault.VaultError as e:
        audit('RESTORE_FAILURE', target=name[:120], details=str(e)[:300])
        return _vault_error(e)
    except Exception as e:
        audit('RESTORE_FAILURE', target=name[:120], details=f'{type(e).__name__}: {e}'[:300])
        return jsonify({'error': '복원에 실패했습니다. 감사 로그에서 자세한 내용을 확인하세요.'}), 500
    audit('RESTORE_DATABASE', target=name, details=f'encrypted, safety_backup={safety}')
    return jsonify({'ok': True, 'safetyBackup': safety, 'warning': warning})


# ---- 제로 트러스트 현황 · 취약점 점검 · 보안 로그 외부 전송 (3단계, 2026-12-20) ----
@app.get('/api/security/zero-trust')
@require_role('ADMIN')
def api_zero_trust_status():
    return jsonify(zt_status.overview())


@app.get('/api/security/server-check')
@require_role('ADMIN')
def api_server_check():
    return jsonify(server_check.status())


@app.post('/api/security/server-check/run')
@require_role('ADMIN')
def api_server_check_run():
    if server_check.start():
        audit('SERVER_CHECK')
    return jsonify(server_check.status())


@app.get('/api/security/vulnerabilities')
@require_role('ADMIN')
def api_vulnerabilities():
    return jsonify(vuln_check.status())


@app.post('/api/security/vulnerabilities/check')
@require_role('ADMIN')
def api_vulnerabilities_check():
    if vuln_check.start():
        audit('VULN_CHECK')
    return jsonify(vuln_check.status())


@app.put('/api/security/vulnerabilities/auto')
@require_role('ADMIN')
def api_vulnerabilities_auto():
    on = bool((request.get_json(force=True) or {}).get('auto'))
    vuln_check.set_auto(on)
    audit('VULN_CHECK_AUTO', details='켬' if on else '끔')
    return jsonify(vuln_check.status())


@app.post('/api/security/vulnerabilities/ignore')
@require_role('ADMIN')
def api_vulnerability_ignore():
    body = request.get_json(force=True) or {}
    package, reason = str(body.get('package') or ''), str(body.get('reason') or '').strip()[:200] or None
    if not vuln_check.set_ignored(package, _current_username(), reason):
        return jsonify({'error': '목록에 없는 소프트웨어입니다'}), 404
    audit('VULN_IGNORED' if reason else 'VULN_IGNORE_UNDONE', target=package, details=reason)
    return jsonify(vuln_check.status())


@app.get('/api/security/sbom')
@require_role('ADMIN')
def api_sbom():
    try:
        data = json.dumps(vuln_check.sbom(), ensure_ascii=False, indent=2).encode('utf-8')
    except vuln_check.VulnError as e:
        return jsonify({'error': str(e)}), 500
    import io
    return send_file(io.BytesIO(data), mimetype='application/json', as_attachment=True, download_name='infrasight-sbom.cdx.json')


@app.get('/api/security/siem')
@require_role('ADMIN')
def api_siem():
    return jsonify(siem.status())


@app.put('/api/security/siem')
@require_role('ADMIN')
@require_step_up
def api_siem_save():
    before = siem.get_settings()
    try:
        after = siem.normalize_settings(request.get_json(force=True))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    # 끄는 순간의 기록까지는 밖에 남아야 한다 -- 몰래 끄고 하는 일을 나중에라도 알 수 있게
    audit('SIEM_SETTINGS_CHANGED', details=_diff_str(before, after, ('enabled', 'host', 'port', 'protocol', 'format')) or '변경 없음')
    siem.tick()
    siem.set_settings(after)
    return jsonify(siem.status())


@app.post('/api/security/siem/test')
@require_role('ADMIN')
@require_step_up
def api_siem_test():
    """저장하기 전의 화면 값으로 한 건을 보내 본다."""
    try:
        s = siem.normalize_settings(dict(request.get_json(force=True), enabled=True))
        siem.send_test(s, _current_username())
    except (ValueError, siem.SiemError) as e:
        return jsonify({'error': str(e)}), 400
    audit('SIEM_TEST', target=f"{s['host']}:{s['port']}", details=f"{s['protocol']}/{s['format']}")
    return jsonify({'ok': True, 'note': 'UDP는 받는 쪽이 꺼져 있어도 알 수 없습니다. 로그 서버에서 도착했는지 확인해주세요' if s['protocol'] == 'udp' else None})


@app.get('/api/security/agent-tls')
@require_role('ADMIN')
def api_get_agent_tls():
    return jsonify(agent_tls.summary())


@app.put('/api/security/agent-tls')
@require_role('ADMIN')
@require_step_up
def api_set_agent_tls():
    """암호화되지 않은 에이전트 통신 거부 켜기/끄기. 아직 http로 보고하는 에이전트가 있으면 연결이 끊기므로
    목록을 돌려주고, 관리자가 확인(force)한 뒤에만 켠다."""
    body = request.get_json(silent=True) or {}
    enable = bool(body.get('require'))
    if enable:
        s = agent_tls.summary()
        if not s['available']:
            return jsonify({'error': f"켤 수 없습니다: {s['unavailableReason']}"}), 400
        if not request.is_secure and not validation.is_loopback(request.remote_addr):
            return jsonify({'error': '지금 http로 접속 중이라 켜면 이 화면도 끊깁니다. https 주소로 접속해서 켜주세요'}), 400
        if s['plain'] and not body.get('force'):
            return jsonify({'error': f"아직 암호화 통신을 쓰지 않는 에이전트가 {len(s['plain'])}대 있습니다. 켜면 연결이 끊깁니다",
                            'needForce': True, 'plain': s['plain']}), 409
    before = agent_tls.require_tls()
    agent_tls.set_require_tls(enable)
    if before != enable:
        audit('AGENT_TLS_REQUIRE_CHANGED', details=f'{before}->{enable}')
    return jsonify(agent_tls.summary())


@app.get('/api/audit-log/integrity')
@require_role('ADMIN')
def api_audit_integrity():
    res = storage.verify_audit_chain()
    return jsonify(dict(res, message=audit_chain.describe(res)))


@app.post('/api/audit-log/rebaseline')
@require_role('ADMIN')
@require_step_up
def api_audit_rebaseline():
    """이상을 확인한 뒤 지금 상태를 새 기준으로 다시 시작한다. 무엇이 이상했는지는 새 기록과 security.log에 남긴다."""
    res = storage.verify_audit_chain()
    storage.rebaseline_audit_chain()
    audit('AUDIT_CHAIN_REBASELINED', details=audit_chain.describe(res)[:500])
    return jsonify({'ok': True})


@app.get('/api/audit-log')
@require_role('ADMIN')
def api_audit_log():
    # 신규(2026-10-17, "감사 로그에... 조회 권한을 제한한다") -- write_audit는
    # 처음부터 있었지만 이걸 읽어오는 라우트가 하나도 없었음(DB 파일을
    # 직접 열거나 logs/security.log를 텍스트로 읽는 것 말고는 "누가
    # 뭘 했는지" 확인할 방법이 없었음). 다른 모든 사용자(OPERATOR/VIEWER
    # 포함)의 행적이 담겨 있어 ADMIN 전용으로 제한 -- 백업/복원과 같은 등급.
    limit = validation.clamp_int(request.args.get('limit'), 1, 500, 200)
    before_id = request.args.get('beforeId', type=int)
    action = request.args.get('action') or None
    username = request.args.get('username') or None
    offset = validation.clamp_int(request.args.get('offset'), 0, 10_000_000, 0)
    return jsonify({'entries': storage.load_audit_log(limit=limit, before_id=before_id, action=action,
                                                      username=username, offset=offset),
                    'total': storage.count_audit_log(action=action, username=username)})


@app.post('/api/system/restore')
@require_role('ADMIN')
@require_step_up
def api_restore_backup():
    # 신규 기능(2026-10-16): 백업 생성은 있었는데 복원이 없어서, 지금까지는
    # 서버를 내리고 .db 파일을 수동으로 바꿔 끼우는 것뿐이었음. 되돌릴 수
    # 없는 작업이라 "삭제" 문구 재입력 같은 추가 확인 없이, body의 정확한
    # 파일명(목록에서 고른 것)만 받고 나머지 안전장치(경로 검증/무결성
    # 검사/복원 전 현재 DB 백업/암호화 키 불일치 경고)는 storage.
    # restore_database()가 전담.
    body = request.get_json(silent=True) or {}
    filename = (body.get('file') or '').strip()
    if not filename:
        return jsonify({'error': 'file이 필요합니다'}), 400
    backup_dir = os.path.join(BASE_DIR, 'backups')
    try:
        safety_backup, warning = storage.restore_database(backup_dir, filename)
    except FileNotFoundError:
        return jsonify({'error': '해당 백업 파일을 찾을 수 없습니다'}), 404
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        audit('RESTORE_FAILURE', target=filename, details=str(e))
        return jsonify({'error': '복원에 실패했습니다. 감사 로그에서 자세한 내용을 확인하세요.'}), 500
    audit('RESTORE_DATABASE', target=filename, details=f"safety_backup={os.path.basename(safety_backup)}")
    return jsonify({
        'ok': True,
        'safetyBackup': os.path.basename(safety_backup),
        'warning': warning,
        'restartRecommended': True,
    })


@app.get('/')
def index():
    # No-cache: this file changes often during active development, and a
    # browser serving a stale cached copy after an edit looks identical to a
    # fix "not working" -- indistinguishable without opening devtools.
    resp = send_from_directory(BASE_DIR, 'index.html')
    resp.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    resp.headers['Pragma'] = 'no-cache'
    resp.headers['Expires'] = '0'
    return resp


# static_folder=None means nothing under BASE_DIR is browsable by default
# (see the comment near its definition) -- this is the same explicit-whitelist
# pattern as index()/agent.py/etc, just for the static background images used
# by the UI. No auth required: the login screen itself (bg-login.jpg) needs to
# render before login, and the sidebar/topology images are visible to any
# logged-in viewer regardless of role.
_UI_ASSET_WHITELIST = {'bg-login.jpg', 'bg-sidebar.jpg', 'bg-topology.jpg'}


@app.get('/assets/<path:filename>')
def ui_asset(filename):
    if filename not in _UI_ASSET_WHITELIST:
        return ('', 404)
    resp = send_from_directory(os.path.join(BASE_DIR, 'assets'), filename)
    resp.headers['Cache-Control'] = 'public, max-age=604800'
    return resp


def _agent_exe_path():
    return os.path.join(BASE_DIR, 'dist', 'InfraSightAgent.exe')


def _agent_exe_sha256():
    """Directive section 11: lets whoever's installing an agent cross-check
    the file they downloaded against what the server thinks it's serving,
    instead of just curl | run with no way to verify anything. Not a
    replacement for code signing -- there's no cert to sign with here -- but
    it's the realistic minimum for a self-hosted, unsigned .exe."""
    import hashlib
    exe_path = _agent_exe_path()
    if not os.path.exists(exe_path):
        return None
    h = hashlib.sha256()
    with open(exe_path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


@app.get('/api/agent/info')
def api_agent_info():
    exe_path = _agent_exe_path()
    exists = os.path.exists(exe_path)
    return jsonify({
        'available': exists,
        'version': storage.AGENT_VERSION,
        'sha256': _agent_exe_sha256() if exists else None,
        'sizeBytes': os.path.getsize(exe_path) if exists else None,
        'buildDate': time.strftime('%Y-%m-%d', time.gmtime(os.path.getmtime(exe_path))) if exists else None,
    })


@app.get('/download/agent')
def download_agent():
    # 역할 검증 없음(의도적, /download/installer|config/<token>과 같은
    # 이유) -- 이 범용 다운로드는 특정 장비의 토큰을 전혀 담지 않은, 그
    # 자체로는 아무 비밀정보도 아닌 실행파일/소스 하나다. 새 PC에 처음
    # 에이전트를 받을 때는 그 PC에 아직 로그인 세션이 없는 게 정상이라,
    # 여기 로그인을 요구하면 "그 PC에서 브라우저로 관리자 로그인부터
    # 하라"는 불필요한 단계가 추가될 뿐이다.
    if os.path.exists(_agent_exe_path()):
        return send_from_directory(os.path.join(BASE_DIR, 'dist'), 'InfraSightAgent.exe', as_attachment=True)
    return send_from_directory(BASE_DIR, 'agent.py', as_attachment=True)


@app.get('/download/agent-source')
def download_agent_source():
    """Linux(또는 exe 없이 그냥 파이썬으로 바로 쓰고 싶은 경우)용 -- 항상
    agent.py 원본을 그대로 내려준다. 위 /download/agent는 exe가 있으면
    exe를 우선하므로(Windows용), Linux 등록 안내는 이 라우트를 가리킨다.
    역할 검증 없음, 이유는 /download/agent와 동일."""
    return send_from_directory(BASE_DIR, 'agent.py', as_attachment=True)


# Keep the marker in sync with agent.py's EMBEDDED_CONFIG_MARKER. Appending
# bytes after the exe's own PE image doesn't corrupt it (Windows only reads
# up to where the executable's real sections end), so this single download
# is both a fully working InfraSightAgent.exe *and* carries this one device's
# server URL + token -- no separate .bat wrapper, no curl step, no typed
# command. agent.py looks for this marker in its own file on first run.
_AGENT_CONFIG_MARKER = b'\n===INFRASIGHT_CONFIG===\n'
# Keep in sync with agent.py's SCRIPT_CONFIG_MARKER -- the Linux equivalent,
# a Python comment so the file stays valid source (see that constant's own
# docstring for why raw appended bytes don't work the same way a compiled
# exe does).
_AGENT_SCRIPT_CONFIG_MARKER = '# ===INFRASIGHT_CONFIG==='


def _agent_payload(**cfg):
    """설치 파일에 내장하는 설정. tls(암호화 통신 주소와 이 서버의 인증 기관)도 함께 넣어 처음부터 https로 보고한다."""
    out = dict({'server': f"http://{storage.get_lan_ip()}:{PORT}"}, **cfg)
    tls = agent_tls.embed()
    if tls:
        out['tls'] = tls
    return json.dumps(out).encode('utf-8')


@app.get('/download/installer/<token>')
def download_installer(token):
    """장비별 원클릭 설치 파일 -- Windows는 InfraSightAgent.exe(트레일링
    바이트), Linux는 agent.py 소스(트레일링 Python 주석)에 이 장비의
    server/token을 내장해서, 받은 파일 하나만 실행하면 입력 없이 바로
    연결된다. OS는 장비 등록 시 고른 fields.os로 판단(_agent_install_info
    와 동일 기준)."""
    device_row = storage.find_device_by_token(token)
    if not device_row:
        return jsonify({'error': 'invalid or expired token'}), 404
    payload = _agent_payload(token=token)
    os_field = (device_row['fields'].get('os') or '').strip().lower()
    if os_field == 'linux':
        agent_py_path = os.path.join(BASE_DIR, 'agent.py')
        if not os.path.exists(agent_py_path):
            return jsonify({'error': '에이전트 소스 파일이 서버에 없습니다. 관리자에게 문의하세요.'}), 500
        with open(agent_py_path, 'rb') as f:
            src_bytes = f.read()
        # "# " 주석 접두사까지 포함해서 한 줄로 내장 -- agent.py의
        # read_embedded_config()가 비-frozen 경로에서 이 마커 뒤 첫
        # 비어있지 않은 줄을 찾아 '#' 접두사를 떼고 JSON으로 파싱한다.
        trailer = ('\n' + _AGENT_SCRIPT_CONFIG_MARKER + '\n# ').encode('utf-8') + payload + b'\n'
        resp = Response(src_bytes + trailer, mimetype='text/x-python')
        resp.headers['Content-Disposition'] = 'attachment; filename="InfraSightAgent.py"'
        return resp
    exe_path = _agent_exe_path()
    if not os.path.exists(exe_path):
        return jsonify({'error': '에이전트 실행 파일이 서버에 없습니다. 관리자에게 문의하세요.'}), 500
    with open(exe_path, 'rb') as f:
        exe_bytes = f.read()
    resp = Response(exe_bytes + _AGENT_CONFIG_MARKER + payload, mimetype='application/octet-stream')
    resp.headers['Content-Disposition'] = 'attachment; filename="InfraSightAgent.exe"'
    return resp


@app.get('/download/config/<token>')
def download_agent_config(token):
    """A tiny counterpart to /download/installer/<token> above, for the
    "download the reusable InfraSightAgent.exe once, never again" flow (see
    index.html's agent-command-box): the exe itself only needs grabbing a
    single time and can be copied PC to PC, but each new device still needs
    its own token somehow -- dropping this few-byte file next to that
    already-downloaded exe (same filename agent.py's read_sidecar_config()
    looks for) gets the same zero-typing, double-click-and-done result as
    the embedded installer, without re-downloading the ~8MB exe per device.
    No @require_role, same as /download/installer/<token>: this is meant to
    be opened directly on a different PC than the admin's own browser
    session, so the device token itself (not a login) is what gates it."""
    device_row = storage.find_device_by_token(token)
    if not device_row:
        return jsonify({'error': 'invalid or expired token'}), 404
    payload = _agent_payload(token=token)
    resp = Response(payload, mimetype='application/json')
    resp.headers['Content-Disposition'] = 'attachment; filename="InfraSightAgent.cfg"'
    return resp


@app.errorhandler(Exception)
def _handle_unexpected_error(e):
    """Security hardening Phase F/D: an unhandled exception previously meant
    whatever Flask's default error page shows (development server: a full
    traceback; here, running under waitress: a bare 500) -- and either way,
    nothing was ever recorded anywhere once the console window scrolled past
    it. This logs the real exception (with traceback) to logs/error.log and
    returns only a generic message to the client, consistent with the same
    "don't leak internals" fix already applied to the backup/SMTP-test
    endpoints in Phase C."""
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return e
    app_logger.error('Unhandled exception on %s %s: %s',
                      request.method, request.path, safe_log_value(e), exc_info=True)
    return jsonify({'error': '서버 오류가 발생했습니다'}), 500


def prevent_idle_sleep():
    """이 프로세스가 떠 있는 동안 Windows가 '유휴 절전/최대 절전'으로 들어가지
    않게 한다 (사용자 요청: 다른 장소에 설치 후 오랜만에 접속하니 안 됨 --
    모니터링 서버 PC가 기본 전원 설정대로 절전에 들어가면 수집도 접속도 멈춤).

    전원 설정(powercfg)을 바꾸는 게 아니라 SetThreadExecutionState로 "지금
    시스템이 필요함"만 알리는 방식이라, 관리자 권한이 필요 없고 InfraSight가
    꺼지면 원래 설정으로 저절로 돌아간다. 화면 끄기(ES_DISPLAY_REQUIRED)는
    막지 않고, 사용자가 직접 누르는 절전/노트북 덮개 닫기도 막지 않는다.
    ES_CONTINUOUS라 호출한 스레드가 살아 있는 동안 유지되므로 serve()로
    프로세스 끝까지 살아 있는 메인 스레드에서 부른다."""
    if os.name != 'nt':
        return False
    try:
        import ctypes
        fn = ctypes.windll.kernel32.SetThreadExecutionState
        fn.argtypes = [ctypes.c_uint32]
        fn.restype = ctypes.c_uint32
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        return fn(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) != 0
    except Exception:
        app_logger.warning('prevent_idle_sleep: SetThreadExecutionState 호출 실패', exc_info=True)
        return False


def main():
    # Pulled out of the `if __name__ == '__main__':` block (one-click
    # installer pass) so installer.py's --serve mode can call this directly
    # after its own setup wizard, instead of duplicating backend startup.
    if prevent_idle_sleep():
        app_logger.info('절전 방지 설정됨 (InfraSight 실행 중에는 유휴 절전으로 들어가지 않음)')
    storage.init_db()
    scheduler.start()
    pc_agents.rollout(_agent_exe_path())   # 지금 쓰는 에이전트 버전을 기록해 둔다(다음 새 버전부터 시험 PC 먼저)
    flow_listener.start()
    syslog_listener.start()
    loadstats.start(app_logger, snmp_collector.poll_gap_sec, snmp_collector.active_poll_devices)
    conn = storage.get_db()
    has_admin = conn.execute('SELECT 1 FROM users LIMIT 1').fetchone() is not None
    conn.close()
    if not has_admin:
        print("[경고] 로그인 계정이 없습니다. 아래 명령으로 관리자 계정을 먼저 만드세요:")
        print("  python -c \"import storage; storage.create_admin_if_missing('admin', '비밀번호')\"")
    startup_msg = f"InfraSight running at http://localhost:{PORT}  (LAN: http://{storage.get_lan_ip()}:{PORT})"
    print(startup_msg)
    app_logger.info(startup_msg)
    # trusted_proxy/trusted_proxy_headers: without these, waitress discards
    # every X-Forwarded-* header on every request before WSGI/_TrustedProxyFix
    # ever sees them (its own untrusted-proxy-spoofing guard, separate from
    # and in front of the one in _TrustedProxyFix above) -- confirmed live
    # building the Kakao OAuth redirect_uri, where request.scheme kept coming
    # back "http" even though Caddy (the only thing allowed to reach this
    # port un-firewalled) was both sending X-Forwarded-Proto correctly AND
    # the sole connection this trusts, by address, at the Flask layer. This
    # mirrors _TrustedProxyFix's own trust boundary (127.0.0.1, i.e. only
    # Caddy) one layer further out, at the WSGI server itself.
    serve(app, host='0.0.0.0', port=PORT, trusted_proxy='127.0.0.1',
          trusted_proxy_headers={'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host'})


if __name__ == '__main__':
    main()
