"""Input validation (directive sections 12/13, and the command-injection
fixes in 12/18 that only a validated *input* -- not output escaping -- can
actually prevent). Every function here is a pure predicate/normalizer; none
of them touch the DB or the network, so they're safe to call from anywhere
without import-cycle concerns.
"""
import ipaddress
import re

# RFC 1123 hostname: labels of alnum/hyphen (not starting/ending with '-'),
# joined by dots. Deliberately excludes '_', spaces, and shell/batch
# metacharacters -- this is also what keeps a device name or IP from being
# usable as a ping-argument-injection vector (collector/ping_collector.py
# passes ip straight into a subprocess arg list; a value starting with '-'
# would otherwise be read as a ping flag) or a cmd.exe injection vector (the
# installer .bat embeds the device name directly).
_HOSTNAME_RE = re.compile(r'^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$')
_IPV4_RE = re.compile(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$')
# A conservative allow-list for free-text names that end up embedded in a
# generated .bat and rendered in the UI: Hangul, CJK-adjacent scripts aren't
# needed since Python's \w with the Unicode flag already covers Korean
# characters, plus space/dot/hyphen/underscore/parentheses. Explicitly no
# &|<>^%"'`$;\ or control/newline characters.
_SAFE_NAME_RE = re.compile(r'^[\w .()\-]{1,80}$', re.UNICODE)
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
# Korean mobile number, hyphens optional: 010/011/016/017/018/019 + 3-4
# digit middle + 4 digit end. Normalized (hyphens stripped) before storage
# and before being sent to Solapi, which expects digits-only.
_KR_MOBILE_RE = re.compile(r'^01[016789]-?\d{3,4}-?\d{4}$')

# 신규(2026-10-17, "파일 업로드, Excel 내보내기... 점검한다") -- CSV/Excel
# Formula Injection(OWASP) 대응. device name/group은 이미 is_safe_name()이
# =/+/@ 등을 막아서 애초에 저장이 안 되지만, SNMP community나 공지사항
# title/body처럼 더 느슨하게 허용되는 다른 자유 텍스트 필드까지 전부
# 안전하다고 가정하고 싶지 않아서 -- 실제로 스프레드시트 셀에 쓰는
# 바로 그 자리에서 한 번 더 막는다(입력 검증에만 의존하지 않고 출력
# 경계에서도 방어하는, 이 코드베이스가 SQL 파라미터 바인딩에서 이미
# 쓰는 것과 같은 심층 방어 방식). 엑셀/리브레오피스는 셀 값이 =/+/-/@로
# 시작하면 수식으로 해석하므로, 그 앞에 '를 붙이면 그냥 텍스트로 강제됨.
_EXCEL_FORMULA_LEAD_CHARS = ('=', '+', '-', '@')


def sanitize_excel_cell(value):
    """문자열이 아니면(숫자/None 등) 그대로 반환 -- 수식으로 해석될 일이
    없는 타입까지 전부 문자열로 바꿔버리면 숫자 컬럼의 정렬/서식이
    깨진다."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in _EXCEL_FORMULA_LEAD_CHARS:
        return "'" + value
    return value


def escape_pdf_text(value):
    """reportlab의 Paragraph는 문자열을 작은 XML/HTML 비슷한 마크업으로
    그대로 해석하고 자동으로 이스케이프하지 않는다 -- 장비명/장애 메시지에
    들어있는 '<'/'&'가 Paragraph의 파서를 깨뜨리거나(보고서 생성 자체가
    실패), 의도치 않은 가짜 마크업(굵게/색상 태그)을 PDF에 주입할 수
    있다. Paragraph에 넘기기 전에 마크업이 실제로 쓰는 문자만 이스케이프."""
    if not isinstance(value, str):
        return value
    return value.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')


def is_valid_ipv4(s):
    m = _IPV4_RE.match(s or '')
    if not m:
        return False
    return all(0 <= int(g) <= 255 for g in m.groups())


def is_valid_hostname(s):
    return bool(_HOSTNAME_RE.match(s or ''))


def is_valid_host(s):
    """IPv4 or hostname -- what 'ip' actually means for ping/SNMP targets."""
    if not s:
        return False
    return is_valid_ipv4(s) or is_valid_hostname(s)


def is_valid_port(v):
    try:
        return 1 <= int(v) <= 65535
    except (TypeError, ValueError):
        return False


def is_safe_name(s):
    return bool(_SAFE_NAME_RE.match(s or ''))


def is_valid_email(s):
    return bool(_EMAIL_RE.match(s or ''))


MAX_ALERT_EMAIL_RECIPIENTS = 20


def is_valid_email_list(s):
    """s: comma-separated addresses, e.g. 'a@x.com, b@x.com' -- the SMTP
    alert_to setting (수신 이메일) accepts multiple recipients this way.
    Empty/whitespace-only entries from stray commas are ignored; every
    non-empty entry must be a valid address, and at least one must remain."""
    addrs = [a.strip() for a in (s or '').split(',') if a.strip()]
    if not addrs or len(addrs) > MAX_ALERT_EMAIL_RECIPIENTS:
        return False
    return all(is_valid_email(a) for a in addrs)


MAX_TAGS_PER_DEVICE = 10
MAX_TAG_LEN = 30


def validate_tags(tags):
    """tags: whatever the client sent for fields.tags -- not guaranteed to
    even be a list (it's a JSON body field like any other). Returns a
    cleaned list of unique, trimmed strings, or raises ValueError with a
    Korean message. Reuses the same safe-name charset as a device name
    (tags render in the UI the same way)."""
    if not isinstance(tags, list):
        raise ValueError('tags는 문자열 목록이어야 합니다')
    cleaned = []
    seen = set()
    for t in tags:
        if not isinstance(t, str):
            raise ValueError('태그는 문자열이어야 합니다')
        t = t.strip()
        if not t:
            continue
        if len(t) > MAX_TAG_LEN:
            raise ValueError(f'태그는 {MAX_TAG_LEN}자 이하여야 합니다 ("{t[:MAX_TAG_LEN]}...")')
        if not is_safe_name(t):
            raise ValueError(f'태그에 사용할 수 없는 문자가 포함되어 있습니다: "{t}"')
        if t not in seen:
            seen.add(t)
            cleaned.append(t)
    if len(cleaned) > MAX_TAGS_PER_DEVICE:
        raise ValueError(f'태그는 장비당 최대 {MAX_TAGS_PER_DEVICE}개까지입니다')
    return cleaned


MAX_SERVICE_PORTS_PER_DEVICE = 15
MAX_SERVICE_PORT_NAME_LEN = 40


def validate_service_ports(ports):
    """ports: whatever the client sent for fields.servicePorts -- 등록된
    서버가 실제로 서비스하는 포트 목록(사용자 요청: "등록된 서버가
    서비스하는 포트를 모니터링해서 정상인지, 문제가 있으면 무엇이 문제인지
    보여줄 수 있어?"). [{name, port}, ...] 형태를 검증해 정리된 목록을
    돌려주거나 ValueError(한글 메시지)를 던진다. tags와 같은 패턴(서버가
    아니라 클라이언트가 보낸 임의 JSON이라 형태부터 가정하지 않음)."""
    if not isinstance(ports, list):
        raise ValueError('servicePorts는 목록이어야 합니다')
    cleaned = []
    seen_ports = set()
    for item in ports:
        if not isinstance(item, dict):
            raise ValueError('포트 항목 형식이 올바르지 않습니다')
        port = item.get('port')
        if not is_valid_port(port):
            raise ValueError(f'포트 번호는 1~65535 사이의 숫자여야 합니다: {port!r}')
        port = int(port)
        name = (item.get('name') or '').strip()
        if name:
            if len(name) > MAX_SERVICE_PORT_NAME_LEN:
                raise ValueError(f'포트 이름은 {MAX_SERVICE_PORT_NAME_LEN}자 이하여야 합니다: "{name}"')
            if not is_safe_name(name):
                raise ValueError(f'포트 이름에 사용할 수 없는 문자가 포함되어 있습니다: "{name}"')
        if port in seen_ports:
            raise ValueError(f'포트 {port}가 중복 등록되었습니다')
        seen_ports.add(port)
        cleaned.append({'name': name, 'port': port})
    if len(cleaned) > MAX_SERVICE_PORTS_PER_DEVICE:
        raise ValueError(f'모니터링 포트는 장비당 최대 {MAX_SERVICE_PORTS_PER_DEVICE}개까지입니다')
    return cleaned


_SNMPV3_AUTH_PROTOCOLS = {'MD5', 'SHA', 'SHA224', 'SHA256', 'SHA384', 'SHA512'}
_SNMPV3_PRIV_PROTOCOLS = {'DES', 'AES', 'AES192', 'AES256'}


def validate_snmpv3_params(username, auth_protocol, auth_password, priv_protocol, priv_password,
                            require_username=True, partial=False):
    """Pure validation of an SNMPv3 USM credential set -- shared by the
    device-registration/update endpoints and the standalone connection-test
    endpoint so the same rules apply everywhere a user can submit these
    fields. Returns a Korean error message, or None if the combination is
    valid. require_username is False for device *updates*, where a blank
    username legitimately means "keep the existing one" (it's never sent
    back to the client to prefill) rather than "no username".

    partial=True relaxes the cross-field dependency checks (priv needs auth,
    a password needs its protocol): a device *update* can legitimately submit
    just one changed field (e.g. only a new priv password) while an already-
    stored auth protocol/password from registration time stays in place --
    this function has no DB access, so it cannot tell "missing" apart from
    "unchanged, already set". Registration and the connection-test endpoint
    always submit the full set in one shot, so they keep partial=False.
    """
    username = (username or '').strip()
    if require_username and not username:
        return 'SNMPv3 사용자명을 입력해주세요'
    if len(username) > 64:
        return 'SNMPv3 사용자명은 64자 이하여야 합니다'
    if auth_protocol and auth_protocol not in _SNMPV3_AUTH_PROTOCOLS:
        return f'인증 프로토콜은 {", ".join(sorted(_SNMPV3_AUTH_PROTOCOLS))} 중 하나여야 합니다'
    if priv_protocol and priv_protocol not in _SNMPV3_PRIV_PROTOCOLS:
        return f'개인정보 보호 프로토콜은 {", ".join(sorted(_SNMPV3_PRIV_PROTOCOLS))} 중 하나여야 합니다'
    # USM's own minimum (RFC 3414) -- pysnmp raises an opaque error below this
    # length, so this is just surfacing that same floor with a clear message.
    if auth_password and not (8 <= len(auth_password) <= 200):
        return '인증 비밀번호는 8~200자 사이여야 합니다 (SNMPv3 USM 규격)'
    if priv_password and not (8 <= len(priv_password) <= 200):
        return '개인정보 보호 비밀번호는 8~200자 사이여야 합니다 (SNMPv3 USM 규격)'
    if not partial:
        if priv_password and not auth_password:
            return '개인정보 보호(Priv) 비밀번호를 사용하려면 인증(Auth) 비밀번호도 함께 설정해야 합니다'
        if auth_password and not auth_protocol:
            return '인증 비밀번호를 사용하려면 인증 프로토콜을 선택해주세요'
        if priv_password and not priv_protocol:
            return '개인정보 보호 비밀번호를 사용하려면 개인정보 보호 프로토콜을 선택해주세요'
    return None


_THRESHOLD_METRICS = ('cpu', 'mem', 'disk')
MAX_SUSTAINED_SEC = 4 * 3600  # 4 hours -- past this it's not really an "alert", it's a report


def validate_thresholds(data):
    """data: whatever the client sent for a threshold override (global,
    group, or device-level) -- a dict that may contain any subset of
    cpu/mem/disk (each {warn, crit}, 0-100, warn < crit) and sustainedSec
    (0-MAX_SUSTAINED_SEC). Partial is fine at every scope: a device can
    override just `cpu` and still inherit mem/disk from its group or the
    global default -- see collector/thresholds.py's resolve_thresholds().
    Returns a cleaned dict with only the recognized keys, or raises
    ValueError with a Korean message. An empty/None input is valid (means
    "no override at all") and returns {}."""
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError('임계치 설정 형식이 올바르지 않습니다')
    out = {}
    for metric in _THRESHOLD_METRICS:
        if metric not in data or data[metric] is None:
            continue
        m = data[metric]
        if not isinstance(m, dict) or 'warn' not in m or 'crit' not in m:
            raise ValueError(f'{metric} 임계치는 경고(warn)/심각(crit) 값이 모두 필요합니다')
        try:
            warn_v = float(m['warn'])
            crit_v = float(m['crit'])
        except (TypeError, ValueError):
            raise ValueError(f'{metric} 임계치는 숫자여야 합니다')
        if not (0 <= warn_v <= 100 and 0 <= crit_v <= 100):
            raise ValueError(f'{metric} 임계치는 0~100 사이여야 합니다')
        if warn_v >= crit_v:
            raise ValueError(f'{metric}의 경고 임계치는 심각 임계치보다 작아야 합니다')
        out[metric] = {'warn': warn_v, 'crit': crit_v}
    if 'sustainedSec' in data and data['sustainedSec'] is not None:
        try:
            sustained = int(data['sustainedSec'])
        except (TypeError, ValueError):
            raise ValueError('지속 시간은 숫자(초)여야 합니다')
        if not (0 <= sustained <= MAX_SUSTAINED_SEC):
            raise ValueError(f'지속 시간은 0~{MAX_SUSTAINED_SEC}초 사이여야 합니다')
        out['sustainedSec'] = sustained
    return out


_HTTPS_URL_RE = re.compile(r'^https://\S+$')
MAX_WEBHOOK_URL_LEN = 500


def is_valid_webhook_url(s):
    """2-4: Slack incoming webhooks are always https:// -- no need for
    a general URL parser, just reject anything that couldn't be one."""
    return bool(s) and len(s) <= MAX_WEBHOOK_URL_LEN and bool(_HTTPS_URL_RE.match(s))


_HHMM_RE = re.compile(r'^([01]\d|2[0-3]):[0-5]\d$')
MAX_MAINTENANCE_REASON_LEN = 200


def validate_maintenance_window(data):
    """data: the raw create/update body for a maintenance window (2-3).
    Returns a cleaned dict with exactly the fields that scope/kind call for,
    or raises ValueError with a Korean message. scope_id's existence (the
    device/group actually exists) is the caller's job -- this only validates
    shape, same division of labor as every other validator here."""
    if not isinstance(data, dict):
        raise ValueError('점검창 설정 형식이 올바르지 않습니다')
    scope = data.get('scope')
    if scope not in ('device', 'group'):
        raise ValueError('대상 종류는 device 또는 group이어야 합니다')
    scope_id = (data.get('scopeId') or '').strip()
    if not scope_id:
        raise ValueError('점검 대상을 선택해주세요')
    kind = data.get('kind')
    if kind not in ('once', 'weekly'):
        raise ValueError('반복 종류는 once 또는 weekly여야 합니다')
    reason = (data.get('reason') or '').strip() or None
    if reason and len(reason) > MAX_MAINTENANCE_REASON_LEN:
        raise ValueError(f'사유는 {MAX_MAINTENANCE_REASON_LEN}자 이하여야 합니다')
    out = {'scope': scope, 'scope_id': scope_id, 'kind': kind, 'reason': reason,
           'start_at': None, 'end_at': None, 'weekday': None, 'start_time': None, 'end_time': None}
    if kind == 'once':
        try:
            start_at = int(data.get('startAt'))
            end_at = int(data.get('endAt'))
        except (TypeError, ValueError):
            raise ValueError('시작/종료 일시를 입력해주세요')
        if start_at >= end_at:
            raise ValueError('종료 일시는 시작 일시보다 뒤여야 합니다')
        out['start_at'], out['end_at'] = start_at, end_at
    else:
        try:
            weekday = int(data.get('weekday'))
        except (TypeError, ValueError):
            raise ValueError('요일을 선택해주세요')
        if not (0 <= weekday <= 6):
            raise ValueError('요일은 0(월)~6(일) 사이여야 합니다')
        start_time = (data.get('startTime') or '').strip()
        end_time = (data.get('endTime') or '').strip()
        if not (_HHMM_RE.match(start_time) and _HHMM_RE.match(end_time)):
            raise ValueError('시작/종료 시각은 HH:MM 형식이어야 합니다')
        if start_time >= end_time:
            raise ValueError('자정을 넘기는 점검창은 지원되지 않습니다 (종료 시각이 시작 시각보다 뒤여야 합니다)')
        out['weekday'], out['start_time'], out['end_time'] = weekday, start_time, end_time
    return out


MAX_LICENSE_NAME_LEN = 100
MAX_LICENSE_VENDOR_LEN = 60
MAX_LICENSE_NOTE_LEN = 200


def validate_license(data):
    """data: the raw create/update body for a software license entry.
    name is a search keyword matched (case-insensitive substring) against
    each agent-reported installedPrograms[].name at usage-count time, not an
    exact product key -- e.g. "Microsoft Office" matches "Microsoft Office
    Professional Plus 2021" on any device that has it installed."""
    if not isinstance(data, dict):
        raise ValueError('라이선스 입력 형식이 올바르지 않습니다')
    name = (data.get('name') or '').strip()
    if not name:
        raise ValueError('소프트웨어 이름(검색 키워드)을 입력해주세요')
    if len(name) > MAX_LICENSE_NAME_LEN:
        raise ValueError(f'이름은 {MAX_LICENSE_NAME_LEN}자 이하여야 합니다')
    try:
        quantity = int(data.get('quantity'))
    except (TypeError, ValueError):
        raise ValueError('보유 수량을 입력해주세요')
    if quantity < 0:
        raise ValueError('보유 수량은 0 이상이어야 합니다')
    vendor = (data.get('vendor') or '').strip() or None
    if vendor and len(vendor) > MAX_LICENSE_VENDOR_LEN:
        raise ValueError(f'공급사는 {MAX_LICENSE_VENDOR_LEN}자 이하여야 합니다')
    note = (data.get('note') or '').strip() or None
    if note and len(note) > MAX_LICENSE_NOTE_LEN:
        raise ValueError(f'비고는 {MAX_LICENSE_NOTE_LEN}자 이하여야 합니다')
    expires_at = data.get('expiresAt')
    if expires_at is not None and expires_at != '':
        try:
            expires_at = int(expires_at)
        except (TypeError, ValueError):
            raise ValueError('만료일 형식이 올바르지 않습니다')
    else:
        expires_at = None
    return {'name': name, 'quantity': quantity, 'vendor': vendor, 'expires_at': expires_at, 'note': note}


MIN_CONFIG_BACKUP_INTERVAL_HOURS = 1
MAX_CONFIG_BACKUP_INTERVAL_HOURS = 24 * 30  # 30 days -- past this it's not really a "periodic" backup anymore


def validate_config_backup_settings(data):
    """data: {enabled, intervalHours} -- 네트워크 장비 설정 자동 백업
    전역 설정(2026-11-14, 사용자 요청)."""
    if not isinstance(data, dict):
        raise ValueError('설정 백업 입력 형식이 올바르지 않습니다')
    enabled = bool(data.get('enabled'))
    try:
        interval_hours = int(data.get('intervalHours'))
    except (TypeError, ValueError):
        raise ValueError('백업 주기(시간)를 입력해주세요')
    if not (MIN_CONFIG_BACKUP_INTERVAL_HOURS <= interval_hours <= MAX_CONFIG_BACKUP_INTERVAL_HOURS):
        raise ValueError(f'백업 주기는 {MIN_CONFIG_BACKUP_INTERVAL_HOURS}~{MAX_CONFIG_BACKUP_INTERVAL_HOURS}시간 사이여야 합니다')
    return {'enabled': enabled, 'interval_hours': interval_hours}


MAX_ESCALATION_TIMEOUT_MIN = 24 * 60  # 24 hours -- past this it's not really "escalation" anymore


def validate_escalation_tier(data):
    """data: a tier create/update body (2-5) -- {name, email, timeoutMinutes}.
    Returns (name, email, timeout_minutes) or raises ValueError."""
    if not isinstance(data, dict):
        raise ValueError('담당자 설정 형식이 올바르지 않습니다')
    name = (data.get('name') or '').strip()
    if not name or len(name) > 60:
        raise ValueError('담당자 이름을 입력해주세요 (60자 이하)')
    email = (data.get('email') or '').strip()
    if not is_valid_email(email):
        raise ValueError('담당자 이메일 형식이 올바르지 않습니다')
    try:
        timeout_minutes = int(data.get('timeoutMinutes'))
    except (TypeError, ValueError):
        raise ValueError('미확인 시 다음 담당자에게 전달하기까지의 시간(분)을 입력해주세요')
    if not (1 <= timeout_minutes <= MAX_ESCALATION_TIMEOUT_MIN):
        raise ValueError(f'시간은 1~{MAX_ESCALATION_TIMEOUT_MIN}분 사이여야 합니다')
    return name, email, timeout_minutes


def validate_kakaobiz_recipient(data):
    """data: a Kakao Business(알림톡) recipient create/update body --
    {name, phone}. Returns (name, normalized_phone) or raises ValueError."""
    if not isinstance(data, dict):
        raise ValueError('수신자 설정 형식이 올바르지 않습니다')
    name = (data.get('name') or '').strip()
    if not name or len(name) > 60:
        raise ValueError('수신자 이름을 입력해주세요 (60자 이하)')
    phone = (data.get('phone') or '').strip()
    if not _KR_MOBILE_RE.match(phone):
        raise ValueError('휴대폰 번호 형식이 올바르지 않습니다 (예: 010-1234-5678)')
    return name, phone.replace('-', '')


def clamp_int(v, lo, hi, default=None):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def clamp_float(v, lo, hi, default=None):
    try:
        n = float(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


# ----------------------------------------------------------------------
# 보안 정책: 관리자 접속 허용 IP (제로 트러스트 2단계, 2026-12-18)
# ----------------------------------------------------------------------
MAX_ALLOWED_NETWORKS = 100


def parse_allowed_networks(value):
    """관리자 접속 허용 목록(문자열이면 줄바꿈/쉼표/공백 구분, 또는 리스트)을
    정규화된 CIDR 문자열 리스트로. 단일 IP는 /32(/128)로 바뀐다. 잘못된
    항목이 있으면 그 항목을 담은 ValueError."""
    if value is None:
        return []
    if isinstance(value, str):
        items = re.split(r'[\s,]+', value)
    elif isinstance(value, (list, tuple)):
        items = []
        for x in value:
            if not isinstance(x, str):
                raise ValueError('허용 IP 목록 형식이 올바르지 않습니다')
            items.extend(re.split(r'[\s,]+', x))
    else:
        raise ValueError('허용 IP 목록 형식이 올바르지 않습니다')
    out = []
    for raw in items:
        item = raw.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ValueError(f'IP 또는 대역 형식이 올바르지 않습니다: {item[:60]}')
        s = str(net)
        if s not in out:
            out.append(s)
    if len(out) > MAX_ALLOWED_NETWORKS:
        raise ValueError(f'허용 IP 항목은 최대 {MAX_ALLOWED_NETWORKS}개까지 등록할 수 있습니다')
    return out


def parse_admin_hours(value):
    """관리자 접속 허용 시간 {enabled, start, end, weekend}. start < end는 낮 시간(8~20시),
    start > end는 자정을 넘는 시간(22~6시). 잘못된 값이면 ValueError."""
    if not isinstance(value, dict):
        raise ValueError('접속 허용 시간 형식이 올바르지 않습니다')
    try:
        start, end = int(value.get('start')), int(value.get('end'))
    except (TypeError, ValueError):
        raise ValueError('접속 허용 시간은 0~24시 사이로 정해주세요')
    if not (0 <= start <= 23 and 1 <= end <= 24) or start == end:
        raise ValueError('접속 허용 시간은 0~24시 사이에서 시작과 끝을 다르게 정해주세요')
    return {'enabled': bool(value.get('enabled')), 'start': start, 'end': end, 'weekend': bool(value.get('weekend'))}


def is_loopback(ip):
    try:
        addr = ipaddress.ip_address((ip or '').split('%')[0])
    except ValueError:
        return False
    return (getattr(addr, 'ipv4_mapped', None) or addr).is_loopback


def admin_time_allowed(hours, when, ip=None):
    """when(datetime, 서버 시각)에 관리자 접속이 허용되는지. 서버 PC 자신(루프백)은 언제나 허용 --
    허용 IP와 같은 복구 경로."""
    if not hours or not hours.get('enabled') or is_loopback(ip):
        return True
    if when.weekday() >= 5 and not hours.get('weekend'):
        return False
    start, end, h = hours['start'], hours['end'], when.hour
    return start <= h < end if start < end else (h >= start or h < end)


def ip_allowed(ip, networks):
    """networks가 비어 있으면 제한 없음(True). 이 서버 PC 자신(루프백)은
    목록과 관계없이 항상 허용 -- 목록을 잘못 저장해도 서버 PC에서 직접
    접속해 고칠 수 있는 복구 경로를 남겨 둔다."""
    if not networks:
        return True
    try:
        addr = ipaddress.ip_address((ip or '').split('%')[0])
    except ValueError:
        return False
    if getattr(addr, 'ipv4_mapped', None):
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return True
    for n in networks:
        try:
            if addr in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False
