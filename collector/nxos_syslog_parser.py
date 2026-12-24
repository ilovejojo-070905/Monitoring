"""Cisco Nexus(NX-OS) 로그인/설정변경 syslog 파서(사용자 요청 2026-12-24:
"시스템에서 telnet으로 넥서스 장비 접속했는데 접속/설정 이력이 없어").

NX-OS는 같은 Cisco라도 IOS와 메시지 형식이 완전히 다르다 -- IOS의
%SEC_LOGIN-5-LOGIN_SUCCESS / %SYS-5-CONFIG_I 대신 아래 형태를 쓴다
(cisco_syslog_parser.py는 IOS 형식만 알아서 Nexus 메시지는 전부 "no known
pattern matched"로 버려졌다).

  로그인 성공  %AUTHPRIV-6-SYSTEM_MSG: pam_aaa:Authentication success for user admin from 10.0.0.5 - login[1234]
               (SSH면 끝이 dcos_sshd[..]/sshd[..], Telnet이면 login[..]/telnetd[..])
  로그인 실패  %AUTHPRIV-3-SYSTEM_MSG: pam_aaa:Authentication failed for user admin from 10.0.0.5 - login[1234]
  로그아웃     %AUTHPRIV-6-SYSTEM_MSG: pam_unix(dcos_sshd:session): session closed for user admin - dcos_sshd[1234]
  설정 변경    %VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by admin on 10.0.0.5@pts/0

형식은 Cisco 문서와 일반적으로 알려진 NX-OS 출력 기준이고 아직 현장 장비
원문으로 검증하지 않았다 -- 버전마다 앞의 facility(AUTHPRIV/DAEMON 등)나
"pam_aaa:" 접두어가 다를 수 있어서 그 부분은 느슨하게 맞춘다. 안 맞는
변형은 syslog_listener의 "received from ..." 원문 로그로 남으니 그걸 보고
보강한다(comware/arubaswitch 파서도 그렇게 만들어짐).

참고: 로그인 메시지는 심각도 6(informational)이라 장비의 "logging server
<IP> 6"처럼 6 이상으로 보내야 오고, 설정 변경(5)은 기본값으로도 온다.
"""
import re

_IP = r'(?P<src>[0-9A-Fa-f:.]+)'
_PROC = r'(?:\s*-\s*(?P<proc>[A-Za-z_][\w.-]*)(?:\[\d+\])?)?'

_LOGIN_SUCCESS_RE = re.compile(
    r'%[A-Z_]+-\d-SYSTEM_MSG:\s*(?:\S+:)?\s*Authentication success for user\s+(?P<user>\S+?)\s+from\s+' + _IP + _PROC
)
_LOGIN_FAILED_RE = re.compile(
    r'%[A-Z_]+-\d-SYSTEM_MSG:\s*(?:\S+:)?\s*Authentication failed for (?:illegal |invalid )?user\s+(?P<user>\S+?)\s+from\s+'
    + _IP + _PROC
)
_LOGOUT_RE = re.compile(
    r'%[A-Z_]+-\d-SYSTEM_MSG:\s*pam_unix\((?P<svc>[^:)]+):session\):\s*session closed for user\s+(?P<user>\S+)'
)
_CONFIG_RE = re.compile(
    r'%VSHD-5-VSHD_SYSLOG_CONFIG_I:\s*Configured from\s+(?P<via>\S+)\s+by\s+(?P<user>\S+)\s+on\s+(?P<where>\S+)'
)


def _proto(proc):
    p = (proc or '').lower()
    if 'ssh' in p:
        return 'SSH'
    if 'telnet' in p or p == 'login':
        return 'Telnet'
    return None


def _clean_ip(s):
    s = (s or '').strip().rstrip('.,;')
    return s if re.fullmatch(r'[0-9A-Fa-f:.]+', s) and any(c.isdigit() for c in s) else None


def parse(data, exporter_ip, recv_ts_ms):
    """cisco_syslog_parser.parse()와 같은 형식의 이벤트 목록을 돌려준다.
    관심 없는 메시지는 빈 리스트."""
    try:
        text = data.decode('utf-8', errors='replace')
    except Exception:
        return []
    if 'SYSTEM_MSG' not in text and 'VSHD_SYSLOG_CONFIG_I' not in text:
        return []

    def ev(kind, user, src, details):
        return [{'exporter_ip': exporter_ip, 'ts': recv_ts_ms, 'event_type': kind,
                 'username': user, 'source_ip': src, 'details': details, 'raw_message': text.strip()}]

    m = _LOGIN_SUCCESS_RE.search(text)
    if m:
        src = _clean_ip(m.group('src'))
        proto = _proto(m.group('proc'))
        return ev('LOGIN_SUCCESS', m.group('user'), src,
                  f"{src or '-'}에서 접속" + (f" ({proto})" if proto else ''))

    m = _LOGIN_FAILED_RE.search(text)
    if m:
        src = _clean_ip(m.group('src'))
        proto = _proto(m.group('proc'))
        return ev('LOGIN_FAILED', m.group('user'), src,
                  f"{src or '-'}에서 접속 실패" + (f" ({proto})" if proto else ''))

    m = _LOGOUT_RE.search(text)
    if m:
        proto = _proto(m.group('svc'))
        return ev('LOGOUT', m.group('user'), None, '접속 종료' + (f" ({proto})" if proto else ''))

    m = _CONFIG_RE.search(text)
    if m:
        where = m.group('where')
        src, line = None, where
        if '@' in where:   # "10.0.0.5@pts/0"
            host, line = where.split('@', 1)
            src = _clean_ip(host)
        return ev('CONFIG_CHANGED', m.group('user'), src, f"{src or '-'}에서 설정 변경 ({m.group('via')} {line})")

    return []
