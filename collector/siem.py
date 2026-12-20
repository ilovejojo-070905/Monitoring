"""보안 로그 외부 전송 (제로 트러스트 3단계, 2026-12-20).

감사 로그와 보안 이벤트를 통합 로그 서버(SIEM, syslog 서버)로 바로 보낸다. 서버가 침해돼 로그가 지워지거나
바뀌어도 밖에 사본이 남는다.

- syslog(RFC 5424), UDP/TCP/TLS. 본문은 CEF(대부분의 SIEM이 읽는 형식) 또는 JSON.
- 어디까지 보냈는지(cursor)를 DB에 남긴다. 받는 쪽이 꺼져 있으면(TCP/TLS) 쌓아 두었다가 이어서 보낸다.
  UDP는 받는 쪽이 꺼져 있어도 알 수 없어 그 사이의 로그는 사라진다.
- 켠 시점부터 보낸다(과거 로그를 한꺼번에 쏟아내지 않는다).
"""
import datetime
import json
import os
import socket
import ssl
import threading
import time

import storage
import validation

SETTING_KEY = 'siem_forward'
CURSOR_KEY = 'siem_cursor'
EVENT_TYPE = 'SIEM_FORWARD'
DEFAULTS = {'enabled': False, 'host': '', 'port': 514, 'protocol': 'udp', 'format': 'cef', 'caPem': ''}
PROTOCOLS, FORMATS = ('udp', 'tcp', 'tls'), ('cef', 'json')
BATCH = 500
MAX_BATCHES = 20            # 한 번에 1만 건까지 -- 오래 끊겼다 이어질 때 다른 작업을 막지 않게
MAX_UDP = 8000
TIMEOUT = 5
ALERT_AFTER_MS = 10 * 60000
FACILITY = 13               # log audit

_LOCK = threading.Lock()
_STATE = {'lastOkAt': None, 'sent': 0, 'error': None, 'failSince': None, 'alerted': False}


class SiemError(Exception):
    pass


def reset_memory():
    _STATE.update(lastOkAt=None, sent=0, error=None, failSince=None, alerted=False)


# ------------------------------------------------------------- 설정
def get_settings():
    try:
        saved = json.loads(storage.get_setting(SETTING_KEY) or '{}')
    except Exception:
        saved = {}
    return {**DEFAULTS, **{k: v for k, v in saved.items() if k in DEFAULTS}} if isinstance(saved, dict) else dict(DEFAULTS)


def normalize_settings(body):
    if not isinstance(body, dict):
        raise ValueError('설정 형식이 올바르지 않습니다')
    s = get_settings()
    s['enabled'] = bool(body.get('enabled', s['enabled']))
    s['host'] = str(body.get('host', s['host']) or '').strip()
    s['protocol'], s['format'] = body.get('protocol', s['protocol']), body.get('format', s['format'])
    s['caPem'] = str(body.get('caPem', s['caPem']) or '').strip()
    port = body.get('port', s['port'])
    if not validation.is_valid_port(port):
        raise ValueError('포트는 1~65535 사이의 숫자여야 합니다')
    s['port'] = int(port)
    if s['protocol'] not in PROTOCOLS or s['format'] not in FORMATS:
        raise ValueError('전송 방식이나 형식이 올바르지 않습니다')
    if s['host'] and not validation.is_valid_host(s['host']):
        raise ValueError('로그 서버 주소 형식이 올바르지 않습니다')
    if s['enabled'] and not s['host']:
        raise ValueError('로그 서버 주소를 입력해주세요')
    if s['caPem']:
        if len(s['caPem']) > 20000:
            raise ValueError('인증서가 너무 깁니다')
        try:
            ssl.create_default_context(cadata=s['caPem'])
        except (ssl.SSLError, ValueError, TypeError):      # TypeError: 한글 등이 섞인 글
            raise ValueError('로그 서버의 CA 인증서(PEM)를 읽을 수 없습니다')
    return s


def set_settings(s):
    before = get_settings()
    storage.set_setting(SETTING_KEY, json.dumps(s))
    if s['enabled'] and not before['enabled']:
        _save_cursor(_max_ids())
    with _LOCK:
        reset_memory()
    if not s['enabled']:
        _close_incident('전송을 끔')


# ------------------------------------------------------------- 보낼 내용
def _max_ids():
    conn = storage.get_db()
    try:
        return {t: conn.execute(f'SELECT COALESCE(MAX(id),0) n FROM {t}').fetchone()['n'] for t in ('audit_log', 'incidents')}
    finally:
        conn.close()


def _cursor():
    try:
        c = json.loads(storage.get_setting(CURSOR_KEY) or '')
        return {'audit_log': int(c['audit_log']), 'incidents': int(c['incidents'])}
    except Exception:
        return None


def _save_cursor(c):
    storage.set_setting(CURSOR_KEY, json.dumps(c))


_BAD = ('FAIL', 'FORBIDDEN', 'BLOCKED', 'REFUSED', 'DENIED', 'LOCKED', 'UNTRUSTED', 'HELD', 'CHANGED_IP', 'IP_CHANGED')


def audit_record(r):
    action = r['action'] or ''
    return {'id': f"audit-{r['id']}", 'ts': r['ts'], 'type': 'audit', 'event': action, 'severity': 'warn' if any(b in action for b in _BAD) else 'info',
            'user': r['username'] or '', 'src': r['source_ip'] or '', 'target': r['target'] or '', 'message': r['details'] or ''}


def incident_record(r):
    return {'id': f"incident-{r['id']}", 'ts': r['ts'], 'type': 'incident', 'event': r['event_type'] or 'SECURITY', 'severity': r['severity'],
            'user': '', 'src': '', 'target': r['device_id'] or '', 'message': r['message'] or ''}


def collect(cursor, limit=BATCH):
    """-> (기록들, 다음 cursor). DB를 예전 백업으로 되돌려 번호가 줄었으면 지금 끝에서 다시 시작한다."""
    top = _max_ids()
    cur = {t: min(cursor[t], top[t]) for t in top}
    conn = storage.get_db()
    try:
        a = conn.execute('SELECT * FROM audit_log WHERE id>? ORDER BY id LIMIT ?', (cur['audit_log'], limit)).fetchall()
        i = conn.execute("SELECT * FROM incidents WHERE id>? AND id<=? AND category='SECURITY' ORDER BY id LIMIT ?", (cur['incidents'], top['incidents'], limit)).fetchall()
    finally:
        conn.close()
    nxt = {'audit_log': a[-1]['id'] if a else cur['audit_log'], 'incidents': i[-1]['id'] if len(i) == limit else top['incidents']}
    return sorted([audit_record(r) for r in a] + [incident_record(r) for r in i], key=lambda r: r['ts']), nxt


def _one_line(v):
    return ' '.join(str(v).split())


def _cef(r):
    head = lambda v: _one_line(v).replace('\\', '\\\\').replace('|', '\\|')
    ext = lambda v: _one_line(v).replace('\\', '\\\\').replace('=', '\\=')
    sev = {'crit': 9, 'warn': 6}.get(r['severity'], 3)
    fields = [('rt', r['ts']), ('externalId', r['id']), ('cat', r['type']), ('suser', r['user']), ('src', r['src']), ('cs1Label', 'target'), ('cs1', r['target']), ('msg', r['message'])]
    if not r['target']:
        fields = [f for f in fields if f[0] not in ('cs1Label', 'cs1')]
    return f"CEF:0|InfraSight|InfraSight|1|{head(r['event'])}|{head(r['event'])}|{sev}|" + ' '.join(f'{k}={ext(v)}' for k, v in fields if v != '')


def build(r, fmt, host):
    """한 건의 syslog 메시지(RFC 5424)."""
    pri = FACILITY * 8 + {'crit': 2, 'warn': 4}.get(r['severity'], 6)
    t = datetime.datetime.fromtimestamp(r['ts'] / 1000, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'
    body = _cef(r) if fmt == 'cef' else json.dumps(r, ensure_ascii=False)
    name = ''.join(c for c in host if 33 <= ord(c) <= 126)[:255] or '-'
    return f"<{pri}>1 {t} {name} InfraSight {os.getpid()} {r['type']} - {body}".encode('utf-8')


# ------------------------------------------------------------- 보내기
def deliver(s, messages):
    """보내지 못하면 SiemError. TCP/TLS는 길이를 앞에 붙여(RFC 6587/5425) 한 연결로 보낸다."""
    try:
        if s['protocol'] == 'udp':
            info = socket.getaddrinfo(s['host'], s['port'], type=socket.SOCK_DGRAM)[0]
            with socket.socket(info[0], socket.SOCK_DGRAM) as sock:
                for m in messages:
                    sock.sendto(m[:MAX_UDP].decode('utf-8', 'ignore').encode('utf-8'), info[4])
            return
        with socket.create_connection((s['host'], s['port']), timeout=TIMEOUT) as raw:
            sock = raw
            if s['protocol'] == 'tls':
                ctx = ssl.create_default_context(cadata=s['caPem'] or None)
                sock = ctx.wrap_socket(raw, server_hostname=s['host'])
            try:
                sock.sendall(b''.join(str(len(m)).encode() + b' ' + m for m in messages))
                # 상대가 받자마자 끊었는지(설정 오류 등) 확인한다. 정상 syslog 서버는 아무 대답도 하지 않는다.
                sock.settimeout(0.2)
                try:
                    if sock.recv(1) == b'':
                        raise SiemError('로그 서버가 연결을 바로 끊었습니다')
                except (socket.timeout, ssl.SSLWantReadError):
                    pass
            finally:
                if sock is not raw:
                    sock.close()
    except ssl.SSLCertVerificationError:
        raise SiemError('로그 서버의 인증서를 확인할 수 없습니다. 로그 서버의 CA 인증서를 등록했는지, 주소가 인증서와 같은지 확인해주세요')
    except ssl.SSLError as e:
        raise SiemError(f'암호화 연결에 실패했습니다: {e.reason or e}')
    except socket.gaierror:
        raise SiemError('로그 서버 주소를 찾을 수 없습니다')
    except (socket.timeout, TimeoutError):
        raise SiemError('로그 서버가 응답하지 않습니다 (주소, 포트, 방화벽을 확인해주세요)')
    except ConnectionRefusedError:
        raise SiemError('로그 서버가 연결을 거부했습니다 (포트와 수신 프로그램을 확인해주세요)')
    except OSError as e:
        raise SiemError(f'로그 서버로 보내지 못했습니다: {e.strerror or e}')


def send_test(s, by):
    r = {'id': 'test', 'ts': int(time.time() * 1000), 'type': 'test', 'event': 'SIEM_TEST', 'severity': 'info', 'user': by, 'src': '', 'target': '',
         'message': 'InfraSight 보안 로그 전송 시험입니다'}
    deliver(s, [build(r, s['format'], socket.gethostname())])


def tick(now_ms=None):
    """10초마다. -> 보낸 건수"""
    s = get_settings()
    if not s['enabled'] or not _LOCK.acquire(blocking=False):
        return 0
    try:
        now_ms, total, host = now_ms or int(time.time() * 1000), 0, socket.gethostname()
        cursor = _cursor()
        if cursor is None:
            cursor = _max_ids()
            _save_cursor(cursor)
        for _ in range(MAX_BATCHES):
            records, nxt = collect(cursor)
            if records:
                try:
                    deliver(s, [build(r, s['format'], host) for r in records])
                except SiemError as e:
                    _failed(str(e), now_ms)
                    return total
            if nxt != cursor:
                _save_cursor(nxt)
            cursor = nxt
            if not records:
                break
            total += len(records)
        if total:
            _STATE.update(lastOkAt=now_ms, error=None, failSince=None, alerted=False, sent=_STATE['sent'] + total)
            _close_incident('다시 전송됨')
        return total
    finally:
        _LOCK.release()


def _failed(why, now_ms):
    _STATE['error'] = why
    _STATE['failSince'] = _STATE['failSince'] or now_ms
    if not _STATE['alerted'] and now_ms - _STATE['failSince'] >= ALERT_AFTER_MS:
        _STATE['alerted'] = True
        storage.add_incident('warn', 'InfraSight 보안', 'SECURITY', f'[보안] 보안 로그를 외부 로그 서버로 보내지 못하고 있습니다 -- {why}. 쌓아 두었다가 연결되면 이어서 보냅니다',
                             device_id='siem', event_type=EVENT_TYPE)


def _close_incident(why):
    if storage.has_open_incident('siem', EVENT_TYPE):
        storage.add_incident('info', 'InfraSight 보안', 'SECURITY', f'[보안] 보안 로그 외부 전송 -- {why}', device_id='siem', event_type=EVENT_TYPE, _no_alert=True)


def status():
    s, waiting = get_settings(), 0
    cursor = _cursor()
    if s['enabled'] and cursor:
        conn = storage.get_db()
        waiting = conn.execute("SELECT (SELECT COUNT(*) FROM audit_log WHERE id>?) + (SELECT COUNT(*) FROM incidents WHERE id>? AND category='SECURITY') n",
                               (cursor['audit_log'], cursor['incidents'])).fetchone()['n']
        conn.close()
    return {'settings': s, 'lastOkAt': _STATE['lastOkAt'], 'sent': _STATE['sent'], 'error': _STATE['error'], 'failSince': _STATE['failSince'], 'waiting': waiting}
