"""에이전트 통신 암호화 (제로 트러스트 가이드라인 3.3.1, 2026-12-20).

에이전트는 지금까지 http://<서버>:5057로 보고했다(토큰과 자료가 그대로 보임). 1.9.0부터는
https://<서버>:8443(Caddy)로 보고한다. 한꺼번에 바꾸면 연결이 끊길 수 있어 단계를 나눈다:

1. 서버가 1.9.0 이상 에이전트의 보고에 답할 때 tls={url, ca, only}를 알려준다. ca는 이 서버의
   로컬 인증 기관(mkcert) 인증서 -- 에이전트는 이 기관이 발급한 인증서만 믿는다.
   새로 받는 설치 파일에는 처음부터 들어 있다.
2. 에이전트는 https로 보고하고, 안 되면 http로 돌아가 보고를 이어간다(연결이 끊기지 않게).
   서버는 에이전트별로 어떤 방식으로 왔는지 기록해 보안 화면에 보여준다.
3. 모두 암호화된 것을 확인한 뒤 관리자가 "암호화되지 않은 통신 거부"를 켜면, 서버는 http 보고를
   받지 않고 에이전트도 http로 돌아가지 않는다(only).

인증서가 이 서버 주소와 맞지 않거나 로컬 인증 기관 파일을 찾지 못하면 tls를 알려주지 않는다
(= 예전처럼 동작).
"""
import hashlib
import os
import threading
import time

import storage

HTTPS_PORT = 8443
REQUIRE_KEY = 'agent_require_tls'
MIN_VERSION = (1, 9, 0)
CERT_DIR = os.path.join(storage.BASE_DIR, 'certs')
_CACHE_SEC = 5
_LOCK = threading.Lock()
_info_cache = {}       # {'sig', 'value'}
_require_cache = (0.0, False)
_seen = {}             # key -> (secure, version, error) -- 바뀔 때만 DB에 쓴다
_SEEN_WRITE_SEC = 3600


def _ca_candidates():
    roots = [os.path.join(CERT_DIR, 'rootCA.pem')]
    for base in (os.environ.get('CAROOT'),
                 os.path.join(os.environ['LOCALAPPDATA'], 'mkcert') if os.environ.get('LOCALAPPDATA') else None,
                 os.path.join(os.path.expanduser('~'), 'AppData', 'Local', 'mkcert')):
        if base:
            roots.append(os.path.join(base, 'rootCA.pem'))
    return roots


def _load_info(ip):
    """-> ({url, ca, fp}, None) 또는 (None, 사유)"""
    from cryptography import x509
    import ipaddress
    try:
        with open(os.path.join(CERT_DIR, 'infrasight.crt'), 'rb') as f:
            leaf = x509.load_pem_x509_certificate(f.read())
    except Exception:
        return None, 'HTTPS 인증서(certs\\infrasight.crt)를 읽을 수 없습니다'
    try:
        names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if ipaddress.ip_address(ip) not in names.get_values_for_type(x509.IPAddress):
            return None, f'HTTPS 인증서에 이 서버 주소({ip})가 없습니다'
    except Exception:
        return None, f'HTTPS 인증서에 이 서버 주소({ip})가 없습니다'
    for path in _ca_candidates():
        try:
            with open(path, 'rb') as f:
                pem = f.read()
            ca = x509.load_pem_x509_certificate(pem)
            leaf.verify_directly_issued_by(ca)
        except Exception:
            continue
        pem = pem.decode('ascii').replace('\r\n', '\n').strip() + '\n'
        url = f'https://{ip}:{HTTPS_PORT}'
        return {'url': url, 'ca': pem, 'fp': fingerprint(url, pem)}, None
    return None, '인증서를 발급한 로컬 인증 기관 파일(rootCA.pem)을 찾지 못했습니다'


def fingerprint(url, ca):
    """에이전트가 이미 같은 정보를 갖고 있는지 비교하는 값 -- agent.py _tls_fp()와 같은 계산."""
    return hashlib.sha256((url + '\n' + ca).encode('utf-8')).hexdigest()[:16]


def info():
    """-> ({url, ca, fp} 또는 None, 안 되는 사유 또는 None). 인증서가 바뀌거나 1분이 지나면 다시 읽는다."""
    try:
        mtime = os.stat(os.path.join(CERT_DIR, 'infrasight.crt')).st_mtime_ns
    except OSError:
        mtime = None
    sig = (CERT_DIR, mtime, int(time.time() // 60))
    with _LOCK:
        if _info_cache.get('sig') == sig:
            return _info_cache['value']
    value = _load_info(storage.get_lan_ip())
    with _LOCK:
        _info_cache.update(sig=sig, value=value)
    return value


def require_tls():
    """암호화되지 않은 에이전트 통신을 거부하는지 (모든 요청에서 불리므로 몇 초 기억)."""
    global _require_cache
    at, val = _require_cache
    now = time.monotonic()
    if at and now - at < _CACHE_SEC:
        return val
    val = storage.get_setting(REQUIRE_KEY) == '1'
    _require_cache = (now, val)
    return val


def set_require_tls(enabled):
    global _require_cache
    storage.set_setting(REQUIRE_KEY, '1' if enabled else '0')
    _require_cache = (0.0, False)


def reset_cache():
    global _require_cache
    with _LOCK:
        _info_cache.clear()
        _seen.clear()
    _require_cache = (0.0, False)


def embed():
    """설치 파일에 넣을 tls 정보 (없으면 None)."""
    i, _ = info()
    return {'url': i['url'], 'ca': i['ca'], 'only': require_tls()} if i else None


def on_report(key, secure, version, agent_state):
    """보고 한 건의 통신 방식을 기록하고, 에이전트에게 알려줄 tls(바뀐 것이 있을 때만) 또는 None.
    key는 'pc:<id>' 또는 'dev:<id>', agent_state는 보고에 실려 온 tls={fp, only, err}."""
    st = agent_state if isinstance(agent_state, dict) else None
    err = (str(st.get('err') or '')[:200] or None) if st else None
    now = time.time()
    cur = (bool(secure), str(version or '')[:40] or None, err)
    with _LOCK:
        prev = _seen.get(key)
        write = not prev or prev[0] != cur or now - prev[1] > _SEEN_WRITE_SEC
        if write:
            _seen[key] = (cur, now)
    if write:
        conn = storage.get_db()
        try:
            conn.execute('INSERT INTO agent_transport(key,secure,version,error,ts) VALUES (?,?,?,?,?) '
                         'ON CONFLICT(key) DO UPDATE SET secure=excluded.secure, version=excluded.version, '
                         'error=excluded.error, ts=excluded.ts',
                         (key, int(cur[0]), cur[1], cur[2], int(now * 1000)))
            conn.commit()
        finally:
            conn.close()
    if st is None:      # 1.9.0 이전 에이전트는 tls를 모른다
        return None
    i, _ = info()
    if not i:
        return None
    only = require_tls()
    if st.get('fp') == i['fp'] and bool(st.get('only')) == only:
        return None
    return {'url': i['url'], 'ca': i['ca'], 'only': only}


def summary():
    """보안 화면용: 등록된 에이전트별 통신 방식."""
    from collector import pc_agents
    conn = storage.get_db()
    try:
        seen = {r['key']: r for r in conn.execute('SELECT * FROM agent_transport').fetchall()}
    finally:
        conn.close()
    items = []
    for pc in storage.list_pc_agents():
        items.append(('pc:' + pc['id'], pc.get('hostname') or pc['id'], 'PC', pc.get('agent_version')))
    for d in storage.load_devices():
        if d['mode'] == 'agent':
            items.append(('dev:' + d['id'], d['name'], '서버', None))
    secure, plain = [], []
    for key, name, kind, ver in items:
        r = seen.get(key)
        ver = (r['version'] if r else None) or ver
        row = {'name': name, 'kind': kind, 'version': ver, 'lastAt': r['ts'] if r else None}
        if r and r['secure']:
            secure.append(row)
            continue
        pv = pc_agents.parse_version(ver)
        if r is None and not pv:
            row['reason'] = '아직 보고가 없습니다'
        elif not pv or pv < MIN_VERSION:
            row['reason'] = f"버전 {ver or '알 수 없음'} -- 1.9.0 이상으로 업데이트 필요"
        else:
            row['reason'] = (r['error'] if r else None) or '전환 중'
        plain.append(row)
    i, why = info()
    return {'available': bool(i), 'unavailableReason': why, 'url': i['url'] if i else None, 'require': require_tls(),
            'secure': secure, 'plain': plain, 'total': len(items)}
