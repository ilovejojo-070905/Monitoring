"""소프트웨어 취약점 점검과 구성 목록(SBOM) (제로 트러스트 3단계, 2026-12-20).

InfraSight가 쓰는 파이썬 패키지와 Caddy의 "실제로 설치된 버전"을 공개 취약점 DB(OSV.dev)에 물어본다.
- 밖으로 보내는 것은 패키지 이름과 버전뿐이다(서버 이름, IP, 계정은 보내지 않는다). 그래도 외부 통신이므로
  자동 점검은 기본이 꺼짐이고, 관리자가 켜거나 [지금 점검]을 눌렀을 때만 나간다.
- 찾은 것은 알리기만 한다. 패키지를 스스로 올리지 않는다(함께 쓰는 다른 프로그램까지 망가질 수 있다).
- 파이썬 자체와 Windows는 이 DB로 확인할 수 없어 버전만 보여준다.

명령줄: python -m collector.vuln_check --sbom sbom.cdx.json   (릴리스 빌드가 구성 목록을 새로 쓸 때)
"""
import json
import os
import platform
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from importlib import metadata

import storage

API = 'https://api.osv.dev/v1'
SETTING_KEY = 'vuln_check'
EVENT_TYPE = 'VULNERABILITY'
INTERVAL_MS = 7 * 86400000
RETRY_MS = 6 * 3600000
TIMEOUT = 20
LEVELS = ('CRITICAL', 'HIGH', 'MODERATE', 'LOW', 'UNKNOWN')
_LOCK = threading.Lock()
_JOB = {'running': False}
_RETRY_AT = 0


class VulnError(Exception):
    pass


# ------------------------------------------------------------- 무엇이 설치돼 있나
def _req_names(lines):
    for line in lines:
        line = line.split('#')[0].strip()
        if not line or 'extra ==' in line:      # 설치하지 않은 선택 기능의 의존성
            continue
        m = re.match(r'[A-Za-z0-9][A-Za-z0-9._-]*', line)
        if m:
            yield m.group(0)


def _canon(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def python_packages():
    """requirements.txt에서 시작해 실제로 설치된 의존성까지 -> [{name, version}] (이 PC의 다른 프로그램 것은 빼고)"""
    path = os.path.join(storage.BASE_DIR, 'requirements.txt')
    try:
        with open(path, encoding='utf-8') as f:
            todo = list(_req_names(f))
    except OSError:
        raise VulnError('requirements.txt를 찾지 못해 구성 목록을 만들 수 없습니다')
    out = {}
    while todo:
        key = _canon(todo.pop())
        if key in out:
            continue
        try:
            dist = metadata.distribution(key)
        except metadata.PackageNotFoundError:
            continue        # 다른 OS/버전에서만 쓰는 의존성
        out[key] = {'name': dist.metadata['Name'], 'version': dist.version}
        todo += _req_names(dist.requires or [])
    return sorted(out.values(), key=lambda p: p['name'].lower())


def caddy_version():
    """실행 중인 Caddy의 버전(예: 2.10.0), 모르면 None."""
    try:
        import psutil
        exe = next((p.info['exe'] for p in psutil.process_iter(['name', 'exe']) if (p.info['name'] or '').lower() in ('caddy.exe', 'caddy') and p.info['exe']), None)
        if not exe:
            return None
        out = subprocess.run([exe, 'version'], capture_output=True, text=True, timeout=10, creationflags=0x08000000 if os.name == 'nt' else 0).stdout
        m = re.match(r'v?(\d+\.\d+\.\d+\S*)', out.strip())
        return m.group(1) if m else None
    except Exception:
        return None


def components():
    """-> [{name, version, ecosystem, purl}]"""
    out = [dict(p, ecosystem='PyPI', purl=f"pkg:pypi/{_canon(p['name'])}@{p['version']}") for p in python_packages()]
    caddy = caddy_version()
    if caddy:
        out.append({'name': 'github.com/caddyserver/caddy/v2', 'version': caddy, 'ecosystem': 'Go', 'purl': f'pkg:golang/github.com/caddyserver/caddy/v2@v{caddy}'})
    return out


def sbom():
    """CycloneDX 1.5 구성 목록."""
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
            'metadata': {'timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                         'component': {'type': 'application', 'bom-ref': 'infrasight', 'name': 'InfraSight'}},
            'components': [{'type': 'library', 'bom-ref': c['purl'], 'name': c['name'], 'version': c['version'], 'purl': c['purl']} for c in components()]
            + [{'type': 'platform', 'bom-ref': 'python', 'name': 'Python', 'version': platform.python_version()}]}


# ------------------------------------------------------------- OSV 조회
def _http(path, body=None):
    req = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={'Content-Type': 'application/json', 'User-Agent': 'vulnerability-check'})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.load(r)
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise VulnError(f'취약점 정보 서버(osv.dev)에 연결하지 못했습니다: {getattr(e, "reason", None) or e}')


def _fixed_versions(vuln, comp):
    out = []
    for a in vuln.get('affected') or []:
        pkg = a.get('package') or {}
        if _canon(pkg.get('name') or '') != _canon(comp['name']):
            continue
        for rng in a.get('ranges') or []:
            if rng.get('type') != 'GIT':
                out += [e['fixed'] for e in rng.get('events') or [] if e.get('fixed')]
    return sorted(set(out), key=_version_key)


def _version_key(v):
    return [int(n) for n in re.findall(r'\d+', v)]


def query(comps):
    """-> [{id, aliases, package, version, level, summary, fixed, url}] 같은 취약점이 여러 번호로 나오면 하나로 묶는다."""
    res = _http('/querybatch', {'queries': [{'package': {'name': c['name'], 'ecosystem': c['ecosystem']}, 'version': c['version']} for c in comps]})
    results = res.get('results')
    if not isinstance(results, list) or len(results) != len(comps):
        raise VulnError('취약점 정보 서버의 응답 형식이 예상과 다릅니다')
    pairs = [(c, v['id']) for c, r in zip(comps, results) for v in (r or {}).get('vulns') or []]
    with ThreadPoolExecutor(6) as ex:
        details = dict(zip({i for _, i in pairs}, ex.map(lambda i: _http('/vulns/' + i), {i for _, i in pairs})))
    merged = []
    for comp, vid in pairs:
        v = details[vid]
        if v.get('withdrawn'):
            continue
        ids = {vid, *(v.get('aliases') or [])}
        level = str((v.get('database_specific') or {}).get('severity') or '').upper()
        level = {'MEDIUM': 'MODERATE'}.get(level, level if level in LEVELS else 'UNKNOWN')
        same = next((m for m in merged if m['package'] == comp['name'] and ids & m['_ids']), None)
        if not same:
            same = {'_ids': set(), 'package': comp['name'], 'version': comp['version'], 'level': 'UNKNOWN', 'summary': '', 'fixed': []}
            merged.append(same)
        same['_ids'] |= ids
        same['fixed'] = sorted({*same['fixed'], *_fixed_versions(v, comp)}, key=_version_key)
        same['summary'] = same['summary'] or (v.get('summary') or (v.get('details') or '').split('\n')[0])[:300]
        same['level'] = min(same['level'], level, key=LEVELS.index)
    for m in merged:
        ids = m.pop('_ids')
        m['id'] = min(ids, key=lambda i: (not i.startswith('CVE-'), not i.startswith('GHSA-'), i))
        m['aliases'] = sorted(ids - {m['id']})
        m['url'] = 'https://osv.dev/vulnerability/' + next((i for i in sorted(ids) if i in details), m['id'])
    return sorted(merged, key=lambda m: (LEVELS.index(m['level']), m['package'].lower(), m['id']))


# ------------------------------------------------------------- 상태
def _state():
    try:
        s = json.loads(storage.get_setting(SETTING_KEY) or '{}')
    except Exception:
        s = {}
    return s if isinstance(s, dict) else {}


def _save(**changes):
    with _LOCK:
        s = _state()
        s.update(changes)
        storage.set_setting(SETTING_KEY, json.dumps(s, ensure_ascii=False))
    return s


def _open_vulns(s):
    ignored = s.get('ignored') or {}
    return [v for v in (s.get('result') or {}).get('vulns') or [] if v['id'] not in ignored]


def status():
    s = _state()
    ignored = s.get('ignored') or {}
    res = s.get('result') or {}
    return {'auto': bool(s.get('auto')), 'running': _JOB['running'], 'checkedAt': res.get('at'), 'packages': res.get('packages'), 'error': s.get('error'),
            'errorAt': s.get('errorAt'), 'python': platform.python_version(),
            'vulns': [dict(v, ignored=ignored.get(v['id'])) for v in res.get('vulns') or []], 'open': len(_open_vulns(s)),
            'openHigh': sum(v['level'] in ('CRITICAL', 'HIGH') for v in _open_vulns(s))}


def run(now_ms=None):
    """지금 점검 -> status(). 실패하면 지난 결과는 남기고 이유를 기록한다."""
    now_ms = now_ms or int(time.time() * 1000)
    try:
        comps = components()
        vulns = query(comps)
    except VulnError as e:
        _save(error=str(e), errorAt=now_ms)
        raise
    s = _state()
    known = set(s.get('alerted') or [])
    _save(result={'at': now_ms, 'packages': len(comps), 'vulns': vulns}, error=None, errorAt=None, alerted=sorted(v['id'] for v in vulns))
    _sync_incident([v for v in _open_vulns(_state()) if v['id'] not in known])
    return status()


def _sync_incident(fresh):
    """새로 찾은 취약점만 한 건으로 묶어 알리고, 남은 것이 없으면 닫는다."""
    left = _open_vulns(_state())
    is_open = storage.has_open_incident('vuln-check', EVENT_TYPE)
    if fresh:
        worst = min((v['level'] for v in fresh), key=LEVELS.index)
        names = ', '.join(sorted({f"{v['package']} {v['version']}" for v in fresh}))
        if is_open:      # 이미 열린 알림에 묻히지 않게 닫고 새로 알린다
            storage.add_incident('info', 'InfraSight 보안', 'SECURITY', '[보안] 취약점 목록이 바뀌었습니다', device_id='vuln-check', event_type=EVENT_TYPE, _no_alert=True)
        storage.add_incident('crit' if worst == 'CRITICAL' else 'warn', 'InfraSight 보안', 'SECURITY',
                             f'[보안] InfraSight 서버가 쓰는 소프트웨어에서 알려진 취약점 {len(fresh)}건을 새로 찾았습니다 -- {names[:200]}. 제로 트러스트 현황 화면에서 확인해주세요',
                             device_id='vuln-check', event_type=EVENT_TYPE)
    elif is_open and not left:
        storage.add_incident('info', 'InfraSight 보안', 'SECURITY', '[보안] 알려진 취약점이 모두 해결되었습니다', device_id='vuln-check', event_type=EVENT_TYPE, _no_alert=True)


def start():
    """화면의 [지금 점검] -- 뒤에서 돌리고 화면이 상태를 읽는다. -> 이미 돌고 있으면 False"""
    with _LOCK:
        if _JOB['running']:
            return False
        _JOB['running'] = True

    def work():
        try:
            run()
        except VulnError:
            pass            # 이유는 status()의 error로 보인다
        except Exception as e:
            _save(error=f'점검하지 못했습니다 ({type(e).__name__})', errorAt=int(time.time() * 1000))
            from applog import app_logger
            app_logger.exception('vuln_check failed')
        finally:
            _JOB['running'] = False
    threading.Thread(target=work, name='vuln-check', daemon=True).start()
    return True


def set_auto(enabled):
    _save(auto=bool(enabled))


def set_ignored(package, by, reason):
    """이 패키지에서 지금까지 찾은 취약점을 "해당 없음"으로 둔다(reason=None이면 되돌린다). 나중에 새로 나온
    취약점은 다시 알린다. -> 목록에 있는 패키지면 True"""
    s = _state()
    ids = [v['id'] for v in (s.get('result') or {}).get('vulns') or [] if v['package'] == package]
    if not ids:
        return False
    ignored = {k: v for k, v in (s.get('ignored') or {}).items() if k not in ids}
    if reason:
        ignored.update({i: {'by': by, 'reason': reason, 'at': int(time.time() * 1000)} for i in ids})
    _save(ignored=ignored)
    _sync_incident([])
    return True


def tick(now_ms=None):
    """1시간마다: 자동 점검이 켜져 있으면 1주일에 한 번. 실패하면 6시간 뒤 다시."""
    global _RETRY_AT
    now_ms = now_ms or int(time.time() * 1000)
    s = _state()
    if not s.get('auto') or now_ms < _RETRY_AT or now_ms - ((s.get('result') or {}).get('at') or 0) < INTERVAL_MS:
        return False
    _RETRY_AT = now_ms + RETRY_MS
    try:
        run(now_ms)
        return True
    except VulnError:
        return False


if __name__ == '__main__':
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == '--sbom':
        with open(sys.argv[2], 'w', encoding='utf-8', newline='\n') as f:
            json.dump(sbom(), f, ensure_ascii=False, indent=2)
        print('구성 목록 저장:', sys.argv[2])
    else:
        print(__doc__)
