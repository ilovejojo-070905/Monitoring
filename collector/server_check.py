"""InfraSight 서버 PC 자체 점검 (제로 트러스트, 2026-12-30).

장비 비밀번호와 백업이 모두 있는 PC인데 정작 이 PC의 상태는 아무도 보지 않았다(방화벽 꺼짐, 토렌트 실행 중 등).
- 읽기만 한다. 고치는 방법은 안내만 하고 Windows 설정은 바꾸지 않는다.
- 백신/업데이트/OS 지원/BitLocker는 PC 에이전트의 수집(agent.collect_posture)과 판정(pc_security.assess)을 그대로 쓴다.
- 서버 계정은 관리자 권한이 아니므로, 일반 권한으로 읽을 수 있는 것만 본다. 못 읽으면 '확인 안 됨'으로 둔다.
"""
import getpass
import json
import os
import threading
import time

import storage

SETTING_KEY = 'server_check'
INTERVAL_MS = 6 * 3600000
RETRY_MS = 3600000
_LOCK = threading.Lock()
_JOB = {'running': False}
_RETRY_AT = 0

P2P = ('utorrent', 'µtorrent', 'μtorrent', 'bittorrent', 'btweb', 'transmission-qt', 'deluge', 'emule', 'vuze', 'tixati', 'frostwire')
REMOTE = {'anydesk': 'AnyDesk', 'teamviewer': 'TeamViewer', 'chrome remote desktop': 'Chrome 원격 데스크톱', 'remoting_host': 'Chrome 원격 데스크톱',
          'tailscale': 'Tailscale', 'zerotier': 'ZeroTier', 'rustdesk': 'RustDesk', 'vnc': 'VNC', 'splashtop': 'Splashtop', 'logmein': 'LogMeIn',
          'radmin': 'Radmin', 'ngrok': 'ngrok'}
WIDE_SIDS = {'S-1-1-0': '모든 사용자', 'S-1-5-11': '로그인한 사용자', 'S-1-5-32-545': 'Users', 'S-1-5-32-546': 'Guests'}
# 쓰기, 덧붙이기, 하위 삭제, 삭제, 일반 쓰기, 전체
WRITE_MASK = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000000 | 0x10000000
PROFILE = {1: ('Domain', '도메인'), 2: ('Private', '개인'), 4: ('Public', '공용')}


def _item(key, status, title, text, fix=None):
    return {'key': key, 'status': status, 'title': title, 'text': text, 'fix': fix or []}


# ------------------------------------------------------------- 읽기 (Windows)
def _reg(path, name=None):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            if name:
                return winreg.QueryValueEx(k, name)[0]
            return [winreg.EnumValue(k, i)[1] for i in range(winreg.QueryInfoKey(k)[1])]
    except OSError:
        return None


def parse_rule(s):
    """방화벽 규칙 한 줄('v2.32|Action=Allow|Active=TRUE|Dir=In|...') -> {이름: [값, ...]}"""
    out = {}
    for part in str(s).split('|')[1:]:
        k, eq, v = part.partition('=')
        if eq:
            out.setdefault(k, []).append(v)
    return out


def rule_allows(rule, port, exe, profile):
    """이 규칙이 켜진 프로필에서 exe의 TCP port로 들어오는 것을 허용하는지"""
    def one(k):
        return (rule.get(k) or [None])[0]
    if one('Action') != 'Allow' or one('Active') != 'TRUE' or one('Dir') != 'In' or one('Protocol') not in (None, '6', '256'):
        return False
    if rule.get('Profile') and profile not in rule['Profile']:
        return False
    ports = rule.get('LPort', [])
    ranges = [r.split('-') for r in rule.get('LPort2_10', []) if '-' in r]
    if (ports or ranges) and str(port) not in ports and not any(a.isdigit() and b.isdigit() and int(a) <= port <= int(b) for a, b in ranges):
        return False
    app = one('App')
    if not app:
        return bool(ports or ranges)
    return os.path.normcase(os.path.expandvars(app)) == os.path.normcase(exe or '')


def _firewall():
    """-> {'active': [1,2,4 중 지금 쓰는 것], 'off': [꺼진 것]} 또는 None"""
    try:
        import pythoncom
        import win32com.client
        pythoncom.CoInitialize()
        try:
            p = win32com.client.Dispatch('HNetCfg.FwPolicy2')
            return {'active': [b for b in PROFILE if p.CurrentProfileTypes & b], 'off': [b for b in PROFILE if not p.FirewallEnabled(b)]}
        finally:
            p = None
            pythoncom.CoUninitialize()
    except Exception:
        return None


def _listening():
    """다른 PC에서 접속할 수 있는 TCP 포트 -> [(포트, 프로그램 이름, 실행 파일 경로)]"""
    import psutil
    out = {}
    for c in psutil.net_connections('tcp'):
        if c.status != 'LISTEN' or c.laddr.ip.startswith('127.') or c.laddr.ip == '::1' or not c.pid:
            continue
        try:
            p = psutil.Process(c.pid)
            name = p.name()
            try:
                exe = p.exe()
            except psutil.Error:
                exe = None
        except psutil.Error:
            continue
        out.setdefault(c.laddr.port, (c.laddr.port, name, exe))
    return sorted(out.values())


def writable_by(path):
    """폴더에 쓰거나 지울 수 있는 일반 계정 그룹 이름들, 확인할 수 없으면 None"""
    try:
        import win32security
        dacl = win32security.GetFileSecurity(path, win32security.DACL_SECURITY_INFORMATION).GetSecurityDescriptorDacl()
        if dacl is None:
            return ['모든 사용자']
        found = []
        for i in range(dacl.GetAceCount()):
            (kind, _), mask, sid = dacl.GetAce(i)[:3]
            name = WIDE_SIDS.get(win32security.ConvertSidToStringSid(sid))
            if kind == 0 and mask & WRITE_MASK and name and name not in found:
                found.append(name)
        return found
    except Exception:
        return None


def collect():
    """이 PC의 사실 값만 모은다(판정은 judge)."""
    import psutil
    import win32net
    import agent
    import backup_vault
    f = {'posture': agent.collect_posture() or {}, 'firewall': _firewall(), 'account': f'{os.environ.get("USERDOMAIN", ".")}\\{getpass.getuser()}'}
    rules = _reg(r'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules')
    f['rules'] = None if rules is None else [parse_rule(r) for r in rules]
    ts = r'SYSTEM\CurrentControlSet\Control\Terminal Server'
    gpo = r'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    deny = _reg(gpo, 'fDenyTSConnections')
    f['rdp'] = {'deny': deny if deny is not None else _reg(ts, 'fDenyTSConnections'),
                'nla': _reg(ts + r'\WinStations\RDP-Tcp', 'UserAuthentication'), 'port': _reg(ts + r'\WinStations\RDP-Tcp', 'PortNumber') or 3389}
    try:
        f['lockout'], f['minLen'] = win32net.NetUserModalsGet(None, 3)['lockout_threshold'], win32net.NetUserModalsGet(None, 0)['min_passwd_len']
    except Exception:
        f['lockout'] = f['minLen'] = None
    try:
        users = win32net.NetUserEnum(None, 1, 2)[0]
        f['noPwAdmins'] = [u['name'] for u in users if u['priv'] == 2 and not u['flags'] & 0x2 and u['flags'] & 0x20]
    except Exception:
        f['noPwAdmins'] = None
    try:
        f['ports'] = _listening()
    except Exception:
        f['ports'] = []
    f['running'] = sorted({p.info['name'] for p in psutil.process_iter(['name']) if p.info['name']})
    f['programDir'] = (storage.BASE_DIR, writable_by(storage.BASE_DIR))
    cfg = backup_vault.get_config()
    dest = cfg['dest'] if cfg['enabled'] else ''
    f['backup'] = {'enabled': bool(cfg['enabled']), 'dest': dest, 'unc': backup_vault.is_unc(dest) if dest else False,
                   'writable': writable_by(dest) if dest and not backup_vault.is_unc(dest) else None}
    return f


# ------------------------------------------------------------- 판정
def _find_programs(names, running):
    low = [(n, n.lower()) for n in names]
    run = [n.lower() for n in running]
    p2p_run = any(w in r for r in run for w in P2P)
    hits = [n for n, l in low if any(w in l for w in P2P)]
    p2p = sorted({n for n in hits if n not in running} or set(hits), key=str.lower)      # 설치된 이름이 있으면 프로세스 이름은 뺀다
    remote = sorted({label for w, label in REMOTE.items() if any(w in l for _, l in low)})
    remote_run = {label for w, label in REMOTE.items() if any(w in r for r in run)}
    return p2p, p2p_run, remote, remote_run


def judge(f, now_ms):
    from collector import pc_security
    policy = pc_security.get_policy()
    po = f['posture']
    a = pc_security.assess(po, policy, None, now_ms)
    by = {x['key']: x for x in a['findings']}
    out = []

    # --- 방화벽: 지금 연결된 네트워크에 적용되는 것이 꺼졌는지가 중요하다 ---
    fw, third = f['firewall'], [x.get('name') for x in po.get('firewall3rd') or [] if isinstance(x, dict) and x.get('enabled')]
    active_off = [b for b in (fw or {}).get('active', []) if b in fw['off']]
    blocked = []
    if fw and fw['off'] and f['rules'] is not None:
        for port, name, exe in f['ports']:
            if port >= 49152 or not exe or os.path.normcase(exe).startswith(os.path.normcase(os.environ.get('SystemRoot', r'C:\Windows'))) \
                    or any(w in name.lower() for w in P2P):
                continue
            if any(not any(rule_allows(r, port, exe, PROFILE[b][0]) for r in f['rules']) for b in active_off):
                blocked.append(f'{port} ({name})')
    if fw is None:
        out.append(_item('firewall', 'unknown', 'Windows 방화벽', '상태를 확인하지 못함'))
    elif third:
        out.append(_item('firewall', 'good', 'Windows 방화벽', f"다른 방화벽 사용 중: {', '.join(third)}"))
    elif fw['off']:
        off = ', '.join(PROFILE[b][1] for b in fw['off'])
        fix = ['Windows 보안 → 방화벽 및 네트워크 보호에서 꺼진 네트워크를 켭니다.']
        if blocked:
            fix.insert(0, f"켜기 전에: 허용 규칙이 없어 다른 PC에서 접속이 막힐 수 있는 포트가 있습니다 -- {', '.join(blocked[:8])}. 필요한 것은 먼저 허용하세요.")
        out.append(_item('firewall', 'crit' if active_off else 'warn', 'Windows 방화벽',
                         f'꺼짐: {off}' + (' -- 지금 연결된 네트워크에 보호가 없어 모든 포트가 그대로 열려 있음' if active_off else ' (지금 쓰는 네트워크는 켜져 있음)'), fix))
    else:
        out.append(_item('firewall', 'good', 'Windows 방화벽', '모두 켜짐'))

    # --- 원격 데스크톱 ---
    rdp, port = f['rdp'], f['rdp']['port']
    rdp_open = False
    if rdp['deny'] is None:
        out.append(_item('rdp', 'unknown', '원격 데스크톱', '상태를 확인하지 못함'))
    elif rdp['deny']:
        out.append(_item('rdp', 'good', '원격 데스크톱', '꺼짐'))
    else:
        term = os.path.expandvars(r'%SystemRoot%\system32\svchost.exe')
        rdp_open = bool(active_off and not third) or any(
            rule_allows(r, port, term, PROFILE[b][0]) and str(port) in r.get('LPort', []) and not r.get('RA4') and not r.get('RA42')
            for r in f['rules'] or [] for b in (fw or {}).get('active', []))
        nla = rdp['nla'] == 1
        text = ('어디서나 접속할 수 있음' if rdp_open else '정해진 위치에서만 접속할 수 있음') + ('' if nla else ' · 접속 전 인증(NLA) 꺼짐')
        out.append(_item('rdp', 'crit' if not nla else 'warn' if rdp_open else 'good', '원격 데스크톱', text, [] if nla and not rdp_open else [
            '쓰지 않으면: 설정 → 시스템 → 원격 데스크톱을 끕니다.',
            '쓴다면: 방화벽의 "원격 데스크톱" 인바운드 규칙 → 속성 → 영역 → 원격 IP 주소에 관리 PC의 IP만 넣습니다.',
            '이 PC에 원격으로 들어오면 InfraSight의 관리자 접속 위치 제한이 적용되지 않습니다.']))

    # --- Windows 계정 ---
    if f['lockout'] is None:
        out.append(_item('lockout', 'unknown', 'Windows 로그인 실패 잠금', '설정을 확인하지 못함'))
    else:
        weak_len = f['minLen'] is not None and f['minLen'] < 8
        text = (f"{f['lockout']}번 틀리면 잠김" if f['lockout'] else '잠금 없음 -- 비밀번호를 끝없이 시도할 수 있음') + (
            f" · 비밀번호 최소 길이 {f['minLen']}자" if f['minLen'] else ' · 비밀번호 최소 길이 제한 없음' if weak_len else '')
        fix = ([] if f['lockout'] else ['관리자 PowerShell에서: net accounts /lockoutthreshold:10 /lockoutduration:30 /lockoutwindow:30']) + (
            ['관리자 PowerShell에서: net accounts /minpwlen:10 (다음에 비밀번호를 바꿀 때부터 적용)'] if weak_len else [])
        out.append(_item('lockout', ('crit' if rdp_open else 'warn') if not f['lockout'] else 'warn' if weak_len else 'good', 'Windows 로그인 실패 잠금', text, fix))
    if f['noPwAdmins'] is None:
        out.append(_item('nopw', 'unknown', 'Windows 관리자 계정', '계정을 확인하지 못함'))
    else:
        out.append(_item('nopw', 'warn' if f['noPwAdmins'] else 'good', 'Windows 관리자 계정',
                         f"비밀번호 없이도 쓸 수 있게 설정됨: {', '.join(f['noPwAdmins'])}" if f['noPwAdmins'] else '모두 비밀번호가 필요함',
                         [f'계정에 비밀번호가 있는지 먼저 확인한 뒤, 관리자 PowerShell에서: net user "{u}" /passwordreq:yes' for u in f['noPwAdmins']]))

    # --- 위험한 프로그램 ---
    names = [p for p in po.get('programs') or [] if isinstance(p, str)]
    p2p, p2p_run, remote, remote_run = _find_programs(names + f['running'], f['running'])
    bad = by.get('forbidden')
    parts = ([f"파일 공유(토렌트): {', '.join(p2p)}" + (' -- 지금 실행 중' if p2p_run else '')] if p2p else []) + ([f"금지 프로그램: {bad['detail']}"] if bad else [])
    out.append(_item('programs', 'crit' if parts else 'good', '위험한 프로그램', ' · '.join(parts) or '토렌트·금지 프로그램 없음',
                     ['서버 PC에서는 쓰지 마세요. 종료한 뒤 설정 → 앱 → 설치된 앱에서 제거합니다.'] if parts else []))
    out.append(_item('remote', 'warn' if remote else 'good', '외부 원격 접속 프로그램',
                     ', '.join(r + (' (실행 중)' if r in remote_run else '') for r in remote) or '없음',
                     ['회사 밖에서 이 PC로 들어올 수 있는 길입니다. 쓰지 않으면 제거하고, 쓴다면 그 서비스 계정에 2단계 인증을 켜세요.'] if remote else []))

    # --- 폴더 권한과 백업 위치 ---
    path, wide = f['programDir']
    out.append(_item('appdir', 'unknown' if wide is None else 'crit' if wide else 'good', '프로그램 폴더 권한',
                     '확인하지 못함' if wide is None else f"{', '.join(wide)} 그룹이 {path}의 파일을 바꿀 수 있음" if wide else '일반 계정은 바꿀 수 없음',
                     ['ops\\protect-secrets.ps1을 관리자 권한으로 실행하세요.'] if wide else []))
    b = f['backup']
    if not b['enabled']:
        out.append(_item('backupdir', 'warn', '백업 보호', '암호화 백업이 꺼져 있음', ['백업 화면에서 암호화 백업을 켜세요.']))
    else:
        bits, fix = [], []
        if b['writable']:
            bits.append(f"{', '.join(b['writable'])} 그룹이 백업을 지울 수 있음")
            sids = ' '.join('*' + s for s, n in WIDE_SIDS.items() if n in b['writable'])
            fix += ['관리자 PowerShell에서 순서대로 실행합니다. 첫 줄(서버 계정 허용)을 빼면 백업이 멈춥니다.',
                    f'icacls "{b["dest"]}" /grant "{f["account"]}:(OI)(CI)M"', f'icacls "{b["dest"]}" /inheritance:d', f'icacls "{b["dest"]}" /remove:g {sids}',
                    '그다음 백업 화면에서 "지금 백업"이 성공하는지 확인하세요.']
        if not b['unc']:
            bits.append('이 PC의 디스크에만 보관 -- PC가 고장 나거나 랜섬웨어에 걸리면 백업도 함께 잃을 수 있음')
            fix.append('백업 화면에서 저장 위치를 NAS 같은 다른 장비의 공유 폴더(\\\\서버\\공유)로 바꾸는 것이 안전합니다.')
        out.append(_item('backupdir', 'crit' if b['writable'] else 'warn' if bits else 'good', '백업 보호', ' · '.join(bits) or '다른 장비에 보관 중', fix))

    # --- 백신 · 업데이트 · OS · 디스크 암호화 (PC 보안 상태와 같은 판정) ---
    facts = a.get('facts') or {}
    for key, keys, title, good, fix in (
            ('av', ('av', 'avsig'), '백신', facts.get('antivirus'), 'Windows 보안 → 바이러스 및 위협 방지에서 실시간 보호와 업데이트를 확인하세요.'),
            ('update', ('update',), 'Windows 업데이트', f"마지막 설치 {facts.get('lastUpdate')}", '설정 → Windows 업데이트에서 업데이트를 설치하세요. 다시 시작하는 동안 모니터링이 잠시 멈춥니다.'),
            ('os', ('os',), 'Windows 지원 기간', facts.get('os'), '지원이 끝난 버전은 보안 패치가 나오지 않습니다. 새 버전으로 올리세요.')):
        hit = next((by[k] for k in keys if k in by), None)
        if not facts or (hit and hit['level'] == 'info') or not good:
            out.append(_item(key, 'unknown', title, hit['title'] if hit else '확인하지 못함'))
        elif hit:
            out.append(_item(key, hit['level'], title, hit['title'] + (f" · {hit['detail']}" if hit['detail'] else ''), [fix]))
        else:
            out.append(_item(key, 'good', title, good))
    bl = po.get('bitlocker')
    out.append(_item('bitlocker', 'unknown' if bl is None else 'good' if bl in pc_security.BITLOCKER_ON else 'warn', '디스크 암호화(BitLocker)',
                     '확인하지 못함' if bl is None else pc_security.BITLOCKER_LABELS.get(bl, '꺼짐') + ('' if bl in pc_security.BITLOCKER_ON else ' -- 디스크를 떼어 가면 내용을 읽을 수 있음'),
                     [] if bl is None or bl in pc_security.BITLOCKER_ON else ['설정 → 개인 정보 및 보안 → 장치 암호화(BitLocker)에서 켜고, 복구 키를 이 PC가 아닌 곳에 보관하세요.']))
    return out


# ------------------------------------------------------------- 실행 · 조회
def run(now_ms=None):
    now_ms = now_ms or int(time.time() * 1000)
    items = judge(collect(), now_ms)
    storage.set_setting(SETTING_KEY, json.dumps({'at': now_ms, 'items': items}, ensure_ascii=False))
    return items


def status():
    try:
        r = json.loads(storage.get_setting(SETTING_KEY) or 'null') or {}
    except ValueError:
        r = {}
    items = r.get('items') or []
    counts = {s: sum(i['status'] == s for i in items) for s in ('good', 'warn', 'crit', 'unknown')}
    return {'supported': os.name == 'nt', 'running': _JOB['running'], 'error': _JOB.get('error'), 'checkedAt': r.get('at'), 'items': items,
            'counts': counts, 'total': len(items)}


def _work():
    try:
        run()
        _JOB['error'] = None
    except Exception as e:
        from applog import app_logger
        app_logger.exception('server_check')
        _JOB['error'] = f'점검하지 못했습니다 ({type(e).__name__})'
    finally:
        _JOB['running'] = False


def start():
    """배경에서 한 번 점검(몇 초 걸린다). 이미 하는 중이면 False."""
    with _LOCK:
        if _JOB['running'] or os.name != 'nt':
            return False
        _JOB['running'] = True
    threading.Thread(target=_work, daemon=True, name='server-check').start()
    return True


def tick(now_ms=None):
    """10분마다: 마지막 점검이 6시간 지났으면 다시. 실패하면 1시간 뒤."""
    global _RETRY_AT
    now_ms = now_ms or int(time.time() * 1000)
    if now_ms < _RETRY_AT or now_ms - (status()['checkedAt'] or 0) < INTERVAL_MS:
        return False
    _RETRY_AT = now_ms + RETRY_MS
    return start()
