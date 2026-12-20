"""암호화 백업 (제로 트러스트 2단계, 가이드라인 6.3.1, 2026-12-20).

backups\\ 폴더의 매일 백업은 DB와 같은 디스크에 있고 암호화되지 않으며, 장비 비밀번호를 푸는 키
파일이 들어 있지 않다 -- 디스크가 고장 나면 DB도 백업도 키도 함께 잃는다. 여기서는 DB + 키 + 인증서를
한 파일(.isbak)로 묶어 암호화해 다른 디스크/공유 폴더에 두고, 만들 때마다 실제로 풀어서 확인한다.

키 구성 (파일마다 새 데이터 키 하나, 그것을 두 가지 방법으로 감싼다):
- 복구 코드: 관리자에게 한 번만 보여주는 144비트 코드. 서버는 여기서 나온 X25519 공개 키만 저장하므로
  서버를 잃어도(또는 서버가 털려도) 코드는 새지 않고, 코드만 있으면 새 PC에서 복원할 수 있다.
- 서버 키: .infrasight_credentials_key에서 파생. 자동 복원 시험과, 같은 서버에서 코드 없이 복원할 때 쓴다.

파일 = MAGIC + 헤더 길이(4) + 헤더(JSON) + 1MiB 조각들(AES-256-GCM). 조각의 nonce에 순번과 '마지막' 표시가
들어가고 헤더를 함께 인증하므로, 조각을 바꾸거나 순서를 섞거나 뒤를 자르면 풀리지 않는다.
안쪽은 tar.gz (manifest.json이 맨 앞).

새 PC에서 복원: ops\\restore-encrypted-backup.ps1 (안에서 이 파일의 명령줄 기능을 쓴다).
"""
import base64
import ctypes
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import struct
import sys
import tarfile
import threading
import time
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b'ISBAK1\n'
CHUNK = 1024 * 1024
EXT = '.isbak'
DB_NAME = 'infrasight.db'
KEY_FILES = ('.infrasight_credentials_key', '.infrasight_secret_key')
CERT_FILES = ('infrasight.crt', 'infrasight.key', 'rootCA.pem')
COUNT_TABLES = ('devices', 'users', 'incidents', 'audit_log', 'credentials', 'pc_agents')
CONFIG_KEY = 'backup_vault'
STATE_KEY = 'backup_vault_state'
DEFAULT_FOLDER = 'InfraSight-Backup'
KEEP_MIN = 3
KEEP_DAYS_DEFAULT = 30
RUN_HOUR, RUN_MINUTE = 3, 30
STALE_ALERT_SEC = 48 * 3600
_NAME_RE = re.compile(r'^InfraSight_[A-Za-z0-9-]{1,63}_\d{4}-\d{2}-\d{2}_\d{6}\.isbak$')


class VaultError(Exception):
    """사용자에게 그대로 보여줄 수 있는 오류."""


# ------------------------------------------------------------- 복구 코드 --
def new_recovery_code():
    raw = os.urandom(18)
    text = base64.b32encode(raw + hashlib.sha256(b'isg-recovery' + raw).digest()[:2]).decode('ascii')
    return '-'.join(text[i:i + 4] for i in range(0, 32, 4))


def parse_recovery_code(text):
    """손으로 옮겨 적은 코드를 관대하게 읽는다(소문자, 띄어쓰기, 0/O 1/I 8/B). 틀리면 VaultError."""
    s = re.sub(r'[^A-Z0-9]', '', str(text or '').upper()).translate(str.maketrans('018', 'OIB'))
    try:
        data = base64.b32decode(s) if len(s) == 32 else b''
    except Exception:
        data = b''
    if len(data) != 20 or hashlib.sha256(b'isg-recovery' + data[:18]).digest()[:2] != data[18:]:
        raise VaultError('복구 코드가 올바르지 않습니다. 4글자씩 8묶음을 빠짐없이 입력했는지 확인해주세요')
    return data[:18]


def _hkdf(secret, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)


def _recovery_private(raw):
    return X25519PrivateKey.from_private_bytes(_hkdf(raw, None, b'infrasight-recovery-x25519'))


def _raw_public(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def recovery_public(code):
    """복구 코드 -> 서버에 저장할 공개 키(base64)."""
    return base64.b64encode(_raw_public(_recovery_private(parse_recovery_code(code)).public_key())).decode('ascii')


def key_id(pub_b64):
    """화면과 파일에 적는 짧은 번호 -- 어느 복구 코드로 만든 백업인지 알아보는 용도."""
    return hashlib.sha256(base64.b64decode(pub_b64)).hexdigest()[:6].upper() if pub_b64 else None


# ----------------------------------------------------------- 암호화 파일 --
def _b64(b):
    return base64.b64encode(b).decode('ascii')


def _nonce(i, last):
    return struct.pack('>QH', i, 0) + (b'\0\1' if last else b'\0\0')


class _Writer(io.RawIOBase):
    def __init__(self, out, pub_b64, server_key, meta):
        dek = AESGCM.generate_key(256)
        eph = X25519PrivateKey.generate()
        eph_pub, pub, salt = _raw_public(eph.public_key()), base64.b64decode(pub_b64), os.urandom(16)
        shared = eph.exchange(X25519PublicKey.from_public_bytes(pub))
        zero = b'\0' * 12       # 감싸는 키가 파일마다 새로 만들어지므로 nonce는 고정이어도 된다
        head = dict(meta, v=1, kid=key_id(pub_b64), eph=_b64(eph_pub), salt=_b64(salt),
                    wrapR=_b64(AESGCM(_hkdf(shared, eph_pub + pub, b'infrasight-backup-recovery')).encrypt(zero, dek, None)),
                    wrapS=_b64(AESGCM(_hkdf(server_key, salt, b'infrasight-backup-server')).encrypt(zero, dek, None)))
        raw = json.dumps(head, ensure_ascii=False).encode('utf-8')
        prefix = MAGIC + struct.pack('>I', len(raw)) + raw
        out.write(prefix)
        self._out, self._aead, self._aad = out, AESGCM(dek), hashlib.sha256(prefix).digest()
        self._buf, self._i = bytearray(), 0

    def writable(self):
        return True

    def write(self, data):
        self._buf += data
        while len(self._buf) > CHUNK:       # 마지막 조각은 close()에서 -- 항상 하나는 남겨 둔다
            self._emit(bytes(self._buf[:CHUNK]), False)
            del self._buf[:CHUNK]
        return len(data)

    def _emit(self, data, last):
        self._out.write(self._aead.encrypt(_nonce(self._i, last), data, self._aad))
        self._i += 1

    def finish(self):
        self._emit(bytes(self._buf), True)
        self._buf = bytearray()


class _Reader(io.RawIOBase):
    def __init__(self, src, dek, aad):
        self._src, self._aead, self._aad = src, AESGCM(dek), aad
        self._next, self._i, self._buf, self._end = src.read(CHUNK + 16), 0, b'', False

    def readable(self):
        return True

    def readinto(self, b):
        while not self._buf:
            if self._end:
                return 0
            cur, self._next = self._next, self._src.read(CHUNK + 16)
            self._end = not self._next
            try:
                self._buf = self._aead.decrypt(_nonce(self._i, self._end), cur, self._aad)
            except (InvalidTag, ValueError):
                raise VaultError('백업 파일이 손상되었거나 일부가 잘렸습니다')
            self._i += 1
        n = min(len(b), len(self._buf))
        b[:n], self._buf = self._buf[:n], self._buf[n:]
        return n


def read_header(f):
    """열린 파일 -> (헤더 dict, 인증에 쓰는 값). 파일 위치는 첫 조각으로 옮겨진다."""
    start = f.read(len(MAGIC) + 4)
    if len(start) != len(MAGIC) + 4 or not start.startswith(MAGIC):
        raise VaultError('InfraSight 암호화 백업 파일이 아닙니다')
    n = struct.unpack('>I', start[len(MAGIC):])[0]
    raw = f.read(n) if n <= 65536 else b''
    try:
        head = json.loads(raw.decode('utf-8'))
        assert head['v'] == 1
    except Exception:
        raise VaultError('백업 파일의 머리 부분이 손상되었거나 더 새로운 버전에서 만든 파일입니다')
    return head, hashlib.sha256(start + raw).digest()


def _unlock(head, server_key=None, code=None):
    """-> 데이터 키. 서버 키로 먼저, 안 되면 복구 코드로."""
    zero = b'\0' * 12
    try:
        if server_key:
            try:
                return AESGCM(_hkdf(server_key, base64.b64decode(head['salt']), b'infrasight-backup-server')
                              ).decrypt(zero, base64.b64decode(head['wrapS']), None)
            except InvalidTag:
                pass
        if code:
            priv = _recovery_private(parse_recovery_code(code))
            pub, eph = _raw_public(priv.public_key()), base64.b64decode(head['eph'])
            try:
                return AESGCM(_hkdf(priv.exchange(X25519PublicKey.from_public_bytes(eph)), eph + pub,
                                    b'infrasight-backup-recovery')).decrypt(zero, base64.b64decode(head['wrapR']), None)
            except InvalidTag:
                raise VaultError(f"이 백업을 만들 때의 복구 코드가 아닙니다 (필요한 코드 번호: {head.get('kid')})")
    except (KeyError, ValueError):
        raise VaultError('백업 파일의 머리 부분이 손상되었습니다')
    err = VaultError(f"다른 서버(또는 다시 설치한 서버)에서 만든 백업이라 복구 코드가 필요합니다 (코드 번호: {head.get('kid')})")
    err.need_code = True
    raise err


# ------------------------------------------------------------ 만들기/풀기 --
def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(CHUNK), b''):
            h.update(b)
    return h.hexdigest()


def _counts(conn):
    out = {}
    for t in COUNT_TABLES:
        try:
            out[t] = conn.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0]
        except sqlite3.Error:
            pass
    return out


def _remove_db(path):
    for p in (path, path + '-wal', path + '-shm', path + '-journal'):
        try:
            os.remove(p)
        except OSError:
            pass


def snapshot_db(src_path, dest_path):
    """운영 중인 DB의 일관된 사본 하나(옆에 -wal 파일이 생기지 않게) -> 표별 건수."""
    src, dest = sqlite3.connect(src_path, timeout=30), sqlite3.connect(dest_path)
    try:
        src.backup(dest)
        dest.execute('PRAGMA journal_mode=DELETE')
        res = dest.execute('PRAGMA integrity_check').fetchone()[0]
        if res != 'ok':
            raise VaultError(f'DB 무결성 검사에 실패했습니다: {str(res)[:200]}')
        return _counts(dest)
    finally:
        dest.close()
        src.close()


def build(out, files, counts, pub_b64, server_key, host, created):
    """files=[(보관 이름, 실제 경로)]를 암호화해 열린 파일 out에 쓴다."""
    manifest = {'v': 1, 'created': created, 'host': host, 'counts': counts,
                'files': [{'name': n, 'size': os.path.getsize(p), 'sha256': _sha256(p)} for n, p in files]}
    w = _Writer(out, pub_b64, server_key, {'created': created, 'host': host})
    with gzip.GzipFile(fileobj=w, mode='wb', compresslevel=1, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w|') as tar:
            raw = json.dumps(manifest, ensure_ascii=False).encode('utf-8')
            info = tarfile.TarInfo('manifest.json')
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
            for name, path in files:
                info = tarfile.TarInfo(name)
                info.size = os.path.getsize(path)
                with open(path, 'rb') as f:
                    tar.addfile(info, f)
    w.finish()
    return manifest


def _allowed_names():
    return {DB_NAME, *('keys/' + k for k in KEY_FILES), *('certs/' + c for c in CERT_FILES),
            'mkcert/rootCA.pem', 'mkcert/rootCA-key.pem'}


def extract(path, to_dir, server_key=None, code=None):
    """path를 풀어 to_dir에 저장하고 크기와 해시를 전부 대조한다 -> (manifest, 헤더). 정해진 이름만 받는다."""
    allowed, seen, manifest = _allowed_names(), {}, None
    with open(path, 'rb') as f:
        head, aad = read_header(f)
        r = io.BufferedReader(_Reader(f, _unlock(head, server_key, code), aad), CHUNK)
        try:
            with gzip.GzipFile(fileobj=r, mode='rb') as gz:
                with tarfile.open(fileobj=gz, mode='r|') as tar:
                    for m in tar:
                        if manifest is None:
                            if m.name != 'manifest.json' or m.size > 1 << 20:
                                raise VaultError('백업 파일의 목록을 읽을 수 없습니다')
                            manifest = json.loads(tar.extractfile(m).read().decode('utf-8'))
                            continue
                        if not m.isfile() or m.name not in allowed or m.name in seen:
                            raise VaultError(f'백업 파일에 예상하지 않은 항목이 있습니다: {m.name[:80]}')
                        dest = os.path.join(to_dir, *m.name.split('/'))
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        h, src = hashlib.sha256(), tar.extractfile(m)
                        with open(dest, 'wb') as out:
                            for b in iter(lambda: src.read(CHUNK), b''):
                                h.update(b)
                                out.write(b)
                        seen[m.name] = (m.size, h.hexdigest())
                while gz.read(CHUNK):       # 끝까지 읽어야 마지막 조각(잘림 여부)까지 확인된다
                    pass
            while r.read(CHUNK):
                pass
        except (tarfile.TarError, EOFError, gzip.BadGzipFile, ValueError) as e:
            raise VaultError(f'백업 파일을 풀 수 없습니다: {e}')
    want = {x['name']: (x['size'], x['sha256']) for x in (manifest or {}).get('files', [])}
    if not want or want != seen or DB_NAME not in seen:
        raise VaultError('백업 파일의 내용이 목록과 다릅니다')
    return manifest, head


def check_extracted(to_dir, manifest):
    """푼 결과가 실제로 쓸 수 있는지: DB 무결성, 표별 건수, 함께 든 키로 장비 비밀번호가 풀리는지."""
    conn = sqlite3.connect(os.path.join(to_dir, DB_NAME))
    try:
        res = conn.execute('PRAGMA integrity_check').fetchone()[0]
        if res != 'ok':
            raise VaultError(f'복원한 DB의 무결성 검사에 실패했습니다: {str(res)[:200]}')
        counts = _counts(conn)
        if counts != manifest.get('counts'):
            raise VaultError('복원한 DB의 자료 건수가 백업할 때와 다릅니다')
        row = None
        if 'credentials' in counts:
            row = conn.execute("SELECT secret FROM credentials WHERE secret IS NOT NULL AND secret!='' LIMIT 1").fetchone()
    except sqlite3.Error as e:
        raise VaultError(f'복원한 DB를 열 수 없습니다: {e}')
    finally:
        conn.close()
    key_path = os.path.join(to_dir, 'keys', KEY_FILES[0])
    if not os.path.exists(key_path):
        raise VaultError('백업에 암호 키가 들어 있지 않습니다')
    if row:
        try:
            with open(key_path, 'rb') as f:
                Fernet(f.read().strip()).decrypt(row[0].encode('ascii'))
        except Exception:
            raise VaultError('백업에 든 암호 키로 장비 비밀번호를 풀 수 없습니다')
    return counts


def restore_test(path, work_dir, server_key=None, code=None):
    """실제로 풀어 보고 확인한 뒤 지운다 -> manifest."""
    tmp = os.path.join(work_dir, f'.vault_test_{uuid.uuid4().hex[:8]}')
    os.makedirs(tmp)
    try:
        manifest, _ = extract(path, tmp, server_key, code)
        check_extracted(tmp, manifest)
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------- 저장 위치 --
def is_unc(path):
    return str(path or '').startswith('\\\\')


def _share_root(path):
    parts = path.strip('\\').split('\\')
    return '\\\\' + '\\'.join(parts[:2]) if len(parts) >= 2 and all(parts[:2]) else None


def _disk_numbers(letter):
    """드라이브 문자 -> 실제 디스크 번호들(모르면 빈 집합). 관리자 권한이 필요 없는 조회."""
    if os.name != 'nt':
        return set()
    try:
        from ctypes import wintypes
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.CreateFileW.restype = wintypes.HANDLE
        h = k.CreateFileW(f'\\\\.\\{letter}:', 0, 3, None, 3, 0, None)
        if h in (None, wintypes.HANDLE(-1).value):
            return set()
        try:
            buf, got = ctypes.create_string_buffer(1024), wintypes.DWORD()
            if not k.DeviceIoControl(wintypes.HANDLE(h), 0x560000, None, 0, buf, len(buf), ctypes.byref(got), None):
                return set()
            n = struct.unpack_from('<I', buf.raw, 0)[0]
            return {struct.unpack_from('<I', buf.raw, 8 + i * 24)[0] for i in range(min(n, 40))}
        finally:
            k.CloseHandle(wintypes.HANDLE(h))
    except Exception:
        return set()


def drives(base_dir):
    """서버가 볼 수 있는 드라이브 목록(고정/이동식)."""
    if os.name != 'nt':
        return []
    k = ctypes.windll.kernel32
    mask, mine = k.GetLogicalDrives(), _disk_numbers(os.path.abspath(base_dir)[:1])
    out = []
    for i in range(26):
        letter = chr(65 + i)
        kind = k.GetDriveTypeW(f'{letter}:\\') if mask & (1 << i) else 0
        if kind not in (2, 3):
            continue
        try:
            u = shutil.disk_usage(f'{letter}:\\')
        except OSError:
            continue
        label = ctypes.create_unicode_buffer(64)
        k.GetVolumeInformationW(f'{letter}:\\', label, 64, None, None, None, None, 0)
        nums = _disk_numbers(letter)
        out.append({'letter': letter, 'label': label.value, 'removable': kind == 2, 'freeBytes': u.free,
                    'totalBytes': u.total, 'sameDisk': bool(nums & mine) if nums and mine else None})
    return out


def normalize_dest(text, base_dir):
    """입력한 폴더 -> 저장할 경로. 잘못되면 VaultError."""
    p = str(text or '').strip().strip('"').replace('/', '\\')
    if not p:
        raise VaultError('저장 위치를 입력해주세요')
    if len(p) > 240 or re.search(r'[<>"|?*\x00-\x1f]', p) or '..' in p.split('\\'):
        raise VaultError('저장 위치에 쓸 수 없는 글자가 있습니다')
    if is_unc(p):
        if not _share_root(p) or p.startswith(('\\\\?', '\\\\.')):
            raise VaultError('공유 폴더는 \\\\서버이름\\공유이름 형식으로 입력해주세요')
        return p.rstrip('\\')
    if not re.match(r'^[A-Za-z]:\\', p) and not re.match(r'^[A-Za-z]:$', p):
        raise VaultError('E:\\폴더 또는 \\\\서버이름\\공유이름 형식으로 입력해주세요')
    p = p[0].upper() + p[1:].rstrip('\\')
    if len(p) == 2:
        p += '\\' + DEFAULT_FOLDER
    base = os.path.normcase(os.path.abspath(base_dir))
    full = os.path.normcase(os.path.abspath(p))
    if full == base or full.startswith(base + os.sep):
        raise VaultError('InfraSight 설치 폴더 안에는 저장할 수 없습니다. 다른 디스크를 골라주세요')
    if ctypes.windll.kernel32.GetDriveTypeW(p[:3]) == 4 if os.name == 'nt' else False:
        raise VaultError('네트워크 드라이브 문자 대신 \\\\서버이름\\공유이름 주소를 입력해주세요')
    return p


_WNET = {5: '권한이 없습니다', 53: '서버를 찾을 수 없습니다', 67: '공유 이름을 찾을 수 없습니다', 86: '비밀번호가 올바르지 않습니다',
         1203: '서버에 연결할 수 없습니다', 1219: '같은 서버에 다른 계정으로 이미 연결되어 있습니다', 1326: '아이디 또는 비밀번호가 올바르지 않습니다',
         1385: '이 계정은 네트워크 접속이 허용되지 않습니다', 1909: '계정이 잠겨 있습니다'}


class _Connection:
    """공유 폴더는 쓰는 동안만 지정한 계정으로 연결한다(서버는 로그인 없이 도는 작업이라 저장된 Windows 로그인을 못 쓴다)."""

    def __init__(self, dest, user, password):
        self.root = _share_root(dest) if is_unc(dest) and user else None
        self.user, self.password, self.made = user, password, False

    def __enter__(self):
        if self.root and os.name == 'nt':
            from ctypes import wintypes

            class NETRESOURCE(ctypes.Structure):
                _fields_ = [('dwScope', wintypes.DWORD), ('dwType', wintypes.DWORD), ('dwDisplayType', wintypes.DWORD),
                            ('dwUsage', wintypes.DWORD), ('lpLocalName', wintypes.LPWSTR), ('lpRemoteName', wintypes.LPWSTR),
                            ('lpComment', wintypes.LPWSTR), ('lpProvider', wintypes.LPWSTR)]
            nr = NETRESOURCE(dwType=1, lpRemoteName=self.root)
            rc = ctypes.windll.mpr.WNetAddConnection2W(ctypes.byref(nr), self.password or '', self.user, 4)
            if rc not in (0, 1219):
                raise VaultError(f"공유 폴더에 연결할 수 없습니다: {_WNET.get(rc, f'오류 {rc}')}")
            self.made = rc == 0
        return self

    def __exit__(self, *a):
        if self.made:
            ctypes.windll.mpr.WNetCancelConnection2W(self.root, 0, False)


def _os_reason(e):
    n = getattr(e, 'winerror', None) or getattr(e, 'errno', None)
    return {2: '경로를 찾을 수 없습니다', 3: '경로를 찾을 수 없습니다(드라이브가 연결되어 있는지 확인해주세요)',
            5: '쓰기 권한이 없습니다', 13: '쓰기 권한이 없습니다', 19: '쓰기 금지된 디스크입니다', 21: '드라이브가 준비되지 않았습니다',
            28: '공간이 부족합니다', 112: '공간이 부족합니다', 1117: '디스크 읽기·쓰기 오류(디스크 고장 의심)',
            23: '디스크 읽기 오류(디스크 고장 의심)', 1326: '아이디 또는 비밀번호가 필요합니다'}.get(n) or _WNET.get(n) or str(e)


def prepare_dest(dest):
    """폴더를 만들고 실제로 써 보고 읽어 본다."""
    if not is_unc(dest) and not os.path.isdir(dest[:3]):
        raise VaultError(f'{dest[:2]} 드라이브를 찾을 수 없습니다. 연결되어 있는지 확인해주세요')
    probe = os.path.join(dest, f'.write-test-{uuid.uuid4().hex[:8]}')
    try:
        os.makedirs(dest, exist_ok=True)
        data = os.urandom(4096)
        try:
            with open(probe, 'wb') as f:
                f.write(data)
            with open(probe, 'rb') as f:
                if f.read() != data:
                    raise VaultError('저장 위치에 쓴 내용이 다르게 읽힙니다(디스크 이상 의심)')
        finally:
            if os.path.exists(probe):
                os.remove(probe)
    except OSError as e:
        raise VaultError(f'저장 위치에 쓸 수 없습니다: {_os_reason(e)}')


def _host():
    return re.sub(r'[^A-Za-z0-9-]', '-', os.environ.get('COMPUTERNAME') or 'server')[:63] or 'server'


def list_files(dest):
    out = []
    try:
        names = os.listdir(dest)
    except OSError as e:
        raise VaultError(f'저장 위치를 열 수 없습니다: {_os_reason(e)}')
    for n in names:
        if not _NAME_RE.match(n):
            continue
        path = os.path.join(dest, n)
        item = {'file': n, 'sizeBytes': None, 'created': None, 'kid': None, 'host': None}
        try:
            item['sizeBytes'] = os.path.getsize(path)
            with open(path, 'rb') as f:
                h, _ = read_header(f)
            item.update(created=h.get('created'), kid=h.get('kid'), host=h.get('host'))
        except (OSError, VaultError):
            item['broken'] = True
        out.append(item)
    out.sort(key=lambda x: (x['created'] or 0, x['file']), reverse=True)
    return out


def prune(dest, keep_days, now=None):
    """이 서버가 만든 파일만, 오래된 것부터. 최신 KEEP_MIN개는 항상 남긴다 -> 지운 이름들."""
    now, mine, removed = now or time.time(), f'InfraSight_{_host()}_', []
    files = [x for x in list_files(dest) if x['file'].startswith(mine) and x['created']]
    for x in files[KEEP_MIN:]:
        if x['created'] / 1000 < now - keep_days * 86400:
            try:
                os.remove(os.path.join(dest, x['file']))
                removed.append(x['file'])
            except OSError:
                pass
    return removed


# --------------------------------------------------- 서버 쪽 (설정/실행/상태) --
_LOCK = threading.Lock()          # 한 번에 하나만 실행
_JOB = {'running': False, 'kind': None, 'step': None, 'startedAt': None, 'error': None, 'finishedAt': None, 'file': None}


def _json_setting(key):
    import storage
    try:
        v = json.loads(storage.get_setting(key) or '{}')
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def get_config():
    return dict({'enabled': False, 'dest': '', 'user': '', 'password': None, 'keepDays': KEEP_DAYS_DEFAULT,
                 'pub': None, 'pendingPub': None, 'enabledAt': None}, **_json_setting(CONFIG_KEY))


def _save_config(**changes):
    import storage
    cfg = dict(get_config(), **changes)
    storage.set_setting(CONFIG_KEY, json.dumps(cfg, ensure_ascii=False))
    return cfg


def get_state():
    return _json_setting(STATE_KEY)


def _save_state(**changes):
    import storage
    st = dict(get_state(), **changes)
    storage.set_setting(STATE_KEY, json.dumps(st, ensure_ascii=False))
    return st


def _connect(cfg):
    import secrets_crypto
    return _Connection(cfg['dest'], cfg.get('user'), secrets_crypto.decrypt(cfg.get('password')))


def status():
    import storage
    cfg, st = get_config(), get_state()
    dr = drives(storage.BASE_DIR)
    same = next((d['sameDisk'] for d in dr if cfg['dest'][:2].upper() == d['letter'] + ':'), None)
    return {'enabled': cfg['enabled'], 'dest': cfg['dest'], 'user': cfg['user'], 'hasPassword': bool(cfg['password']),
            'keepDays': cfg['keepDays'], 'kid': key_id(cfg['pub']), 'pending': bool(cfg['pendingPub']),
            'sameDisk': same, 'drives': dr, 'state': st, 'job': dict(_JOB),
            'runAt': f'{RUN_HOUR:02d}:{RUN_MINUTE:02d}', 'defaultFolder': DEFAULT_FOLDER,
            'stale': bool(cfg['enabled'] and time.time() - max(st.get('lastOkAt') or 0, cfg['enabledAt'] or 0) / 1000 > STALE_ALERT_SEC)}


def begin_recovery_code():
    """새 코드를 만들어 돌려준다. 사용자가 다시 입력해 확인할 때까지는 쓰지 않는다."""
    code = new_recovery_code()
    pub = recovery_public(code)
    _save_config(pendingPub=pub)
    return code, key_id(pub)


def confirm_recovery_code(code):
    cfg = get_config()
    if not cfg['pendingPub']:
        raise VaultError('확인할 복구 코드가 없습니다. 다시 만들어주세요')
    if recovery_public(code) != cfg['pendingPub']:
        raise VaultError('방금 만든 복구 코드와 다릅니다')
    _save_config(pub=cfg['pendingPub'], pendingPub=None)
    return key_id(cfg['pendingPub'])


def save_config(dest, user, password, keep_days, enabled):
    """password=None이면 저장된 값을 유지한다. 켜기 전에 실제로 써 본다."""
    import secrets_crypto
    import storage
    cfg = get_config()
    dest = normalize_dest(dest, storage.BASE_DIR)
    try:
        keep_days = int(keep_days)
    except (TypeError, ValueError):
        keep_days = 0
    if not 7 <= keep_days <= 365:
        raise VaultError('보관 기간은 7~365일로 입력해주세요')
    user = str(user or '').strip()[:200] if is_unc(dest) else ''
    if not user:
        enc = None
    elif password is None:
        # 저장된 비밀번호는 처음 입력한 서버에만 보낸다(주소만 바꿔 다른 서버로 새지 않게)
        same = user == cfg['user'] and is_unc(cfg['dest']) and _share_root(dest).lower() == _share_root(cfg['dest']).lower()
        if not same and cfg['password']:
            raise VaultError('서버나 아이디가 바뀌어 비밀번호를 다시 입력해야 합니다')
        enc = cfg['password'] if same else None
    else:
        enc = secrets_crypto.encrypt(str(password))
    if enabled and not cfg['pub']:
        raise VaultError('먼저 복구 코드를 만들고 확인해주세요')
    new = dict(cfg, dest=dest, user=user, password=enc)
    if enabled:
        with _connect(new):
            prepare_dest(dest)
    _save_config(dest=dest, user=user, password=enc, keepDays=keep_days, enabled=bool(enabled),
                 enabledAt=(cfg['enabledAt'] if cfg['enabled'] else int(time.time() * 1000)) if enabled else None)
    return status()


def _work_dir():
    import storage
    d = os.path.join(storage.BASE_DIR, 'backups')
    os.makedirs(d, exist_ok=True)
    return d


def _clean_leftovers(work):
    """중간에 꺼졌을 때 남은, 암호화 안 된 임시 사본을 지운다."""
    for n in os.listdir(work):
        if n.startswith('.vault_'):
            p = os.path.join(work, n)
            shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else _remove_db(p)


def _bundle_files(db_path):
    import secrets_crypto
    import storage
    secrets_crypto.key_bytes()      # 아직 없으면 만든다
    files = [(DB_NAME, db_path)]
    files += [('keys/' + k, os.path.join(storage.BASE_DIR, k)) for k in KEY_FILES]
    files += [('certs/' + c, os.path.join(storage.BASE_DIR, 'certs', c)) for c in CERT_FILES]
    ca = os.environ.get('CAROOT') or os.path.join(os.environ.get('LOCALAPPDATA') or os.path.expanduser('~'), 'mkcert')
    files += [('mkcert/' + c, os.path.join(ca, c)) for c in ('rootCA.pem', 'rootCA-key.pem')]
    return [(n, p) for n, p in files if os.path.isfile(p)]


def run_backup(username='system'):
    """백업 한 번: 사본 -> 암호화 저장 -> 다시 읽어 복원 시험 -> 오래된 것 정리. 실패하면 VaultError."""
    import secrets_crypto
    import storage
    cfg = get_config()
    if not cfg['pub'] or not cfg['dest']:
        raise VaultError('복구 코드와 저장 위치를 먼저 설정해주세요')
    work, server_key = _work_dir(), secrets_crypto.key_bytes()
    _clean_leftovers(work)
    _JOB['step'] = '저장 위치 확인'
    with _connect(cfg):
        dest = cfg['dest']
        prepare_dest(dest)
        need = int((get_state().get('lastSize') or os.path.getsize(storage.DB_PATH)) * 1.2) + 50 * CHUNK
        try:
            free = shutil.disk_usage(dest).free
        except OSError:
            free = None
        if free is not None and free < need:
            raise VaultError(f'저장 위치의 공간이 부족합니다 (남은 공간 {free >> 20}MB, 필요 약 {need >> 20}MB)')
        snap = os.path.join(work, f'.vault_src_{uuid.uuid4().hex[:8]}.tmp')
        part = None
        try:
            _JOB['step'] = 'DB 사본 만들기'
            counts = snapshot_db(storage.DB_PATH, snap)
            created = int(time.time() * 1000)
            name = f"InfraSight_{_host()}_{time.strftime('%Y-%m-%d_%H%M%S', time.localtime(created / 1000))}{EXT}"
            part = os.path.join(dest, name + '.part')
            _JOB['step'] = '암호화해서 저장'
            with open(part, 'wb') as f:
                build(f, _bundle_files(snap), counts, cfg['pub'], server_key, _host(), created)
                f.flush()
                os.fsync(f.fileno())
            _JOB['step'] = '복원 시험'
            restore_test(part, work, server_key)
            os.replace(part, os.path.join(dest, name))
            part = None
        except OSError as e:
            raise VaultError(f'백업 중 오류: {_os_reason(e)}')
        finally:
            _remove_db(snap)
            if part:
                try:
                    os.remove(part)
                except OSError:
                    pass
        size = os.path.getsize(os.path.join(dest, name))
        removed = prune(dest, cfg['keepDays'])
    st = get_state()
    _save_state(lastOkAt=created, lastFile=name, lastSize=size, lastCounts=counts, lastError=None, lastErrorAt=None, alerted=False)
    storage.write_audit(username, 'ENCRYPTED_BACKUP', target=name,
                        details=f'{size >> 20}MB, 복원 시험 통과' + (f', 오래된 {len(removed)}개 삭제' if removed else ''))
    if st.get('alerted'):
        storage.add_incident('info', 'InfraSight 백업', 'SYSTEM', '암호화 백업이 다시 정상으로 저장되었습니다')
    return name


def _fail(e):
    """실패 기록. 이동식 디스크를 잠깐 뺀 경우도 있어 마지막 성공 후 48시간이 지나야 이벤트로 알린다."""
    import storage
    msg = str(e) if isinstance(e, VaultError) else f'{type(e).__name__}: {e}'
    cfg, st = get_config(), get_state()
    since = max(st.get('lastOkAt') or 0, cfg.get('enabledAt') or 0) / 1000
    alert = cfg['enabled'] and not st.get('alerted') and time.time() - since > STALE_ALERT_SEC
    _save_state(lastError=msg[:300], lastErrorAt=int(time.time() * 1000), **({'alerted': True} if alert else {}))
    if alert:
        storage.add_incident('warn', 'InfraSight 백업', 'SYSTEM', f'암호화 백업이 이틀 넘게 저장되지 않았습니다: {msg[:200]}')
    return msg


def _run_locked(kind, fn):
    """이미 잠금을 잡은 상태에서 실행하고 푼다."""
    from applog import app_logger
    _JOB.update(running=True, kind=kind, step='준비', startedAt=int(time.time() * 1000), error=None, finishedAt=None, file=None)
    try:
        _JOB['file'] = fn()
        return True
    except Exception as e:
        _JOB['error'] = _fail(e) if kind == 'backup' else (str(e) if isinstance(e, VaultError) else f'{type(e).__name__}: {e}')
        app_logger.warning('암호화 백업 %s 실패: %s', kind, _JOB['error'])
        return False
    finally:
        _JOB.update(running=False, step=None, finishedAt=int(time.time() * 1000))
        _LOCK.release()


def start(kind, fn):
    """백그라운드로 시작 -> 이미 다른 작업이 돌고 있으면 False."""
    if not _LOCK.acquire(blocking=False):
        return False
    _JOB.update(running=True, kind=kind, step='준비', error=None, finishedAt=None, file=None)
    threading.Thread(target=_run_locked, args=(kind, fn), name='backup-vault', daemon=True).start()
    return True


def last_slot(now):
    """가장 최근에 지나간 03:30 (현지 시각, 초)."""
    t = time.localtime(now)
    slot = time.mktime((t.tm_year, t.tm_mon, t.tm_mday, RUN_HOUR, RUN_MINUTE, 0, 0, 0, -1))
    return slot if slot <= now else time.mktime((t.tm_year, t.tm_mon, t.tm_mday - 1, RUN_HOUR, RUN_MINUTE, 0, 0, 0, -1))


def tick(now=None):
    """30분마다(scheduler). 그날 백업이 아직 없으면 실행 -- 밤에 PC가 꺼져 있었거나 USB를 뺐어도 이어서 한다."""
    now = now or time.time()
    cfg = get_config()
    if not cfg['enabled'] or (get_state().get('lastOkAt') or 0) / 1000 >= last_slot(now):
        return None
    if not _LOCK.acquire(blocking=False):
        return None
    return _run_locked('backup', run_backup)


def files():
    cfg = get_config()
    if not cfg['dest']:
        return []
    with _connect(cfg):
        return list_files(cfg['dest'])


def _path(cfg, name):
    if not _NAME_RE.match(str(name or '')):
        raise VaultError('백업 파일 이름이 올바르지 않습니다')
    path = os.path.join(cfg['dest'], name)
    if not os.path.isfile(path):
        raise VaultError('백업 파일을 찾을 수 없습니다')
    return path


def test_file(name):
    """목록에서 고른 파일의 복원 시험."""
    import secrets_crypto
    import storage
    cfg, work = get_config(), _work_dir()
    _clean_leftovers(work)
    _JOB['step'] = '복원 시험'
    with _connect(cfg):
        restore_test(_path(cfg, name), work, secrets_crypto.key_bytes())
    _save_state(lastTest={'file': name, 'at': int(time.time() * 1000)})
    storage.write_audit('system', 'ENCRYPTED_BACKUP_TESTED', target=name)
    return name


def restore(name):
    """이 서버의 DB를 고른 백업으로 되돌린다 -> (되돌리기 전 DB의 백업 이름, 경고). 암호화 백업 설정은 지금 것을 유지한다.

    암호 키가 다르면(다시 설치한 서버) 키 파일까지 바꿔야 하므로 여기서 하지 않고 스크립트로 안내한다."""
    import secrets_crypto
    import storage
    if not _LOCK.acquire(blocking=False):
        raise VaultError('다른 백업 작업이 진행 중입니다. 끝난 뒤 다시 시도해주세요')
    cfg, work = get_config(), _work_dir()
    tmp = os.path.join(work, f'.vault_restore_{uuid.uuid4().hex[:8]}')
    plain = None
    try:
        _clean_leftovers(work)
        os.makedirs(tmp)
        try:
            with _connect(cfg):
                manifest, head = extract(_path(cfg, name), tmp, secrets_crypto.key_bytes())
        except VaultError as e:
            if getattr(e, 'need_code', False):
                raise VaultError('지금 서버의 암호 키와 다른 백업입니다. 서버 PC에서 ops\\restore-encrypted-backup.ps1로 복원해주세요')
            raise
        check_extracted(tmp, manifest)
        plain = f"infrasight_{time.strftime('%Y-%m-%d_%H%M%S', time.localtime(manifest['created'] / 1000))}_vault.db"
        os.replace(os.path.join(tmp, DB_NAME), os.path.join(work, plain))
        keep = {k: storage.get_setting(k) for k in (CONFIG_KEY, STATE_KEY)}
        safety, warning = storage.restore_database(work, plain)
        storage.init_db()       # 예전 버전에서 만든 백업이면 그 뒤에 생긴 표/열을 채운다
        for k, v in keep.items():
            if v is not None:
                storage.set_setting(k, v)
        return os.path.basename(safety), warning
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if plain:
            _remove_db(os.path.join(work, plain))
        _LOCK.release()


# --------------------------------------------------------------- 명령줄 --
def main(argv):
    """restore <파일> --to <빈 폴더> [--key <서버 키 파일>]  /  info <파일>"""
    if len(argv) < 2 or argv[0] not in ('restore', 'info'):
        print(main.__doc__)
        return 2
    try:
        with open(argv[1], 'rb') as f:
            head, _ = read_header(f)
        print(f"  만든 서버: {head.get('host')}  /  만든 시각: "
              f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime((head.get('created') or 0) / 1000))}  /  복구 코드 번호: {head.get('kid')}")
        if argv[0] == 'info':
            return 0
        opts = dict(zip(argv[2::2], argv[3::2]))
        to = opts.get('--to')
        if not to:
            print('--to 폴더가 필요합니다')
            return 2
        key = None
        if opts.get('--key') and os.path.isfile(opts['--key']):
            with open(opts['--key'], 'rb') as f:
                key = f.read().strip()
        try:
            _unlock(head, key)
            code = None
        except VaultError:
            code = None
            for _ in range(3):
                code = input('  복구 코드 입력: ')
                try:
                    _unlock(head, None, code)
                    break
                except VaultError as e:
                    print('  ' + str(e))
                    code = None
            if code is None:
                return 1
        os.makedirs(to, exist_ok=True)
        manifest, _ = extract(argv[1], to, key, code)
        counts = check_extracted(to, manifest)
        print(f"  확인 완료: 장비 {counts.get('devices', 0)}대, 사용자 {counts.get('users', 0)}명, 이벤트 {counts.get('incidents', 0)}건")
        return 0
    except (VaultError, OSError) as e:
        print(f'  실패: {e}')
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
