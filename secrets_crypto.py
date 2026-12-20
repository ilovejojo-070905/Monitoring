"""Encryption at rest for credentials (directive sections 9/31).

Uses Fernet (AES-128-CBC + HMAC, from the already-installed `cryptography`
package -- no new dependency). The key lives in its own dotfile, the same
pattern already used for the Flask session secret key (server.py's
_load_or_create_secret_key): outside anything Flask serves, never in the
database, never in source code. Keeping it in a *separate* file from
infrasight.db means a copy of the DB alone (e.g. a backup file) is useless
without also having this key.
"""
import os
import sys

from cryptography.fernet import Fernet, InvalidToken

# One-click installer pass: see applog.py's identical comment -- a frozen
# exe's __file__ is inside a throw-away temp extraction folder, so the key
# would silently regenerate (and orphan every encrypted credential) on each
# restart without this.
BASE_DIR = os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
_KEY_PATH = os.path.join(BASE_DIR, '.infrasight_credentials_key')

_fernet = None


def _load_or_create_key():
    if os.path.exists(_KEY_PATH):
        with open(_KEY_PATH, 'rb') as f:
            return f.read().strip()
    key = Fernet.generate_key()
    with open(_KEY_PATH, 'wb') as f:
        f.write(key)
    return key


def _get_fernet():
    global _fernet
    if _fernet is None:
        _fernet = Fernet(_load_or_create_key())
    return _fernet


def key_bytes():
    """다른 용도의 키(감사 로그 검증값)를 만들 때 쓰는 원본 키 -- 그대로 쓰지 말고 HMAC 등으로 파생해서 쓴다."""
    return _load_or_create_key()


def encrypt(plaintext):
    if plaintext is None:
        return None
    return _get_fernet().encrypt(plaintext.encode('utf-8')).decode('ascii')


def decrypt(ciphertext):
    """Returns None for None/empty input. Raises nothing on a value that
    isn't a valid Fernet token -- returns it unchanged instead, so a row that
    somehow predates encryption (or was hand-edited) degrades to "treated as
    plaintext" rather than a hard error taking down a poll cycle."""
    if not ciphertext:
        return ciphertext
    try:
        return _get_fernet().decrypt(ciphertext.encode('ascii')).decode('utf-8')
    except (InvalidToken, ValueError):
        return ciphertext


def is_encrypted(value):
    if not value:
        return False
    try:
        _get_fernet().decrypt(value.encode('ascii'))
        return True
    except Exception:
        return False
