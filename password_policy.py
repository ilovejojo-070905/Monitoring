"""비밀번호 규칙 (제로 트러스트 가이드라인 2.0 4.2.2 "강력한 인증 정책", 2026-12-29).

전에는 "8자 이상"만 검사했다. 지금은 새로 정하는 비밀번호(본인 변경, 첫 로그인 강제 변경, 계정 추가,
관리자 재설정, 설치 프로그램)에 아래를 모두 적용한다:

- 길이와 조합: 영문 대문자·소문자·숫자·특수문자 중 3가지 이상이면 8자 이상, 2가지면 10자 이상
  (개인정보 안전성 확보조치 기준 해설서의 권고와 같다)
- 아이디가 들어간 비밀번호 금지
- 같은 문자 4번 이상 연속(aaaa), 연속된 문자·자판 배열 4자 이상(1234, abcd, qwer, asdf) 금지
- 흔한 비밀번호 금지: password, admin, qwerty, 1q2w3e4r ... 와 그 변형(P@ssw0rd!, Admin2026!)
- 최근 비밀번호 재사용 금지: 지금 비밀번호 + 그 전 HISTORY개 (storage.password_history)

이미 쓰고 있는 비밀번호는 바로 막지 않는다. 로그인할 때 이 규칙으로 검사해서 맞지 않으면
users.password_weak에 표시하고, 화면이 "바꾸시길 권장" 창을 띄운다(나중에 할 수 있다).
"""
import re

MIN_LEN = 8
MIN_LEN_TWO_KINDS = 10
MAX_LEN = 128
HISTORY = 3   # 지금 비밀번호 말고도 최근 3개까지 다시 쓸 수 없다

RULE_TEXT = '영문 대문자·소문자·숫자·특수문자 중 3가지 이상 섞어 8자 이상(2가지만 쓰면 10자 이상)'

_SEQUENCES = ('abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm')

# 숫자·특수문자를 빼거나 흔한 바꿔 쓰기(@->a, 0->o ...)를 되돌렸을 때 이 단어만 남으면 흔한 비밀번호로 본다.
_COMMON_WORDS = frozenset('''
password passwd passw0rd pass admin administrator root qwerty qwer asdf welcome letmein iloveyou love
monkey dragon master login logon test tester guest user manager secret sunshine princess football
baseball soccer superman batman michael shadow trustno trustme hello hi changeme default system server
infrasight infra monitor monitoring network switch cisco juniper aruba hpe router firewall company
office korea seoul samsung computer internet security secure abc abcd god jesus whatever freedom
starwars pokemon
'''.split())
# 통째로 흔한 비밀번호(자판 대각선 등 위 규칙으로 못 잡는 것)
_COMMON_FULL = frozenset('''
1q2w3e4r 1q2w3e4r5t 1q2w3e4r! 1q2w3e4r5t! q1w2e3r4 q1w2e3r4t5 1qaz2wsx 1qaz2wsx3edc !qaz2wsx !qaz@wsx
zaq12wsx zaq1xsw2 qazwsx qazwsxedc 1a2s3d4f a1b2c3d4 a1s2d3f4 p@ssw0rd p@ssword passw0rd! iloveyou1
'''.split())
_LEET = str.maketrans({'@': 'a', '4': 'a', '0': 'o', '1': 'i', '!': 'i', '3': 'e', '$': 's', '5': 's', '7': 't'})


def kinds(pw):
    return sum(bool(re.search(p, pw)) for p in (r'[a-z]', r'[A-Z]', r'[0-9]', r'[^a-zA-Z0-9]'))


def _has_sequence(low, n=4):
    for seq in _SEQUENCES:
        for s in (seq, seq[::-1]):
            for i in range(len(s) - n + 1):
                if s[i:i + n] in low:
                    return True
    return False


def _is_common(low):
    if low in _COMMON_FULL:
        return True
    plain = re.sub(r'[^a-z]', '', low)                    # Admin2026! -> admin
    leet = re.sub(r'[^a-z]', '', low.translate(_LEET))    # P@ssw0rd! -> passwordi
    for v in (plain, leet, leet.rstrip('i')):             # 끝의 1·! 는 보통 덧붙인 것
        if v in _COMMON_WORDS:
            return True
    return False


def check(password, username=None):
    """새 비밀번호가 규칙에 맞으면 None, 아니면 화면에 보여줄 이유(한 문장)."""
    pw = password or ''
    if len(pw) < MIN_LEN:
        return f'비밀번호는 {MIN_LEN}자 이상이어야 합니다'
    if len(pw) > MAX_LEN:
        return f'비밀번호는 {MAX_LEN}자 이하여야 합니다'
    k = kinds(pw)
    if k < 2 or (k == 2 and len(pw) < MIN_LEN_TWO_KINDS):
        return f'비밀번호는 {RULE_TEXT}이어야 합니다'
    low = pw.lower()
    name = (username or '').strip().lower()
    if len(name) >= 3 and name in low:
        return '아이디가 들어간 비밀번호는 쓸 수 없습니다'
    if re.search(r'(.)\1\1\1', low):
        return '같은 문자를 4번 이상 연달아 쓸 수 없습니다'
    if _has_sequence(low):
        return '연속된 문자나 자판 배열(1234, abcd, qwer 등)을 4자 이상 쓸 수 없습니다'
    if _is_common(low):
        return '너무 흔한 비밀번호입니다(password, admin, 1q2w3e4r 같은 단어와 그 변형). 다른 비밀번호를 정해주세요'
    return None
