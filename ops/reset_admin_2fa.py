"""관리자 2FA 비상 초기화 -- 서버 PC에서 직접 실행.

관리자가 휴대폰과 2FA 복구 코드를 모두 잃어버렸고, 대신 초기화해 줄 다른 관리자도
없을 때만 쓴다. (다른 관리자가 있으면 웹 화면의 사용자 관리 -> 2FA 초기화를 쓴다.)

고른 관리자 계정 하나의 2FA 등록과 복구 코드를 지우고, 그 계정으로 열려 있던 화면을
모두 로그아웃시킨다. 비밀번호와 보안 정책, 다른 계정은 바꾸지 않는다.

이 스크립트를 실행할 수 있다는 것 자체가 서버 PC의 파일에 접근할 수 있다는 뜻이라,
웹 화면보다 강한 신뢰 경계로 본다(reset_security_policy.py와 같다). 대신 조용히 쓸 수는
없게 한다: 감사 로그에 먼저 기록하고(기록에 실패하면 초기화하지 않는다), 이벤트/장애와
알림 채널로도 알린다.

사용법 (설치 폴더에서):
    python ops\\reset_admin_2fa.py            관리자 계정 목록 보기 (아무것도 바꾸지 않음)
    python ops\\reset_admin_2fa.py 계정이름    그 계정의 2FA 초기화 (계정 이름을 한 번 더 입력)
"""
import getpass
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import storage  # noqa: E402

ALERT_WAIT_SEC = 20


def _admins():
    return [u for u in (storage.get_user_by_username(x['username']) for x in storage.list_users()) if u['role'] == 'ADMIN']


def _print_admins(admins):
    print('관리자 계정:')
    for u in admins:
        print(f"  {u['username']}  (2FA {'사용 중' if u['totp_enabled'] else '미등록'}{'' if u['is_active'] else ', 중지된 계정'})")


def _run_by():
    try:
        return f'{getpass.getuser()}@{socket.gethostname()}'
    except Exception:
        return '-'


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if not os.path.isfile(storage.DB_PATH):
        # 없는 DB를 sqlite가 새로 만들어 버리지 않게 먼저 확인한다
        print(f'InfraSight DB를 찾지 못했습니다: {storage.DB_PATH}\n설치 폴더에서 실행했는지 확인하세요.')
        return 1
    admins = _admins()
    if len(args) != 1 or args[0].startswith('-'):
        _print_admins(admins)
        print('\n초기화하려면:  python ops\\reset_admin_2fa.py 계정이름')
        return 0 if not args else 2
    name = args[0]
    user = next((u for u in admins if u['username'] == name), None)
    if not user:
        print(f'"{name}"은(는) 관리자 계정이 아니거나 없는 계정입니다. 아무것도 바꾸지 않았습니다.\n')
        _print_admins(admins)
        return 1
    if not user['totp_enabled']:
        print(f'{name} 계정은 2FA를 등록하지 않았습니다. 초기화할 것이 없습니다.')
        return 0
    others = [u['username'] for u in admins if u['username'] != name and u['totp_enabled'] and u['is_active']]
    if others:
        print(f"2FA를 쓰는 다른 관리자가 있습니다: {', '.join(others)}")
        print('그 관리자가 로그인할 수 있으면 웹 화면의 사용자 관리에서 초기화하는 것이 좋습니다.\n')
    print(f'{name} 계정의 2FA 등록과 복구 코드를 지우고, 열려 있는 화면을 모두 로그아웃시킵니다.')
    print('다음 로그인부터는 비밀번호만으로 들어갈 수 있으니, 로그인한 뒤 바로 2FA를 다시 등록하세요.')
    try:
        typed = input('계속하려면 계정 이름을 한 번 더 입력하세요: ').strip()
    except (EOFError, KeyboardInterrupt):
        typed = ''
    if typed != name:
        print('\n취소했습니다. 아무것도 바꾸지 않았습니다.')
        return 1

    by = _run_by()
    storage.write_audit(None, 'TOTP_RESET_LOCAL', target=name, details=f'서버 PC에서 실행: {by}')
    storage.disable_totp(user['id'])
    storage.bump_session_version(name)
    print(f'\n{name} 계정의 2FA를 초기화했습니다. 감사 로그에 기록했습니다.')
    try:
        storage.add_incident('crit', 'InfraSight 보안', 'SECURITY',
                             f'[보안] 서버 PC에서 {name} 관리자 계정의 2FA를 비상 초기화했습니다 ({by}). 직접 한 일이 아니면 바로 확인하세요')
        # 알림은 따로 도는 스레드가 보낸다 -- 이 프로그램이 먼저 끝나면 발송이 끊기므로 잠깐 기다린다
        end = time.time() + ALERT_WAIT_SEC
        for t in threading.enumerate():
            if t is not threading.current_thread() and t is not threading.main_thread():
                t.join(max(0, end - time.time()))
    except Exception as e:
        print(f'알림을 보내지 못했습니다 (초기화는 끝났습니다): {e}')
    print('이 서버 PC에서 https://localhost:8443 으로 로그인한 뒤, 보안 화면에서 2FA를 다시 등록하세요.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
