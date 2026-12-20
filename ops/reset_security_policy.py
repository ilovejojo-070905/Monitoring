"""보안 정책 비상 해제 -- 서버 PC에서 직접 실행.

관리자·운영자 2FA 의무화 / 관리자 접속 허용 IP / 접속 허용 시간을 모두 끈다. 2FA를 등록하지 않은
관리자만 남아 설정을 바꿀 수 없거나, 허용 IP 목록을 잘못 넣어 관리자 화면에 들어갈 수
없을 때만 쓴다. (허용 IP 문제는 서버 PC에서 https://localhost:8443 으로
접속하면 대개 이 스크립트 없이도 고칠 수 있다 -- 서버 PC 자신은 항상 허용.)
이미 등록된 2FA는 풀지 않는다 -- 그건 reset_admin_2fa.py를 쓴다.

이 스크립트를 실행할 수 있다는 것 자체가 서버 PC의 파일에 접근할 수 있다는
뜻이라, 웹 화면보다 강한 신뢰 경계로 본다. 실행 기록은 감사 로그에 남는다.

사용법 (설치 폴더에서):
    python ops\\reset_security_policy.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import storage  # noqa: E402


def main():
    before = storage.get_security_policy()
    storage.set_security_policy(False, [], False, dict(storage.ADMIN_HOURS_DEFAULT))
    storage.write_audit(None, 'SECURITY_POLICY_RESET_LOCAL',
                        details=f"before: requireAdminTotp={before['requireAdminTotp']}, "
                                f"adminAllowedNetworks={', '.join(before['adminAllowedNetworks']) or '-'}, "
                                f"requireOperatorTotp={before['requireOperatorTotp']}, adminHours={before['adminHours']}")
    print('보안 정책을 해제했습니다 (2FA 의무화: 끔, 관리자 접속 허용 IP: 제한 없음, 접속 허용 시간: 제한 없음).')
    print('관리자 화면에 다시 들어간 뒤 보안 화면에서 정책을 다시 설정하세요.')


if __name__ == '__main__':
    main()
