"""에이전트 업데이트 서명 (제로 트러스트 가이드라인 5.4.1, 2026-12-20).

자동 업데이트는 서버가 알려준 sha256만 맞으면 설치했다 -- 통신을 가로채거나 서버의 dist 폴더를
바꿔치기하면 파일과 sha256을 함께 바꿀 수 있었다. 1.9.0 에이전트부터는 빌드할 때 개인 키로 만든
서명이 맞는 파일만 설치한다. 공개 키는 agent.py 안에 들어 있다(여기와 같은 값 -- 테스트가 확인).

- 개인 키: 빌드하는 PC의 %USERPROFILE%\\.infrasight-signing\\agent-update.key
  (환경변수 INFRASIGHT_SIGN_KEY로 USB 등 다른 위치 지정 가능). 저장소·설치 파일·서버 폴더에는
  절대 넣지 않는다. 잃어버리면 새 키로 만든 에이전트를 PC마다 한 번씩 다시 설치해야 하므로 따로 보관한다.
- 서명 파일: InfraSightAgent.exe.sig (JSON). 버전·sha256·크기를 함께 서명해 다른 버전에 옮겨 붙일 수 없다.

사용:  python agent_signing.py sign dist\\InfraSightAgent.exe      (build-release.ps1이 부름)
       python agent_signing.py verify dist\\InfraSightAgent.exe
       python agent_signing.py init                               (처음 한 번, 이미 있으면 거부)
"""
import base64
import hashlib
import json
import os
import sys

PUBLIC_E = 65537
PUBLIC_N = int(
    'a2ed8d0faeebae073ff85bef5bed70147d75d456bfc851ade811c6b3ccc9f5e19c37582f3453aa280c7567cddafca15f'
    '49c5a2dd824a366c8276f2d1d9d39ac3eb3489bccb4edc990c51150dc5b8cd3b27df881edc26818cfdf5b82e778b81c5'
    '2595343ddf35d15daa435acd29e5222e93e3563cb65c7bd7074bd9906687cc4d57c1ab0b96451efdac3fd0df9be56749'
    '6a88de972361de21c44778dd96d77dfb8aef45e9442c3b179e684e14278192a340b749083353f972151d6a6ddb12f221'
    'c0421d312824ded4639185528443a0b9f853c66053d5a4b8cde9178fd2407d750af907699086a30152840b37f37d415b'
    'e1729d18d5dbc7d70e23f8a7c81124ab18c4f4b32d99d0902b2d68a9053719097aca321c1335d1032369d0d0204659d8'
    '344f26c5cb60ceb6c537564ad51cc0c8f3da82cf317e658b39d5cc721154f9a99cd6bd28812f3eabe4255552dd5fbb4c'
    '92b811cafc43da3236ea46e79cee88cb0599ef11256578661ed01e794980af8de245c4e59e165609a7b13d5c13f13baf', 16)


def key_path():
    return os.environ.get('INFRASIGHT_SIGN_KEY') or os.path.join(os.path.expanduser('~'), '.infrasight-signing',
                                                                 'agent-update.key')


def message(version, sha256, size):
    return f'InfraSightAgent-update\n{version}\n{str(sha256).lower()}\n{int(size)}'.encode('utf-8')


def verify(version, sha256, size, sig_b64, n=None):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    try:
        rsa.RSAPublicNumbers(PUBLIC_E, n or PUBLIC_N).public_key().verify(
            base64.b64decode(sig_b64, validate=True), message(version, sha256, size), padding.PKCS1v15(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sign(private_key, version, sha256, size):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    return base64.b64encode(private_key.sign(message(version, sha256, size), padding.PKCS1v15(), hashes.SHA256())).decode('ascii')


def read_sig_file(exe_path, version, sha256, size):
    """exe 옆의 .sig가 이 파일의 올바른 서명이면 서명(base64), 아니면 None."""
    try:
        with open(exe_path + '.sig', 'r', encoding='utf-8-sig') as f:
            d = json.load(f)
        sig = d.get('sig')
    except (OSError, ValueError, AttributeError):
        return None
    return sig if sig and verify(version, sha256, size, sig) else None


def _load_private():
    from cryptography.hazmat.primitives import serialization
    with open(key_path(), 'rb') as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def _init():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    path = key_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    key = rsa.generate_private_key(public_exponent=PUBLIC_E, key_size=3072)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with open(path, 'xb') as f:     # 이미 있으면 실패 -- 덮어쓰면 기존 PC들이 업데이트를 못 받는다
        f.write(pem)
    print(format(key.public_key().public_numbers().n, 'x'))


def _describe(exe):
    from collector import pc_agents
    with open(exe, 'rb') as f:
        data = f.read()
    return pc_agents.exe_file_version(data), hashlib.sha256(data).hexdigest(), len(data)


def main(argv):
    if argv == ['init']:
        _init()
        return 0
    if len(argv) != 2 or argv[0] not in ('sign', 'verify'):
        print(__doc__)
        return 2
    ver, sha, size = _describe(argv[1])
    if argv[0] == 'sign':
        try:
            key = _load_private()
        except OSError as e:
            print(f'서명 키를 읽을 수 없습니다 ({key_path()}): {e}')
            return 1
        if key.public_key().public_numbers().n != PUBLIC_N:
            print('서명 키가 에이전트에 들어 있는 공개 키와 짝이 맞지 않습니다')
            return 1
        with open(argv[1] + '.sig', 'w', encoding='utf-8') as f:
            json.dump({'version': ver, 'sha256': sha, 'size': size, 'sig': sign(key, ver, sha, size)}, f)
    ok = read_sig_file(argv[1], ver, sha, size) is not None
    print(f"{'서명 확인됨' if ok else '서명 없음 또는 맞지 않음'}: 버전 {ver}, sha256 {sha[:16]}..., {size} bytes")
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
