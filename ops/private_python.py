"""운영 전용 Python 만들기 (2026-12-22).

운영서버가 개발/ERP와 같은 Python(사용자 설치 Python312)을 함께 쓰면, 패치 때 패키지를 설치하거나
취약점 때문에 패키지를 올릴 때 다른 프로그램까지 영향을 받는다. 그래서 설치 폴더 안에 InfraSight만 쓰는
Python(<설치 폴더>\\python)을 따로 둔다.

- 인터넷에서 아무것도 받지 않는다: 지금 쓰는 Python 본체(python.exe, DLL, 표준 라이브러리)를 복사하고,
  패키지는 requirements.txt에서 시작하는 의존성(+pip)만 지금 설치된 "같은 버전" 그대로 복사한다.
  그래서 운영서버가 쓰는 코드는 바뀌지 않고, 원래 Python은 읽기만 한다.
- 먼저 <대상>.new에 만들고 검사(필요한 패키지 import + 원래 Python 폴더를 보지 않는지)를 통과해야만
  <대상> 이름으로 바꾼다. 이미 있으면 --replace 없이는 건드리지 않는다(실행 중이면 이름 바꾸기가 실패해
  그대로 남는다).

사용: python ops\\private_python.py build --install-dir C:\\InfraSight [--replace]
"""
import argparse
import datetime
import os
import re
import shutil
import subprocess
import sys
from importlib import metadata

MARKER = 'INFRASIGHT_PRIVATE_PYTHON.txt'
# 서버에 없어도 되는 큰 폴더(테스트/IDE/거북이 예제)는 빼서 용량을 줄인다.
SKIP_LIB_DIRS = {'site-packages', 'test', 'idlelib', 'turtledemo', '__pycache__'}
# 운영서버가 실제로 import하는 최상위 모듈 -- 검사용
CHECK_IMPORTS = ('flask', 'waitress', 'psutil', 'pysnmp', 'pyasn1', 'apscheduler', 'cryptography',
                 'Cryptodome', 'qrcode', 'reportlab', 'openpyxl', 'netmiko', 'win32evtlog', 'pip')


def canon(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def req_names(lines):
    """requirements 줄 -> 패키지 이름 (주석/빈 줄/선택 기능 의존성은 뺀다)"""
    for line in lines:
        line = line.split('#')[0].strip()
        if not line or line.startswith('-') or 'extra ==' in line:
            continue
        m = re.match(r'[A-Za-z0-9][A-Za-z0-9._-]*', line)
        if m:
            yield m.group(0)


def _marker_ok(req):
    """'pkg>=1; sys_platform == "win32"' 같은 조건을 지금 환경으로 판단 (모르면 포함)"""
    if ';' not in req:
        return True
    cond = req.split(';', 1)[1]
    if 'extra' in cond:
        return False
    try:
        from pip._vendor.packaging.markers import Marker
        return Marker(cond).evaluate()
    except Exception:
        return True


def closure(roots, find=metadata.distribution):
    """roots부터 실제로 설치된 의존성을 따라가 -> {canon 이름: Distribution}. 설치 안 된 것은 missing으로."""
    found, missing, todo = {}, [], list(roots)
    while todo:
        name = todo.pop()
        key = canon(name)
        if key in found or key in missing:
            continue
        try:
            dist = find(name)
        except metadata.PackageNotFoundError:
            missing.append(key)
            continue
        found[key] = dist
        for req in dist.requires or []:
            if _marker_ok(req):
                todo.extend(req_names([req.split(';', 1)[0]]))
    return found, sorted(missing)


def site_files(dist, site_dir):
    """배포판 RECORD의 파일 중 site-packages 안에 있는 것만 -> [(원본, site-packages 기준 경로)]
    (../../Scripts/flask.exe 같은 실행 스크립트는 원래 Python 경로가 박혀 있어 복사하지 않는다)"""
    if dist.files is None:
        raise RuntimeError(f'{dist.metadata["Name"]}: 설치 파일 목록(RECORD)이 없습니다')
    out = []
    site_dir = os.path.normcase(os.path.abspath(site_dir))
    for f in dist.files:
        src = os.path.abspath(str(f.locate()))
        rel = os.path.relpath(os.path.normcase(src), site_dir)
        if rel.startswith('..') or os.path.isabs(rel) or not os.path.isfile(src):
            continue
        out.append((src, os.path.relpath(src, os.path.abspath(site_dir))))
    return out


def copy_base(base, dest):
    for name in os.listdir(base):
        p = os.path.join(base, name)
        if os.path.isfile(p) and name.lower().endswith(('.exe', '.dll', '.zip', '.txt')):
            shutil.copy2(p, os.path.join(dest, name))
    shutil.copytree(os.path.join(base, 'DLLs'), os.path.join(dest, 'DLLs'))
    lib = os.path.join(base, 'Lib')
    shutil.copytree(lib, os.path.join(dest, 'Lib'),
                    ignore=lambda d, names: [n for n in names if os.path.normcase(d) == os.path.normcase(lib) and n in SKIP_LIB_DIRS])
    os.makedirs(os.path.join(dest, 'Lib', 'site-packages'))


def verify(dest, original):
    """dest의 python.exe로: 필요한 패키지가 다 import되고, 자기 폴더를 쓰며, 원래 Python 폴더는 전혀 보지 않는지"""
    exe = os.path.join(dest, 'python.exe')
    code = ('import sys, os\n'
            f'for m in {CHECK_IMPORTS!r}: __import__(m)\n'
            'n = lambda x: os.path.normcase(os.path.abspath(x))\n'
            'assert n(sys.prefix) == n(sys.base_prefix) == n(sys.argv[1]), ("prefix", sys.prefix)\n'
            'orig = n(sys.argv[2]) + os.sep\n'
            'bad = [x for x in sys.path if x and (n(x) + os.sep).startswith(orig)]\n'
            'bad += [m.__name__ for m in list(sys.modules.values()) if (n(getattr(m, "__file__", None) or sys.argv[1]) + os.sep).startswith(orig)]\n'
            'assert not bad, ("원래 Python을 봄", bad[:5])\n'
            'print("OK", sys.version.split()[0])\n')
    env = dict(os.environ, PYTHONNOUSERSITE='1')
    for k in ('PYTHONPATH', 'PYTHONHOME'):
        env.pop(k, None)
    r = subprocess.run([exe, '-c', code, dest, original], capture_output=True, text=True, env=env, cwd=dest, timeout=120)
    if r.returncode != 0 or not r.stdout.startswith('OK'):
        raise RuntimeError('검사 실패: ' + (r.stderr or r.stdout).strip()[-800:])
    return r.stdout.strip()


def build(install_dir, replace=False, log=print):
    if sys.prefix != sys.base_prefix:
        raise RuntimeError('가상환경 안의 Python으로는 만들 수 없습니다 (원래 설치된 Python으로 실행해주세요)')
    base = sys.base_prefix
    target = os.path.join(install_dir, 'python')
    if os.path.normcase(os.path.abspath(base)) == os.path.normcase(os.path.abspath(target)):
        raise RuntimeError('이미 운영 전용 Python으로 실행 중입니다')
    if os.path.exists(target) and not replace:
        log(f'이미 있습니다: {target} (다시 만들려면 --replace)')
        return target
    with open(os.path.join(install_dir, 'requirements.txt'), encoding='utf-8') as f:
        roots = list(req_names(f)) + ['pip']
    dists, missing = closure(roots)
    if missing:
        raise RuntimeError('원래 Python에 설치되지 않은 패키지가 있습니다: ' + ', '.join(missing)
                           + ' (먼저 pip install -r requirements.txt)')
    stage = target + '.new'
    if os.path.exists(stage):
        shutil.rmtree(stage)
    os.makedirs(stage)
    log(f'Python 본체 복사: {base} -> {stage}')
    copy_base(base, stage)
    base_site = os.path.join(base, 'Lib', 'site-packages')
    site = os.path.join(stage, 'Lib', 'site-packages')
    n = 0
    for key in sorted(dists):
        for src, rel in site_files(dists[key], base_site):
            dst = os.path.join(site, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            n += 1
    log(f'패키지 {len(dists)}개 복사 (파일 {n}개)')
    with open(os.path.join(stage, MARKER), 'w', encoding='utf-8') as f:
        f.write('InfraSight 운영 전용 Python -- 개발/ERP가 쓰는 Python과 따로입니다.\n'
                f'만든 시각: {datetime.datetime.now():%Y-%m-%d %H:%M:%S}\n'
                f'원본: {base} (Python {sys.version.split()[0]})\n'
                '패키지: ' + ', '.join(f'{d.metadata["Name"]}=={d.version}' for _, d in sorted(dists.items())) + '\n')
    log('검사: ' + verify(stage, base))
    if os.path.exists(target):
        old = f'{target}.old-{datetime.datetime.now():%Y%m%d%H%M%S}'
        os.rename(target, old)          # 실행 중이면 여기서 실패 -> 기존 것 그대로
        log(f'기존 것은 {old} 로 옮겼습니다')
    os.rename(stage, target)
    log(f'완료: {target}')
    return target


def main(argv=None):
    ap = argparse.ArgumentParser(description='InfraSight 운영 전용 Python 만들기')
    sub = ap.add_subparsers(dest='cmd', required=True)
    b = sub.add_parser('build')
    b.add_argument('--install-dir', required=True)
    b.add_argument('--replace', action='store_true')
    a = ap.parse_args(argv)
    try:
        build(os.path.abspath(a.install_dir), a.replace)
    except Exception as e:
        print(f'실패: {e}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
