"""감사 로그 위·변조 감지 (제로 트러스트 가이드라인 7.1 "로그 기록의 무결성", 2026-12-20).

감사 로그(audit_log)의 각 행에 검증값(chain)을 붙인다:

    chain = HMAC-SHA256(키, 앞 행의 chain + 이 행의 내용)

앞 행의 검증값이 다음 행의 계산에 들어가므로, 중간의 한 행을 고치거나 지우면 그 자리에서
계산이 맞지 않는다. 맨 끝의 행들을 지우는 것은 "마지막 행" 기록(audit_chain_head)과 비교해서,
보존 기간이 지나 정상적으로 지운 앞부분은 "여기까지 지웠다" 기록(audit_chain_anchor)으로
구분한다. 두 기록에도 같은 키로 만든 값(mac)이 붙는다.

키는 자격 증명 암호화 키(.infrasight_credentials_key)에서 만든다 -- DB 파일만 손에 넣거나
고칠 수 있는 사람은 검증값을 맞춰 넣을 수 없다. 서버 PC에서 키 파일까지 읽을 수 있는 관리자가
작정하고 다시 계산하는 것까지 막지는 못한다(그건 로그를 다른 서버로 내보내야 막을 수 있다).

원칙: 이 모듈의 문제로 감사 기록 자체나 로그인이 실패해서는 안 된다. append()는 행을 먼저 넣고,
검증값을 붙이다 실패하면 행은 그대로 남긴다(그 행은 확인 때 "검증값 없음"으로 드러난다).
"""
import hashlib
import hmac
import json
import threading
import time

import secrets_crypto

HEAD_KEY = 'audit_chain_head'
ANCHOR_KEY = 'audit_chain_anchor'
BASELINE_KEY = 'audit_chain_baseline'
ALERTED_KEY = 'audit_chain_alerted'
MAX_PROBLEMS = 20

_COLS = 'id, username, action, target, ts, source_ip, details, chain'
_LOCK = threading.Lock()
_seen_head = 0      # 이 프로세스가 마지막으로 쓴 행 번호 -- 옛날 head 값을 되돌려 넣는 것을 잡는다


def _key():
    return hmac.new(secrets_crypto.key_bytes(), b'infrasight-audit-chain-v1', hashlib.sha256).digest()


def _mac(key, *parts):
    msg = json.dumps(parts, ensure_ascii=False, separators=(',', ':')).encode('utf-8', 'surrogatepass')
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _key_id(key):
    return _mac(key, 'key-id')[:16]


def _row_mac(key, prev, row):
    return _mac(key, 'row', prev, row['id'], row['username'], row['action'], row['target'], row['ts'],
                row['source_ip'], row['details'])


def _get(conn, name):
    r = conn.execute('SELECT value FROM settings WHERE key=?', (name,)).fetchone()
    if not r or not r[0]:
        return None
    try:
        v = json.loads(r[0])
        return v if isinstance(v, dict) else None
    except ValueError:
        return None


def _put(conn, name, value):
    conn.execute('INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                 (name, json.dumps(value)))


def _point(key, kind, row_id, chain):
    return {'id': row_id, 'chain': chain, 'kid': _key_id(key), 'mac': _mac(key, kind, row_id, chain)}


def _point_ok(key, kind, p):
    return bool(p) and hmac.compare_digest(str(p.get('mac') or ''), _mac(key, kind, p.get('id'), p.get('chain')))


def append(conn, username, action, target, ts, source_ip, details):
    """감사 로그 한 행 추가 + 검증값. commit은 부른 쪽이 한다(같은 트랜잭션).
    INSERT가 먼저라 쓰기 잠금을 잡은 뒤에 head를 읽는다 -- 동시에 여러 요청이 써도 순서가 꼬이지 않는다."""
    global _seen_head
    cur = conn.execute('INSERT INTO audit_log(username,action,target,ts,source_ip,details) VALUES (?,?,?,?,?,?)',
                       (username, action, target, ts, source_ip, details))
    row_id = cur.lastrowid
    try:
        key = _key()
        head = _get(conn, HEAD_KEY)
        if head is None:
            return row_id       # 아직 시작 전(init 전) -- 다음 init()이 기준을 잡는다
        # 저장된 값을 다시 읽어서 계산한다 -- 숫자로 넘긴 값도 DB에는 글자로 저장되므로(TEXT 열)
        row = conn.execute(f'SELECT {_COLS} FROM audit_log WHERE id=?', (row_id,)).fetchone()
        chain = _row_mac(key, head.get('chain') or '', row)
        conn.execute('UPDATE audit_log SET chain=? WHERE id=?', (chain, row_id))
        _put(conn, HEAD_KEY, _point(key, 'head', row_id, chain))
        with _LOCK:
            _seen_head = max(_seen_head, row_id)
    except Exception as e:
        from applog import app_logger
        app_logger.warning('감사 로그 검증값을 붙이지 못했습니다 (기록은 남음, id=%s): %s', row_id, e)
    return row_id


def rebaseline(conn):
    """지금 있는 모든 행에 검증값을 새로 계산한다(처음 켤 때 / 관리자가 확인 후 다시 시작할 때)."""
    global _seen_head
    conn.execute('UPDATE audit_log SET chain=NULL')     # 쓰기 잠금을 먼저 잡는다
    key = _key()
    prev, last, n = '', 0, 0
    for r in conn.execute(f'SELECT {_COLS} FROM audit_log ORDER BY id').fetchall():
        prev = _row_mac(key, prev, r)
        conn.execute('UPDATE audit_log SET chain=? WHERE id=?', (prev, r['id']))
        last, n = r['id'], n + 1
    _put(conn, ANCHOR_KEY, _point(key, 'anchor', 0, ''))
    _put(conn, HEAD_KEY, _point(key, 'head', last, prev))
    _put(conn, BASELINE_KEY, {'ts': int(time.time() * 1000), 'id': last, 'rows': n})
    conn.execute('DELETE FROM settings WHERE key=?', (ALERTED_KEY,))
    with _LOCK:
        _seen_head = last
    return n


def init(conn):
    """chain 열이 없으면 만들고, 처음이면 지금까지의 기록을 기준으로 시작한다.
    이미 검증값이 있는데 head만 없으면(누가 지운 경우) 조용히 새로 시작하지 않고 확인에서 드러나게 둔다."""
    cols = {r[1] for r in conn.execute('PRAGMA table_info(audit_log)')}
    if 'chain' not in cols:
        conn.execute('ALTER TABLE audit_log ADD COLUMN chain TEXT DEFAULT NULL')
    if _get(conn, HEAD_KEY) is None \
            and conn.execute('SELECT 1 FROM audit_log WHERE chain IS NOT NULL LIMIT 1').fetchone() is None:
        rebaseline(conn)


def reset_memory():
    """DB 복원 직후 -- 복원된 DB의 마지막 번호가 더 작은 것은 정상이다."""
    global _seen_head
    with _LOCK:
        _seen_head = 0


def prune(conn, cutoff_ms):
    """보존 기간이 지난 앞부분을 지우고 "여기까지 지웠다"를 남긴다. 시계가 틀어졌던 적이 있어도
    중간이 비지 않게, 남길 행 중 가장 앞 번호보다 앞만 지운다."""
    conn.execute('UPDATE audit_log SET ts=ts WHERE id=-1')      # 쓰기 잠금
    keep = conn.execute('SELECT MIN(id) FROM audit_log WHERE ts>=?', (cutoff_ms,)).fetchone()[0]
    if keep is None:
        keep = conn.execute('SELECT MAX(id) FROM audit_log').fetchone()[0]     # 마지막 한 행은 남긴다
    if keep is None:
        return 0
    last = conn.execute('SELECT id, chain FROM audit_log WHERE id<? AND chain IS NOT NULL ORDER BY id DESC LIMIT 1',
                        (keep,)).fetchone()
    n = conn.execute('DELETE FROM audit_log WHERE id<?', (keep,)).rowcount
    if last:
        _put(conn, ANCHOR_KEY, _point(_key(), 'anchor', last['id'], last['chain']))
    return n


def verify(conn):
    """전체를 다시 계산해 비교 -> {ok, status, total, checkedAt, baselineTs, problems[]}.
    problems[].kind: changed(내용이 바뀜) / gap(앞의 기록이 지워짐) / unchained(검증값 없는 기록) /
    tail(마지막 기록들이 지워짐) / marker(기준 기록이 없거나 바뀜)."""
    conn.execute('BEGIN')       # 읽는 동안 새 기록이 들어와도 한 시점의 내용만 본다
    try:
        key = _key()
        head, anchor, base = _get(conn, HEAD_KEY), _get(conn, ANCHOR_KEY), _get(conn, BASELINE_KEY)
        rows = conn.execute(f'SELECT {_COLS} FROM audit_log ORDER BY id').fetchall()
        with _LOCK:
            seen = _seen_head
    finally:
        conn.rollback()
    out = {'ok': True, 'status': 'ok', 'total': len(rows), 'checkedAt': int(time.time() * 1000),
           'baselineTs': (base or {}).get('ts'), 'problems': [], 'problemCount': 0}

    def add(kind, row_id=None, ts=None, **extra):
        out['problemCount'] += 1
        if len(out['problems']) < MAX_PROBLEMS:
            out['problems'].append(dict(extra, kind=kind, id=row_id, ts=ts))

    if head and head.get('kid') != _key_id(key):
        out.update(ok=False, status='key_changed')
        return out
    if not _point_ok(key, 'head', head):
        add('marker', what='head')
    anchor_ok = _point_ok(key, 'anchor', anchor)
    if not anchor_ok:
        add('marker', what='anchor')
    prev = anchor['chain'] if anchor_ok else None
    prev_id = anchor['id'] if anchor_ok else None
    last_id, last_chain = prev_id or 0, prev or ''
    for r in rows:
        if not r['chain']:
            add('unchained', r['id'], r['ts'])
            continue
        if prev is not None and not hmac.compare_digest(_row_mac(key, prev, r), r['chain']):
            if prev_id is not None and r['id'] - prev_id > 1:
                add('gap', r['id'], r['ts'], fromId=prev_id + 1, toId=r['id'] - 1)
            else:
                add('changed', r['id'], r['ts'])
        prev, prev_id = r['chain'], r['id']
        last_id, last_chain = r['id'], r['chain']
    if _point_ok(key, 'head', head) and (head['id'] != last_id or head['chain'] != last_chain):
        add('tail', fromId=last_id + 1, toId=head['id'])
    elif last_id < seen:
        add('tail', fromId=last_id + 1, toId=seen)
    if out['problemCount']:
        out.update(ok=False, status='tampered')
    return out


def describe(result):
    """화면/알림용 한 줄 설명."""
    if result['ok']:
        return f"감사 로그 {result['total']}건 모두 정상"
    if result['status'] == 'key_changed':
        return '암호화 키가 바뀌어 예전 감사 로그를 확인할 수 없습니다'
    names = {'changed': '내용이 바뀐 기록', 'gap': '중간에 지워진 기록', 'unchained': '검증값 없는 기록',
             'tail': '마지막 부분이 지워진 흔적', 'marker': '기준 정보가 바뀐 흔적'}
    kinds = list(dict.fromkeys(p['kind'] for p in result['problems']))
    return f"감사 로그에서 이상 {result['problemCount']}건 발견: " + ', '.join(names[k] for k in kinds)
