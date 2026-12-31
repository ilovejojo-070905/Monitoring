"""
Shared DB/storage layer for InfraSight.

Pulled out of server.py so that both server.py (Flask routes) and the
collector/ package (scheduler + per-mode samplers) can read/write the
database without importing each other (avoids a circular import between
server.py and collector/*).
"""
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time

from werkzeug.security import generate_password_hash, check_password_hash

import audit_chain
import secrets_crypto

# One-click installer pass: see applog.py's identical comment -- a frozen
# exe's __file__ is inside a throw-away temp extraction folder, so the DB
# (and everything else under BASE_DIR) would silently reset on every restart
# without this.
BASE_DIR = os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'infrasight.db')
# Overridable via env var (default unchanged: 5057) -- lets a second,
# isolated instance run side by side with the real one for testing, without
# needing a code change each time.
PORT = int(os.environ.get('INFRASIGHT_PORT', '5057'))
# 4-3: NetFlow/sFlow are push-based (the device sends to us), not polled --
# these are the UDP ports collector/flow_listener.py binds and listens on,
# the IANA-registered defaults for each. Overridable for the same reason
# PORT is (a second isolated instance for testing).
NETFLOW_PORT = int(os.environ.get('INFRASIGHT_NETFLOW_PORT', '2055'))
SFLOW_PORT = int(os.environ.get('INFRASIGHT_SFLOW_PORT', '6343'))
# 사용자 요청("PuTTY로 직접 접속했는데 접속이력이 보이질 않아"): NetFlow/
# sFlow와 같은 이유로 push 방식(장비가 로그인 시점에 syslog를 쏴줌)이라
# collector/syslog_listener.py가 이 UDP 포트에서 상시 수신한다. 표준
# syslog 포트(RFC 5424 기본값) 그대로 둠.
SYSLOG_PORT = int(os.environ.get('INFRASIGHT_SYSLOG_PORT', '514'))
LOCAL_ID = 'local-pc'
IS_WINDOWS = os.name == 'nt'

# Additive columns introduced in the Phase 1 production-hardening pass.
# (name, SQL type/default) -- existing columns and data are never touched.
_NEW_DEVICE_COLUMNS = [
    ('polling_interval', 'REAL DEFAULT NULL'),
    ('timeout_sec', 'REAL DEFAULT NULL'),
    ('retry_count', 'INTEGER DEFAULT NULL'),
    ('monitoring_enabled', 'INTEGER DEFAULT 1'),
    ('consecutive_failures', 'INTEGER DEFAULT 0'),
    ('last_failure_reason', 'TEXT DEFAULT NULL'),
    ('last_success_at', 'INTEGER DEFAULT NULL'),
    # Device status management pass: last_success_at only ever records a WIN,
    # so there was no way to tell "never polled" from "polled once, ages ago"
    # (both showed NULL), and no timestamp at all for *when* the current
    # failure streak began. last_collected_at is touched on every attempt
    # (win or lose); last_failure_at only on a loss.
    ('last_collected_at', 'INTEGER DEFAULT NULL'),
    ('last_failure_at', 'INTEGER DEFAULT NULL'),
    # Agent management pass: what an agent-mode device's own process last
    # told us about itself, on every report -- separate from the fields
    # above (which are about whether we could reach/collect it at all).
    ('agent_version', 'TEXT DEFAULT NULL'),
    ('agent_os', 'TEXT DEFAULT NULL'),
    ('agent_started_at', 'INTEGER DEFAULT NULL'),
    # Captured server-side from the request's own peer address (via the
    # existing _TrustedProxyFix in server.py), never from a client-supplied
    # field -- an agent claiming its own IP can't be trusted the same way.
    ('agent_reported_ip', 'TEXT DEFAULT NULL'),
    ('agent_last_error', 'TEXT DEFAULT NULL'),
    # Phase 2: maintenance mode (directive section 15) -- polling keeps running
    # while a device is under maintenance, only add_incident() calls are skipped.
    ('maintenance_enabled', 'INTEGER DEFAULT 0'),
    ('maintenance_start', 'INTEGER DEFAULT NULL'),
    ('maintenance_end', 'INTEGER DEFAULT NULL'),
    ('maintenance_reason', 'TEXT DEFAULT NULL'),
    # 2-3: which maintenance_windows row (if any) is currently responsible
    # for this device's maintenance_enabled=1 -- NULL means either not in
    # maintenance, or in maintenance from the manual drawer toggle rather
    # than a schedule. Lets collector/maintenance.py's tick() tell "a window
    # put this device into maintenance, and should take it back out once the
    # window ends" apart from "an operator turned this on by hand, leave it
    # alone" without a separate ownership/priority system.
    ('maintenance_window_id', 'INTEGER DEFAULT NULL'),
    # Phase 7: SNMP vendor profile (directive section 18) -- 'generic' keeps
    # today's behavior (HOST-RESOURCES-MIB, falling back to Cisco OIDs), so
    # every already-registered SNMP device is unaffected until set otherwise.
    ('vendor_profile', "TEXT DEFAULT 'generic'"),
    # Security hardening Phase C section 10: the agent token is looked up by
    # its SHA-256 hash from here on, never by the plaintext column below --
    # see migrate_token_hashes().
    ('token_hash', 'TEXT DEFAULT NULL'),
]

# Phase 2: event engine columns (directive sections 10/11). Existing columns
# (ts/severity/source/category/message/status) are untouched, so any old row
# and any code that only reads those columns keeps working unmodified.
_NEW_INCIDENT_COLUMNS = [
    ('device_id', 'TEXT DEFAULT NULL'),
    ('event_type', 'TEXT DEFAULT NULL'),
    ('first_occurred_at', 'INTEGER DEFAULT NULL'),
    ('last_occurred_at', 'INTEGER DEFAULT NULL'),
    ('resolved_at', 'INTEGER DEFAULT NULL'),
    ('acknowledged_by', 'TEXT DEFAULT NULL'),
    ('acknowledged_at', 'INTEGER DEFAULT NULL'),
    ('occurrence_count', 'INTEGER DEFAULT 1'),
    # 2-3: true when this incident's row was written while the device was
    # under maintenance -- the row still exists either way (see
    # add_incident()'s docstring), this just lets the UI show a badge
    # instead of hiding it.
    ('during_maintenance', 'INTEGER DEFAULT 0'),
]

# Security hardening Phase B (sections 2/3/5/21-23): login lockout state and
# a per-user session_version used to make logout actually invalidate a
# signed-cookie session (Flask sessions have no server-side store by
# default, so "logout" alone can't revoke a copy of the cookie -- bumping
# this counter does, since every request compares the cookie's embedded
# value against the current one in the DB).
_NEW_USER_COLUMNS = [
    # 담당 장비(제로 트러스트 3단계, collector/access.py) -- NULL이면 모든 장비
    ('device_scope', 'TEXT DEFAULT NULL'),
    ('failed_attempts', 'INTEGER DEFAULT 0'),
    ('locked_until', 'INTEGER DEFAULT NULL'),
    ('session_version', 'INTEGER DEFAULT 0'),
    ('last_login_at', 'INTEGER DEFAULT NULL'),
    ('must_change_password', 'INTEGER DEFAULT 0'),
    # 비밀번호 규칙(password_policy.py, 2026-12-29)에 맞지 않는 비밀번호인지 -- 로그인할 때 검사해 적어 둔다.
    # 새 비밀번호로 바꾸면(규칙을 통과해야 바뀌므로) 0으로 돌아간다.
    ('password_weak', 'INTEGER DEFAULT 0'),
    # 1-4: account activation/deactivation -- distinct from the lockout
    # columns above (those are *automatic*, temporary, and self-clearing on
    # a correct password; this is a deliberate admin/operator action with no
    # time limit, for an account that shouldn't be able to log in at all
    # right now, e.g. someone who's left the team).
    ('is_active', 'INTEGER DEFAULT 1'),
    # 5-1 2FA: the TOTP secret itself is NOT a column here -- it's stored
    # encrypted in the existing `credentials` table (keyed 'user:<id>' /
    # 'totp_secret', same mechanism as SMTP/webhook secrets) since it needs
    # to come back in plaintext on every verify, unlike everything below
    # which only ever needs a yes/no or a timestamp.
    ('totp_enabled', 'INTEGER DEFAULT 0'),
    ('totp_enrolled_at', 'INTEGER DEFAULT NULL'),
    # Separate rate-limit counters from failed_attempts/locked_until above --
    # a correct password already proves *something*, so brute-forcing the
    # 6-digit TOTP step afterward is a distinct attack with its own budget
    # (1,000,000 possibilities per 30s window vs. an unbounded password
    # space) and deserves its own lockout clock rather than sharing one that
    # a successful password login already reset to 0.
    ('totp_failed_attempts', 'INTEGER DEFAULT 0'),
    ('totp_locked_until', 'INTEGER DEFAULT NULL'),
]

# 2-2: group-level default thresholds (JSON text, NULL = "no override --
# fall back to the global default"). device_groups itself was introduced in
# 2-1 this same session, but the additive-migration pattern is followed
# anyway for consistency with every other table here.
_NEW_GROUP_COLUMNS = [
    ('thresholds', 'TEXT DEFAULT NULL'),
]

ROLES = ('ADMIN', 'OPERATOR', 'VIEWER')
ROLE_RANK = {'VIEWER': 0, 'OPERATOR': 1, 'ADMIN': 2}
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 10


def get_db():
    # Code review pass, finding #1: default timeout (5s) is the only thing
    # standing between concurrent writers and "database is locked" --
    # doubled here as defense in depth. The real fix for the dominant
    # write source (per-device metric writes, one connection per device
    # per poll tick) is collector/metrics.py's single background writer
    # thread -- this timeout is just margin for whatever lower-frequency
    # writes (device CRUD, incidents, audit) still open their own
    # connection and happen to land at the same instant. journal_mode=WAL,
    # set once on the file itself in init_db(), is what makes that fast
    # rather than concurrent (a persistent file property, not a
    # per-connection one, so it doesn't need repeating here).
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def get_lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        return s.getsockname()[0]
    except Exception:
        return '127.0.0.1'
    finally:
        s.close()


def init_db():
    conn = get_db()
    # Code review pass, finding #1: journal_mode is a property of the DB file
    # itself (written into its header), so this one-time PRAGMA at startup is
    # all that's needed -- every future connection (from this process or a
    # restart) reads WAL mode back off the file automatically. Without it,
    # SQLite's default (rollback journal) blocks ALL readers for the
    # duration of any writer's transaction; WAL lets readers keep going
    # concurrently with a writer, which matters here because waitress's
    # request threads and the 10-worker device-polling pool are all hitting
    # this same file constantly.
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('''CREATE TABLE IF NOT EXISTS devices(
        id TEXT PRIMARY KEY,
        category TEXT NOT NULL,
        name TEXT NOT NULL,
        mode TEXT NOT NULL,
        ip TEXT,
        token TEXT,
        fields TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS incidents(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        severity TEXT NOT NULL,
        source TEXT NOT NULL,
        category TEXT NOT NULL,
        message TEXT NOT NULL,
        status TEXT NOT NULL
    )''')
    conn.commit()
    row = conn.execute('SELECT id FROM devices WHERE id=?', (LOCAL_ID,)).fetchone()
    if not row:
        conn.execute(
            'INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES (?,?,?,?,?,?,?,?)',
            (LOCAL_ID, 'server', socket.gethostname(), 'local', get_lan_ip(), None,
             json.dumps({'os': 'windows' if IS_WINDOWS else 'linux', 'role': '로컬 PC (실측)'}),
             int(time.time() * 1000)))
        conn.commit()
    conn.execute('''CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS audit_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        action TEXT NOT NULL,
        target TEXT,
        ts INTEGER NOT NULL,
        source_ip TEXT,
        details TEXT
    )''')
    # 사용자 요청("PuTTY로 직접 접속했는데 접속이력이 보이질 않아"): audit_log는
    # InfraSight 사이트를 거친 작업만 기록해서, PuTTY 등으로 장비에 직접
    # SSH/Telnet 접속한 건 전혀 안 보였다. collector/syslog_listener.py가
    # 장비가 보내는 syslog(%SEC_LOGIN-*)를 받아 여기 적재한다. device_id는
    # device_ip로 devices 테이블을 찾아 매칭되면 채우고, 등록 안 된(또는
    # IP가 다른) 장비에서 와도 device_ip는 항상 남겨 추적 가능하게 한다.
    # username은 InfraSight 계정이 아니라 장비 자체의 로컬/TACACS 계정명 --
    # audit_log.username과 네임스페이스가 다르지만 "누가 했는지" 보여주는
    # 역할은 같아서 같은 이름으로 둠. api_devices_history()에서 audit_log와
    # UNION으로 합쳐 하나의 "접속/설정 이력" 화면에 같이 보여준다.
    # 이상 로그인 감지(collector/login_watch.py)가 로그인마다 계정/IP별·시간대별로 조회한다.
    conn.execute('CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_audit_log_user_action ON audit_log(username, action)')
    conn.execute('''CREATE TABLE IF NOT EXISTS device_access_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT,
        device_ip TEXT NOT NULL,
        ts INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        username TEXT,
        details TEXT,
        raw_message TEXT NOT NULL,
        source_ip TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_device_access_log ON device_access_log(device_id, ts)')
    conn.execute('''CREATE TABLE IF NOT EXISTS credentials(
        device_id TEXT NOT NULL,
        type TEXT NOT NULL,
        secret TEXT,
        PRIMARY KEY (device_id, type)
    )''')
    # Phase 4: global settings (directive sections 12/13/24) -- SMTP config
    # lives here except the password itself, which reuses the credentials
    # table above (device_id='__system__') so no plaintext secret sits
    # alongside ordinary config values.
    # 최근 비밀번호 재사용 금지(password_policy.HISTORY, 2026-12-29): 바뀌기 전 비밀번호의 해시만 둔다.
    conn.execute('''CREATE TABLE IF NOT EXISTS password_history(
        user_id INTEGER NOT NULL,
        password_hash TEXT NOT NULL,
        changed_at INTEGER NOT NULL
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_password_history_user ON password_history(user_id, changed_at)')
    # 로그인 세션 (collector/login_guard.py, 2026-12-20): 쿠키만으로는 세션을 하나씩 끊을 수 없어 서버가 기억한다.
    conn.execute('''CREATE TABLE IF NOT EXISTS login_sessions(
        sid TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        role TEXT NOT NULL,
        sv INTEGER NOT NULL,
        ip TEXT,
        client TEXT,
        method TEXT,
        created_at INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        ended_reason TEXT
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS settings(
        key TEXT PRIMARY KEY,
        value TEXT
    )''')
    # Phase 5: metrics retention (directive section 25). Raw samples are kept
    # only briefly; 5-minute and 1-hour rollups keep the history usable long
    # after the raw rows are purged. Without this, every hist[] chart (cpu/
    # mem/traffic/latency) loses all history on every server restart, since
    # today those arrays only ever live in the in-memory LIVE dict.
    conn.execute('''CREATE TABLE IF NOT EXISTS metrics_raw(
        device_id TEXT NOT NULL,
        metric TEXT NOT NULL,
        ts INTEGER NOT NULL,
        value REAL NOT NULL
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_metrics_raw ON metrics_raw(device_id, metric, ts)')
    conn.execute('''CREATE TABLE IF NOT EXISTS metrics_5m(
        device_id TEXT NOT NULL,
        metric TEXT NOT NULL,
        bucket_ts INTEGER NOT NULL,
        avg_value REAL NOT NULL,
        min_value REAL NOT NULL,
        max_value REAL NOT NULL,
        sample_count INTEGER NOT NULL,
        PRIMARY KEY (device_id, metric, bucket_ts)
    )''')
    # Phase 7: topology groundwork (directive section 31 -- "prepare" LLDP/CDP,
    # keep the visual topology as-is for now). Links are discovered/stored
    # here; nothing reads this table into the rendered topology yet.
    # Bug fixed 2026-10-16: the PK used to be (from,to,link_type) only, with
    # no local-port column at all -- when the same neighbor showed up on two
    # different local ports (a real, if unusual, topology: e.g. a redundant
    # pair of uplinks to the same neighbor switch), the second upsert just
    # overwrote the first one's remote_port, silently collapsing two
    # physical links into one row. local_port (parsed from LLDP-MIB's own
    # table index -- see lldp.py) is now part of the key so each local port
    # keeps its own row; '' (not NULL) means "unknown/not yet seen", so two
    # such rows still correctly collide into one rather than NULL<>NULL
    # letting duplicates through.
    conn.execute('''CREATE TABLE IF NOT EXISTS device_links(
        from_device_id TEXT NOT NULL,
        to_device_id TEXT NOT NULL,
        link_type TEXT NOT NULL,
        local_port TEXT NOT NULL DEFAULT '',
        remote_port TEXT,
        discovered_at INTEGER NOT NULL,
        PRIMARY KEY (from_device_id, to_device_id, link_type, local_port)
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS metrics_1h(
        device_id TEXT NOT NULL,
        metric TEXT NOT NULL,
        bucket_ts INTEGER NOT NULL,
        avg_value REAL NOT NULL,
        min_value REAL NOT NULL,
        max_value REAL NOT NULL,
        sample_count INTEGER NOT NULL,
        PRIMARY KEY (device_id, metric, bucket_ts)
    )''')
    # 4-3: NetFlow/sFlow flow records, pre-aggregated into 1-minute buckets.
    # Unlike metrics_raw above, there is deliberately no raw per-flow table --
    # flow volume scales with actual network traffic (not a fixed poll rate),
    # so collector/flow_listener.py accumulates incoming records in memory
    # and flushes already-aggregated rows here once a minute. device_id is
    # the registered device whose IP matches the flow's exporter, or
    # 'unknown:<ip>' when no device is registered at that IP yet -- which is
    # itself useful (it's how you discover an exporter that hasn't been
    # registered).
    conn.execute('''CREATE TABLE IF NOT EXISTS flow_bandwidth_1m(
        device_id TEXT NOT NULL,
        bucket_ts INTEGER NOT NULL,
        bytes_total INTEGER NOT NULL,
        packets_total INTEGER NOT NULL,
        PRIMARY KEY (device_id, bucket_ts)
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS flow_protocol_1m(
        device_id TEXT NOT NULL,
        bucket_ts INTEGER NOT NULL,
        protocol TEXT NOT NULL,
        bytes_total INTEGER NOT NULL,
        packets_total INTEGER NOT NULL,
        PRIMARY KEY (device_id, bucket_ts, protocol)
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS flow_top_pairs_1m(
        device_id TEXT NOT NULL,
        bucket_ts INTEGER NOT NULL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        bytes_total INTEGER NOT NULL,
        packets_total INTEGER NOT NULL,
        PRIMARY KEY (device_id, bucket_ts, src_ip, dst_ip)
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_flow_bandwidth_1m ON flow_bandwidth_1m(bucket_ts)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_flow_protocol_1m ON flow_protocol_1m(bucket_ts)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_flow_top_pairs_1m ON flow_top_pairs_1m(bucket_ts)')
    # 4-3: which exporters we've actually heard from -- the runtime answer to
    # "장비 지원 여부 확인" (does this device actually support NetFlow/sFlow
    # and is it configured to send here), independent of whether it's a
    # registered InfraSight device.
    conn.execute('''CREATE TABLE IF NOT EXISTS flow_exporters(
        exporter_ip TEXT PRIMARY KEY,
        protocol TEXT NOT NULL,
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        record_count INTEGER NOT NULL DEFAULT 0
    )''')
    # 신규 기능(2026-10-16, "NetFlow/sFlow의 파싱 오류를 명확히 표시"):
    # 이전엔 flow_listener.py가 파싱 실패를 app_logger로만 남기고(ValueError
    # -> warning, 그 외 -> exception) 어디에도 집계/노출을 안 해서, 어떤
    # 장비가 패킷을 잘못 보내고 있는지 알려면 로그 파일을 직접 열어야
    # 했음. flow_exporters와 같은 PRIMARY KEY(exporter_ip)가 아니라
    # (exporter_ip, protocol)인 이유: 한 장비가 netflow/sflow 둘 다로
    # 보내면서 한쪽만 깨질 수도 있어서, protocol별로 따로 집계해야 함.
    conn.execute('''CREATE TABLE IF NOT EXISTS flow_parse_errors(
        exporter_ip TEXT NOT NULL,
        protocol TEXT NOT NULL,
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        error_count INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        PRIMARY KEY (exporter_ip, protocol)
    )''')
    # 2-6: network discovery scan history -- a scan's results used to only
    # ever live in the HTTP response and vanish the moment it was read. This
    # persists what was scanned, when, by whom, and what was found (one row
    # per scan + one row per live host in that scan), so "탐지 이력" is an
    # actual log, not just whatever's still on screen from the last scan.
    conn.execute('''CREATE TABLE IF NOT EXISTS discovery_scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        range_text TEXT NOT NULL,
        requested_by TEXT,
        started_at INTEGER NOT NULL,
        finished_at INTEGER NOT NULL,
        host_count INTEGER NOT NULL,
        found_count INTEGER NOT NULL
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS discovery_scan_results(
        scan_id INTEGER NOT NULL,
        ip TEXT NOT NULL,
        hostname TEXT,
        latency_ms REAL,
        guessed_type TEXT,
        already_registered INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (scan_id, ip)
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_discovery_scans_started ON discovery_scans(started_at)')
    # 2-1: a managed catalog of group names, separate from the free-text
    # `fields.group` string every device already carries (unchanged --
    # devices still just reference a group BY NAME, not a foreign key, to
    # avoid a bigger migration). This table is what makes "그룹" an actual
    # thing you create/rename/delete instead of just whatever string
    # someone typed into a device's 그룹 field -- see rename_device_group()
    # for how a rename propagates to every member device.
    conn.execute('''CREATE TABLE IF NOT EXISTS device_groups(
        name TEXT PRIMARY KEY,
        description TEXT,
        created_at INTEGER NOT NULL
    )''')
    # 2-2: every threshold change, at any of the 3 scopes (global/group/
    # device) -- "임계치 변경 이력을 저장한다". scope_id is NULL for global,
    # the group name for a group, or the device id for a device.
    conn.execute('''CREATE TABLE IF NOT EXISTS threshold_history(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope TEXT NOT NULL,
        scope_id TEXT,
        changed_by TEXT,
        changed_at INTEGER NOT NULL,
        old_value TEXT,
        new_value TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_threshold_history_scope ON threshold_history(scope, scope_id, changed_at)')
    # 2-3: schedule definitions ("일회성" -- start_at/end_at a single absolute
    # ms range, or "weekly" -- weekday 0=Mon..6=Sun + 'HH:MM' start/end time
    # recomputed every occurrence). scope_id is a device id or a group name
    # depending on scope, resolved to member devices at evaluation time the
    # same way device_groups membership is resolved everywhere else in this
    # app (by fields.group, not a stored roster).
    conn.execute('''CREATE TABLE IF NOT EXISTS maintenance_windows(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scope TEXT NOT NULL,
        scope_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        start_at INTEGER,
        end_at INTEGER,
        weekday INTEGER,
        start_time TEXT,
        end_time TEXT,
        reason TEXT,
        enabled INTEGER DEFAULT 1,
        created_by TEXT,
        created_at INTEGER NOT NULL
    )''')
    # 점검 이력: every time a device actually entered/left maintenance,
    # whether from a window (window_id set) or the manual drawer toggle
    # (window_id NULL) -- "점검 이력 기록". Separate from the incidents table,
    # which (since the 2-3 fix) keeps recording real failures throughout.
    conn.execute('''CREATE TABLE IF NOT EXISTS maintenance_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT NOT NULL,
        window_id INTEGER,
        reason TEXT,
        started_at INTEGER NOT NULL,
        ended_at INTEGER,
        started_by TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_maintenance_log_device ON maintenance_log(device_id, started_at)')
    # 소프트웨어 라이선스 자산관리: name은 agent가 수집한 installedPrograms[].name
    # 과 대소문자 무시 부분 일치로 매칭하는 검색 키워드다(예: "Microsoft
    # Office"로 등록하면 "Microsoft Office Professional Plus 2021"이 설치된
    # 장비도 매칭됨) -- 실시간 사용 현황은 저장하지 않고 조회 시점에
    # collector.state.LIVE를 스캔해서 매번 계산한다(installedPrograms 자체도
    # DB에 영속화되지 않는 live-only 데이터라 그와 동일한 성격을 맞춘 것).
    conn.execute('''CREATE TABLE IF NOT EXISTS software_licenses(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        quantity INTEGER NOT NULL,
        vendor TEXT,
        expires_at INTEGER,
        note TEXT,
        created_by TEXT,
        created_at INTEGER NOT NULL
    )''')
    # 네트워크 장비 설정(config) 자동 백업: 사용자 요청("등록 된 장비들
    # 일정 기간을 지정해서 config를 자동으로 받을 수 있게 할수 있어?")으로
    # 추가. changed=0(이전 백업과 내용이 같음, 또는 접속/조회 자체가
    # 실패)인 행은 매 주기마다 쌓이면 안정적인 장비 기준 거의 전부
    # 쓸모없는 중복이 되므로, save_config_backup()이 기기당 가장 최근
    # changed=0 행 하나만 남기고(새로 쓰기 전에 지움) 교체한다 -- 그래서
    # 이 테이블에는 실제 "변경"이 일어난 모든 행(changed=1, content 포함)과
    # 기기당 최대 1개의 최신 "변경 없음/확인 실패" 행만 쌓인다. content는
    # changed=0일 때 굳이 중복 저장하지 않고 NULL로 둔다.
    # 변경(2026-11-16, 사용자 "1시간마다 자동 백업인데 백업이 되질 않았어"):
    # 실제로는 매시간 돌고 있었는데 "변경 없음" 행이 하나만 남아 화면상 백업이
    # 안 된 것처럼 보였다 -- 이제 기기당 최근 CONFIG_BACKUP_CHECK_HISTORY개
    # (content 없는 가벼운 행)를 남겨 매 확인 기록이 목록에 보이게 한다.
    conn.execute('''CREATE TABLE IF NOT EXISTS device_config_backups(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT NOT NULL,
        captured_at INTEGER NOT NULL,
        success INTEGER NOT NULL,
        changed INTEGER NOT NULL DEFAULT 0,
        content TEXT,
        content_hash TEXT,
        error TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_device_config_backups_device ON device_config_backups(device_id, captured_at)')
    # 2-5: 알림 에스컬레이션. escalation_tiers is the configured contact chain
    # (1차/2차/3차...); escalation_state tracks, per OPEN incident, how far
    # through that chain it's gotten so a repeat scheduler tick never
    # re-notifies a tier that already got this exact incident ("동일 장애의
    # 반복 에스컬레이션 방지") and never notifies past the end of the list.
    # escalation_log is purely for visibility ("확인 여부 기록"-adjacent --
    # distinct from the incident's own acknowledged_by/acknowledged_at,
    # which is the real "담당자가 실제로 확인했다" signal this ticket cares
    # about; a logged notify here only proves an email was *sent*).
    conn.execute('''CREATE TABLE IF NOT EXISTS escalation_tiers(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tier_order INTEGER NOT NULL,
        name TEXT NOT NULL,
        email TEXT NOT NULL,
        timeout_minutes INTEGER NOT NULL,
        enabled INTEGER DEFAULT 1,
        created_at INTEGER NOT NULL
    )''')
    # 버그 수정(2026-10-17, "에스컬레이션 중복 발송 및 담당자 변경 상황을
    # 검증한다"): current_tier는 원래 "지금까지 몇 명 알렸는지"라는 순번
    # 카운트였는데, escalation.py의 tick()이 그 카운트를 매번 새로 읽어온
    # enabled 티어 목록에 "위치로"(tiers[count-1]) 대입해서 다음 담당자를
    # 찾았다. 그래서 알린 뒤에 중간 티어가 꺼졌다가(비활성화) 다시
    # 켜지면(재활성화, 담당자 교체/복귀의 흔한 형태) 카운트와 실제 목록의
    # 위치가 어긋나서 -- 이미 알린 티어를 또 알리거나(중복 발송), 아직
    # 못 알린 티어를 건너뛸 수 있었음(실제로 이 틀로 재현 확인). 그래서
    # 이제 current_tier는 순번이 아니라 "실제로 마지막으로 알린 티어의
    # tier_order 값"(0=아직 아무도 안 알림)을 저장한다 -- tier_order는
    # 생성 시 한 번 고정되고 활성/비활성 여부와 무관하게 안 바뀌므로, 중간
    # 티어가 몇 번을 꺼졌다 켜져도 "tier_order가 이 값보다 큰 것 중 가장
    # 작은 것"으로 다음 대상을 고르면 항상 정확하다.
    conn.execute('''CREATE TABLE IF NOT EXISTS escalation_state(
        incident_id INTEGER PRIMARY KEY,
        current_tier INTEGER NOT NULL DEFAULT 0,
        last_notified_at INTEGER,
        completed INTEGER DEFAULT 0
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS escalation_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL,
        tier_order INTEGER NOT NULL,
        contact_name TEXT,
        email TEXT,
        notified_at INTEGER NOT NULL,
        ok INTEGER NOT NULL,
        error TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_escalation_log_incident ON escalation_log(incident_id, notified_at)')
    # Kakao Method B (비즈니스 알림톡) -- unlike Method A's "나에게 보내기"
    # (one OAuth-connected account, no recipient concept), AlimTalk sends to
    # other people, so it needs its own recipient list -- same shape as
    # escalation_tiers (name + contact + enabled) but keyed on a phone
    # number instead of an email, and with no ordering/timeout concept.
    conn.execute('''CREATE TABLE IF NOT EXISTS kakao_biz_recipients(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        phone TEXT NOT NULL,
        enabled INTEGER DEFAULT 1,
        created_at INTEGER NOT NULL
    )''')
    # 5-1: recovery codes, one-way hashed exactly like hash_token() below --
    # see generate_recovery_codes()'s docstring.
    conn.execute('''CREATE TABLE IF NOT EXISTS totp_recovery_codes(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        code_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        used_at INTEGER
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_totp_recovery_user ON totp_recovery_codes(user_id)')
    # 5-2: per-user API tokens. token_hash is the only form of the token
    # ever stored (hash_token(), same pattern as devices.token_hash) -- the
    # plaintext is generated, returned once in the create response, and
    # never persisted or logged anywhere. `scope` is a role name
    # (VIEWER/OPERATOR) compared via the same ROLE_RANK table require_role()
    # already uses for sessions, so a token is rank-checked identically to
    # a session without needing a parallel permission system.
    conn.execute('''CREATE TABLE IF NOT EXISTS api_tokens(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        scope TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER,
        last_used_at INTEGER,
        revoked_at INTEGER
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id)')
    # Lightweight call log, deliberately separate from audit_log -- a busy
    # API integration could call this far more often than any human-driven
    # audit event, and api_run_retention() below caps it the same way
    # metrics_raw gets rolled up/purged rather than kept forever.
    conn.execute('''CREATE TABLE IF NOT EXISTS api_token_usage(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token_id INTEGER NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status_code INTEGER,
        ts INTEGER NOT NULL,
        source_ip TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_api_token_usage_token ON api_token_usage(token_id, ts)')
    # 3-3: 정기 보고서 자동 발송. recipients is a JSON list of email
    # addresses (a schedule can have more than one, unlike the single
    # alert_to of the incident-alert SMTP path) -- device_id/group_name
    # mirror reports.py's own filter params, NULL meaning "전체 장비" same
    # as there.
    conn.execute('''CREATE TABLE IF NOT EXISTS report_schedules(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        frequency TEXT NOT NULL,
        report_type TEXT NOT NULL,
        format TEXT NOT NULL,
        device_id TEXT,
        group_name TEXT,
        recipients TEXT NOT NULL,
        enabled INTEGER DEFAULT 1,
        created_at INTEGER NOT NULL,
        created_by TEXT,
        last_run_at INTEGER,
        last_run_status TEXT
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS report_delivery_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        schedule_id INTEGER NOT NULL,
        run_at INTEGER NOT NULL,
        status TEXT NOT NULL,
        error TEXT,
        attempts INTEGER NOT NULL
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_report_delivery_schedule ON report_delivery_log(schedule_id, run_at)')
    # 1-2: 장애 알림 이메일 발송 이력 -- 성공/실패 둘 다 매 시도마다 기록한다
    # (report_delivery_log와 동일한 구조/목적, 대상이 정기 보고서가 아니라
    # 개별 장애 알림이라는 점만 다르다). "알림 성공·실패 로그 저장" 요구사항의
    # 저장소.
    conn.execute('''CREATE TABLE IF NOT EXISTS email_alert_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        severity TEXT NOT NULL,
        source TEXT NOT NULL,
        message TEXT NOT NULL,
        recipient TEXT NOT NULL,
        status TEXT NOT NULL,
        error TEXT,
        attempts INTEGER NOT NULL
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_email_alert_log_ts ON email_alert_log(ts)')
    # 알림 재시도 큐 (버그 수정, 2026-10-16): 예전엔 email만 같은 스레드
    # 안에서 즉시 3연속 재시도했고(지연 없음), slack/kakao/kakao_biz는 1회
    # 실패하면 그 알림이 그 순간 영구히 drop됐다 -- 전부 daemon 스레드로
    # fire-and-forget이라 서버가 재시작되면 재시도 중이던 것도 흔적 없이
    # 사라졌다. 이 테이블이 바로 그 "재시작에도 살아남는 큐": 최초 1회
    # 시도는 여전히 즉시(지연 없이) 하지만, 실패하면 모든 채널이 동일하게
    # 여기 큐에 들어가고 collector/alert_retry.py의 tick()이 지연(백오프)을
    # 두고 재시도한다. destination은 채널마다 모양이 달라서(문자열 1개 vs
    # kakao의 전체 config dict) JSON으로 직렬화해서 저장.
    conn.execute('''CREATE TABLE IF NOT EXISTS pending_alert_retries(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at INTEGER NOT NULL,
        channel TEXT NOT NULL,
        severity TEXT NOT NULL,
        source TEXT NOT NULL,
        message TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at INTEGER NOT NULL,
        last_error TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_pending_alert_retries_due ON pending_alert_retries(next_attempt_at)')
    # MAC/VLAN 수집 (신규 기능, 2026-10-16) -- device_links와 같은 "매번
    # 전체 교체" 패턴: 스위치의 실제 MAC 테이블 자체가 계속 바뀌므로, 이번
    # walk에서 안 보인 MAC은 그 장비 자리에서 그냥 지운다(별도 aging 로직
    # 불필요 -- 스위치 자신이 이미 MAC을 내려놓으면 다음 walk에 그 MAC이
    # 안 잡힐 뿐).
    conn.execute('''CREATE TABLE IF NOT EXISTS mac_table(
        device_id TEXT NOT NULL,
        mac TEXT NOT NULL,
        if_index TEXT,
        if_name TEXT,
        vlan_id INTEGER,
        last_seen INTEGER NOT NULL,
        PRIMARY KEY (device_id, mac)
    )''')
    # MAC으로 "어느 스위치 어느 포트"를 찾는 PC 찾기(2026-12-10)용 -- 장비별
    # 조회만 있던 테이블이라 MAC 기준 인덱스가 없었음.
    conn.execute('CREATE INDEX IF NOT EXISTS idx_mac_table_mac ON mac_table(mac)')
    # 네트워크 접근 통제 (제로 트러스트 C/D, 2026-12-18): 스위치 MAC 표에 한 번이라도 보인
    # 기기 목록과 허용 여부. status: new(미등록, 확인 필요) / approved(허용) / quarantined(격리 중).
    # 위치(device_id/if_index...)는 그 MAC을 학습한 포트 중 MAC 수가 가장 적은(=PC가 직접
    # 꽂힌 쪽일 가능성이 큰) 포트로 갱신한다.
    # 악성 IP 대조(collector/threat_ip.py, 2026-12-30): 목록은 한 줄에 하나씩 이어 붙여 저장하고, 찾은 통신은
    # (내부 IP, 악성 IP)마다 한 행만 둔다. last_sent = 우리 쪽에서 보낸 마지막 시각(들어오기만 했으면 NULL).
    # PC 위험 감시(collector/pc_watch.py, 2026-12-31): 같은 일은 (PC, key)마다 한 줄
    conn.execute('''CREATE TABLE IF NOT EXISTS pc_watch(
        pc_id TEXT NOT NULL, key TEXT NOT NULL, kind TEXT NOT NULL, level TEXT NOT NULL, title TEXT NOT NULL, detail TEXT,
        count INTEGER NOT NULL DEFAULT 1, first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, ack_at INTEGER, ack_by TEXT,
        PRIMARY KEY (pc_id, key))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS threat_lists(
        source TEXT PRIMARY KEY, fetched_at INTEGER NOT NULL, count INTEGER NOT NULL, nets TEXT NOT NULL, note TEXT)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS threat_hits(
        local_ip TEXT NOT NULL, remote_ip TEXT NOT NULL, source TEXT NOT NULL, via TEXT, detail TEXT, bytes INTEGER NOT NULL DEFAULT 0,
        first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, last_sent INTEGER, PRIMARY KEY (local_ip, remote_ip))''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_threat_hits_seen ON threat_hits(last_seen)')
    conn.execute('''CREATE TABLE IF NOT EXISTS nac_devices(
        mac TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        first_seen INTEGER,
        last_seen INTEGER,
        device_id TEXT,
        if_index TEXT,
        if_name TEXT,
        vlan_id INTEGER,
        port_mac_count INTEGER,
        note TEXT,
        decided_by TEXT,
        decided_at INTEGER
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS quarantine(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mac TEXT NOT NULL,
        label TEXT,
        device_id TEXT NOT NULL,
        if_index TEXT,
        if_name TEXT NOT NULL,
        reason TEXT,
        status TEXT NOT NULL,
        created_by TEXT,
        created_at INTEGER,
        released_by TEXT,
        released_at INTEGER
    )''')
    # 임시 권한 (collector/access.py, 2026-12-20) -- 요청한 로그인(sid)에만 적용된다
    conn.execute('''CREATE TABLE IF NOT EXISTS elevations(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        sid TEXT NOT NULL,
        from_role TEXT NOT NULL,
        to_role TEXT NOT NULL,
        minutes INTEGER NOT NULL,
        reason TEXT NOT NULL,
        ip TEXT,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        decided_by TEXT,
        decided_at INTEGER,
        expires_at INTEGER,
        ended_by TEXT,
        ended_at INTEGER
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_elevations_sid ON elevations(sid, status)')
    # 위험 PC 격리 제안 (collector/quarantine_proposals.py, 2026-12-20)
    conn.execute('''CREATE TABLE IF NOT EXISTS quarantine_proposals(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pc_id TEXT NOT NULL,
        mac TEXT,
        label TEXT,
        keys TEXT NOT NULL,
        reasons TEXT NOT NULL,
        status TEXT NOT NULL,
        since INTEGER NOT NULL,
        created_at INTEGER,
        plan TEXT,
        plan_error TEXT,
        plan_at INTEGER,
        decided_by TEXT,
        decided_at INTEGER,
        snooze_until INTEGER,
        quarantine_id INTEGER
    )''')
    # ARP(IP <-> MAC) -- 사용자 요청("일반 사용자 PC가 네트워크가 느려지고 안
    # 되는 원인을 찾을 수 있게", 1단계): 스위치 MAC 테이블은 MAC만 알아서, 사용자가
    # 아는 PC의 IP로 찾으려면 L3 장비(게이트웨이/코어)의 ARP가 필요하다. MAC
    # 테이블과 같은 "매번 전체 교체" 패턴, 같은 느린 주기(LLDP_INTERVAL_SEC)로 수집.
    conn.execute('''CREATE TABLE IF NOT EXISTS arp_table(
        device_id TEXT NOT NULL,
        ip TEXT NOT NULL,
        mac TEXT NOT NULL,
        if_index TEXT,
        if_name TEXT,
        last_seen INTEGER NOT NULL,
        PRIMARY KEY (device_id, ip)
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_arp_table_mac ON arp_table(mac)')
    # 토플로지 1단계(2026-12-21): 스위치가 스스로 알려준 자기 MAC(LLDP chassis ID)과
    # 장비 이름(sysName). LLDP 이웃 이름이 등록 이름과 달라도 찾을 수 있게 하고,
    # 다른 스위치 MAC 표에 이 장비의 MAC이 보이는 포트로 연결을 추정하는 데 쓴다
    # (collector/topology.py). LLDP를 걷는 5분 주기에 갱신.
    conn.execute('''CREATE TABLE IF NOT EXISTS device_identity(
        device_id TEXT PRIMARY KEY,
        chassis_mac TEXT,
        sys_name TEXT,
        updated_at INTEGER NOT NULL
    )''')
    # 2026-12-27: LLDP를 안 켠 장비도 자기 MAC을 알 수 있게 표준 SNMP(BRIDGE-MIB 브리지 MAC +
    # IF-MIB 포트·VLAN 인터페이스 MAC)로 읽은 목록(쉼표로 구분). 이게 없으면 LLDP가 꺼진 현장에서는
    # 스위치끼리 연결을 MAC 표로도 못 찾아 포트맵 연결 포트가 보라색이 안 됐다.
    if 'own_macs' not in {r['name'] for r in conn.execute('PRAGMA table_info(device_identity)').fetchall()}:
        conn.execute('ALTER TABLE device_identity ADD COLUMN own_macs TEXT')
    # 토플로지 도면(2026-12-21): 층·건물 도면 그림을 올리고 그 위에 장비를 놓는다.
    # positions = {장비 id: {x, y}} (그림 픽셀 좌표). 그림은 DB에 둬서 백업에 같이 들어간다.
    conn.execute('''CREATE TABLE IF NOT EXISTS topo_plans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        grp TEXT,
        mime TEXT NOT NULL,
        image BLOB NOT NULL,
        width INTEGER NOT NULL,
        height INTEGER NOT NULL,
        positions TEXT NOT NULL DEFAULT '{}',
        image_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    )''')
    # PC 에이전트 (PC 찾기 2단계, 2026-12-10) -- 사용자 PC 상태(CPU/메모리/디스크/
    # 무선/게이트웨이·DNS·인터넷 응답)를 PC 찾기 판정에 합친다. 500대 규모라
    # 서버/DB 장비 표(devices)와 분리: 등록은 PC가 설치 시 공용 등록 키로 스스로
    # 하고(enroll), 1분마다 요약 보고는 메모리에만 두고 5분마다 한 줄씩 기록.
    conn.execute('''CREATE TABLE IF NOT EXISTS pc_agents(
        id TEXT PRIMARY KEY,
        machine_id TEXT,
        hostname TEXT,
        mac TEXT,
        ip TEXT,
        os TEXT,
        username TEXT,
        agent_version TEXT,
        token_hash TEXT UNIQUE,
        enrolled_at INTEGER,
        last_seen INTEGER,
        last_report TEXT,
        last_check TEXT,
        last_check_at INTEGER
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_pc_agents_ip ON pc_agents(ip)')
    # PC 그룹(부서·위치, 2026-12-18 -- 500대 규모 운영): IP 대역/PC 이름 패턴으로 자동 배정하고,
    # 필요하면 PC별로 직접 지정(pc_agents.group_id: NULL=자동, 0=직접 "그룹 없음", >0=직접 지정).
    # 그룹마다 알림 받을 이메일을 따로 둘 수 있다(전체 알림 채널은 그대로 + 그룹 담당자에게 추가).
    conn.execute('''CREATE TABLE IF NOT EXISTS pc_groups(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        cidrs TEXT NOT NULL DEFAULT '',
        host_patterns TEXT NOT NULL DEFAULT '',
        alert_emails TEXT NOT NULL DEFAULT '',
        alert_min_severity TEXT NOT NULL DEFAULT 'warn',
        note TEXT NOT NULL DEFAULT '',
        sort INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER,
        tray INTEGER DEFAULT NULL
    )''')
    # 에이전트별 마지막으로 받아들인 보고 시각 (collector/report_clock.py) -- key는
    # 'dev:<장비 id>' / 'pc:<PC id>'. 시계가 틀린 PC의 보고를 재전송과 구분하는 기준.
    conn.execute('''CREATE TABLE IF NOT EXISTS agent_report_clock(
        key TEXT PRIMARY KEY,
        last_ts INTEGER,
        skew_ms INTEGER,
        at INTEGER
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_pc_agents_mac ON pc_agents(mac)')
    conn.execute('''CREATE TABLE IF NOT EXISTS pc_history(
        pc_id TEXT NOT NULL,
        ts INTEGER NOT NULL,
        cpu_avg REAL, cpu_max REAL, mem_pct REAL, disk_busy REAL,
        gw_ms REAL, gw_loss REAL, srv_ms REAL, inet_ms REAL, wifi_signal REAL,
        PRIMARY KEY (pc_id, ts)
    )''')
    conn.execute('''CREATE TABLE IF NOT EXISTS pc_events(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pc_id TEXT NOT NULL,
        ts INTEGER NOT NULL,
        type TEXT NOT NULL,
        summary TEXT,
        detail TEXT
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_pc_events_pc_ts ON pc_events(pc_id, ts)')
    # PC 보안 상태 점검 (제로 트러스트, 2026-12-18; collector/pc_security.py) -- PC마다
    # 마지막으로 받은 보안 상태(posture JSON)와 그때의 판정. PC당 한 행.
    conn.execute('''CREATE TABLE IF NOT EXISTS pc_security(
        pc_id TEXT PRIMARY KEY,
        ts INTEGER NOT NULL,
        posture TEXT,
        status TEXT,
        score INTEGER,
        findings TEXT
    )''')
    # PC 찾기 3단계(2026-12-10, "지나간 문제 추적"): 스위치 물리 포트의 5분 단위
    # 상태 -- "아까 3시에 느렸다"를 그 시각의 연결 포트/상위 연결 상태로 확인한다.
    # 스위치 10대 x 50포트 x 하루 288번 = 하루 약 14만 행, 3일 보관.
    conn.execute('''CREATE TABLE IF NOT EXISTS port_history(
        device_id TEXT NOT NULL,
        if_index TEXT NOT NULL,
        ts INTEGER NOT NULL,
        status TEXT, admin_status TEXT, speed_mbps REAL,
        in_mbps REAL, out_mbps REAL, util_in REAL, util_out REAL, err_recent INTEGER,
        PRIMARY KEY (device_id, if_index, ts)
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_port_history_ts ON port_history(ts)')
    # 3-4: 외부 공개 상태 페이지. `label`/`description` are the ONLY text an
    # admin writes for public consumption -- device_id is resolved
    # server-side to compute live status, but is NEVER itself serialized
    # into a public API response (see collector/public_status.py's module
    # docstring for the full "공개 정보와 내부 정보 분리" policy). Nothing
    # is public by default -- `enabled` starts at 0, an admin must
    # deliberately opt each service in.
    conn.execute('''CREATE TABLE IF NOT EXISTS public_services(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        label TEXT NOT NULL,
        device_id TEXT NOT NULL,
        description TEXT,
        enabled INTEGER DEFAULT 0,
        display_order INTEGER NOT NULL,
        created_at INTEGER NOT NULL
    )''')
    # 장애 공지/복구 공지: deliberately a SEPARATE, operator-authored channel
    # from the internal incidents table -- an internal incident message can
    # contain details (SNMP error text, IP-adjacent hints, device internals)
    # that must never reach the public page, so nothing here is ever
    # auto-generated from storage.add_incident()'s own rows. service_id
    # NULL means a site-wide announcement (not tied to one service).
    conn.execute('''CREATE TABLE IF NOT EXISTS public_announcements(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        service_id INTEGER,
        title TEXT NOT NULL,
        body TEXT,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        created_by TEXT,
        resolved_at INTEGER
    )''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_public_announcements_created ON public_announcements(created_at)')
    conn.commit()
    conn.close()
    migrate_db()
    migrate_snmp_credentials()
    migrate_credential_encryption()
    migrate_token_hashes()


def migrate_db():
    """Additive-only migration: adds Phase 1/2 columns if missing. Never drops
    or renames anything, so existing rows (real registered devices, real
    incident history) survive."""
    conn = get_db()
    existing_devices = {r['name'] for r in conn.execute('PRAGMA table_info(devices)').fetchall()}
    for col_name, col_def in _NEW_DEVICE_COLUMNS:
        if col_name not in existing_devices:
            conn.execute(f'ALTER TABLE devices ADD COLUMN {col_name} {col_def}')
    existing_incidents = {r['name'] for r in conn.execute('PRAGMA table_info(incidents)').fetchall()}
    for col_name, col_def in _NEW_INCIDENT_COLUMNS:
        if col_name not in existing_incidents:
            conn.execute(f'ALTER TABLE incidents ADD COLUMN {col_name} {col_def}')
    existing_users = {r['name'] for r in conn.execute('PRAGMA table_info(users)').fetchall()}
    for col_name, col_def in _NEW_USER_COLUMNS:
        if col_name not in existing_users:
            conn.execute(f'ALTER TABLE users ADD COLUMN {col_name} {col_def}')
    # 2-2: per-group default thresholds, additive onto the 2-1 device_groups
    # table the same way as everywhere else in this function.
    existing_groups = {r['name'] for r in conn.execute('PRAGMA table_info(device_groups)').fetchall()}
    for col_name, col_def in _NEW_GROUP_COLUMNS:
        if col_name not in existing_groups:
            conn.execute(f'ALTER TABLE device_groups ADD COLUMN {col_name} {col_def}')
    # device_links' PRIMARY KEY grew a 4th column (local_port) -- see the
    # CREATE TABLE's own comment above for why. SQLite can't ALTER a PK in
    # place (the one real exception to this function's "additive-only, never
    # drop/rename" rule above), so an existing install's old-shape table is
    # rebuilt: rename it aside, create the new shape, copy every row across
    # (local_port='' for all of them, since the old schema never had one),
    # drop the renamed-aside copy. No data is lost -- every existing link
    # still exists after this, just now addressable by local_port too.
    existing_links = {r['name'] for r in conn.execute('PRAGMA table_info(device_links)').fetchall()}
    if existing_links and 'local_port' not in existing_links:
        conn.execute('ALTER TABLE device_links RENAME TO device_links_old')
        conn.execute('''CREATE TABLE device_links(
            from_device_id TEXT NOT NULL,
            to_device_id TEXT NOT NULL,
            link_type TEXT NOT NULL,
            local_port TEXT NOT NULL DEFAULT '',
            remote_port TEXT,
            discovered_at INTEGER NOT NULL,
            PRIMARY KEY (from_device_id, to_device_id, link_type, local_port)
        )''')
        conn.execute(
            "INSERT INTO device_links(from_device_id,to_device_id,link_type,local_port,remote_port,discovered_at) "
            "SELECT from_device_id,to_device_id,link_type,'',remote_port,discovered_at FROM device_links_old")
        conn.execute('DROP TABLE device_links_old')
    # 사용자 요청(2026-11-08, "접속 이력에 상세 메뉴에 IP가 표시는데는,
    # 메뉴에 IP라고 따로 만들어서 표시 해줘"): 지금까지는 syslog로 받은
    # 접속자 IP가 details 텍스트 안에만 녹아 있어서 별도 컬럼으로 뽑을 수
    # 없었다 -- 위 CREATE TABLE은 신규 설치에만 적용되므로 이미 돌고 있는
    # 운영 DB에는 ALTER TABLE로 추가.
    existing_access_log = {r['name'] for r in conn.execute('PRAGMA table_info(device_access_log)').fetchall()}
    if 'source_ip' not in existing_access_log:
        conn.execute('ALTER TABLE device_access_log ADD COLUMN source_ip TEXT')
    existing_pc_agents = {r['name'] for r in conn.execute('PRAGMA table_info(pc_agents)').fetchall()}
    if existing_pc_agents and 'group_id' not in existing_pc_agents:
        conn.execute('ALTER TABLE pc_agents ADD COLUMN group_id INTEGER DEFAULT NULL')
    # PC 상태 아이콘 그룹별 표시 (NULL=기본 설정 따름, 1=켬, 0=끔)
    existing_pc_groups = {r['name'] for r in conn.execute('PRAGMA table_info(pc_groups)').fetchall()}
    if existing_pc_groups and 'tray' not in existing_pc_groups:
        conn.execute('ALTER TABLE pc_groups ADD COLUMN tray INTEGER DEFAULT NULL')
    # 감사 로그 위·변조 감지(2026-12-20): 행마다 이어지는 검증값 -- audit_chain.py 설명 참고
    audit_chain.init(conn)
    # 에이전트별 마지막 통신 방식(암호화 여부) -- collector/agent_tls.py
    conn.execute('''CREATE TABLE IF NOT EXISTS agent_transport(
        key TEXT PRIMARY KEY,
        secure INTEGER NOT NULL,
        version TEXT,
        error TEXT,
        ts INTEGER NOT NULL
    )''')
    conn.commit()
    conn.close()


def load_devices():
    conn = get_db()
    rows = conn.execute('SELECT * FROM devices ORDER BY created_at ASC').fetchall()
    conn.close()
    return [dict(r, fields=json.loads(r['fields'])) for r in rows]


def load_device(device_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM devices WHERE id=?', (device_id,)).fetchone()
    conn.close()
    return dict(row, fields=json.loads(row['fields'])) if row else None


# ------------------------------------------------------------- 2-1 groups --
def load_device_groups():
    conn = get_db()
    rows = conn.execute('SELECT name,description,created_at,thresholds FROM device_groups ORDER BY name').fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d['thresholds'] = json.loads(d['thresholds']) if d['thresholds'] else None
        out.append(d)
    return out


def get_device_group(name):
    conn = get_db()
    row = conn.execute('SELECT name,description,created_at,thresholds FROM device_groups WHERE name=?', (name,)).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d['thresholds'] = json.loads(d['thresholds']) if d['thresholds'] else None
    return d


def set_device_group_thresholds(name, thresholds):
    """thresholds: a dict (validated by the caller) or None to clear the
    group's override and fall back to the global default again."""
    conn = get_db()
    conn.execute('UPDATE device_groups SET thresholds=? WHERE name=?',
                 (json.dumps(thresholds) if thresholds else None, name))
    conn.commit()
    conn.close()


def record_threshold_change(scope, scope_id, changed_by, old_value, new_value):
    """old_value/new_value: dicts (or None) -- stored as JSON text so the
    history reads back as exactly what was in effect before/after, not just
    "something changed"."""
    conn = get_db()
    conn.execute(
        'INSERT INTO threshold_history(scope,scope_id,changed_by,changed_at,old_value,new_value) VALUES (?,?,?,?,?,?)',
        (scope, scope_id, changed_by, int(time.time() * 1000),
         json.dumps(old_value) if old_value else None, json.dumps(new_value) if new_value else None))
    conn.commit()
    conn.close()


def load_threshold_history(scope=None, scope_id=None, limit=50):
    conn = get_db()
    q = 'SELECT * FROM threshold_history'
    conds, params = [], []
    if scope:
        conds.append('scope=?'); params.append(scope)
    if scope_id is not None:
        conds.append('scope_id=?'); params.append(scope_id)
    if conds:
        q += ' WHERE ' + ' AND '.join(conds)
    q += ' ORDER BY changed_at DESC LIMIT ?'
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d['old_value'] = json.loads(d['old_value']) if d['old_value'] else None
        d['new_value'] = json.loads(d['new_value']) if d['new_value'] else None
        out.append(d)
    return out


def create_device_group(name, description):
    conn = get_db()
    if conn.execute('SELECT 1 FROM device_groups WHERE name=?', (name,)).fetchone():
        conn.close()
        raise ValueError('이미 같은 이름의 그룹이 있습니다')
    conn.execute('INSERT INTO device_groups(name,description,created_at) VALUES (?,?,?)',
                 (name, description, int(time.time() * 1000)))
    conn.commit()
    conn.close()


def update_device_group_description(name, description):
    conn = get_db()
    conn.execute('UPDATE device_groups SET description=? WHERE name=?', (description, name))
    conn.commit()
    conn.close()


def rename_device_group(old_name, new_name):
    """Renames the catalog row (if one exists -- an ad-hoc group inferred
    purely from devices' own fields.group strings, never formally created,
    has none) and rewrites fields.group on every device that currently
    references old_name, since that reference is by name, not id. Returns
    the number of devices updated."""
    conn = get_db()
    if conn.execute('SELECT 1 FROM device_groups WHERE name=?', (new_name,)).fetchone():
        conn.close()
        raise ValueError('이미 같은 이름의 그룹이 있습니다')
    if conn.execute('SELECT 1 FROM device_groups WHERE name=?', (old_name,)).fetchone():
        conn.execute('UPDATE device_groups SET name=? WHERE name=?', (new_name, old_name))
    rows = conn.execute('SELECT id, fields FROM devices').fetchall()
    updated = 0
    for r in rows:
        fields = json.loads(r['fields'])
        if fields.get('group') == old_name:
            fields['group'] = new_name
            conn.execute('UPDATE devices SET fields=? WHERE id=?', (json.dumps(fields), r['id']))
            updated += 1
    conn.commit()
    conn.close()
    return updated


def count_devices_in_group(name):
    conn = get_db()
    rows = conn.execute('SELECT fields FROM devices').fetchall()
    conn.close()
    return sum(1 for r in rows if json.loads(r['fields']).get('group') == name)


def devices_in_group(name):
    """Full device rows (not just a count) for every device currently
    carrying fields.group == name -- same dynamic-membership resolution
    every other group feature in this app uses (collector/maintenance.py's
    resolve_target_device_ids, the group-threshold lookup, etc.), pulled out
    here so 3-1's SLA reports don't need to re-implement the same filter."""
    return [d for d in load_devices() if (d.get('fields') or {}).get('group') == name]


def delete_device_group(name):
    conn = get_db()
    conn.execute('DELETE FROM device_groups WHERE name=?', (name,))
    conn.commit()
    conn.close()


def update_failure_state(device_id, consecutive_failures, last_failure_reason, last_success_at,
                          last_collected_at, last_failure_at):
    """Called once per collection attempt (win or lose) by every sampler
    (ping/snmp/agent/local) and by the scheduler's own except-block on an
    unexpected collector error. last_collected_at is always "now"; the
    other four fields are the caller's already-computed win/lose state for
    this attempt (last_success_at/last_failure_at are each left as their
    previous value on the *other* outcome -- callers pass the row's current
    value through unchanged rather than this function guessing)."""
    conn = get_db()
    conn.execute(
        'UPDATE devices SET consecutive_failures=?, last_failure_reason=?, last_success_at=?, '
        'last_collected_at=?, last_failure_at=? WHERE id=?',
        (consecutive_failures, last_failure_reason, last_success_at, last_collected_at, last_failure_at, device_id))
    conn.commit()
    conn.close()


def update_agent_info(device_id, version, os_info, started_at, reported_ip, last_error):
    """Persists what an agent-mode device's own process last told us about
    itself (called from agent_collector.record_report on every incoming
    report) -- separate from update_failure_state's reachability bookkeeping
    above, since these describe the agent *process*, not the poll outcome."""
    conn = get_db()
    conn.execute(
        'UPDATE devices SET agent_version=?, agent_os=?, agent_started_at=?, agent_reported_ip=?, agent_last_error=? '
        'WHERE id=?',
        (version, os_info, started_at, reported_ip, last_error, device_id))
    conn.commit()
    conn.close()


# Agent management pass: the version this server can currently hand out via
# /download/agent and /download/installer/<token> -- keep in sync with
# agent.py's own AGENT_VERSION constant when bumping it and rebuilding
# dist/InfraSightAgent.exe. Exposed through /api/agent/info so the frontend
# can flag a device whose agentVersion (reported live, see above) doesn't
# match -- the version-comparison groundwork an eventual auto-update feature
# would need, without this pass implementing any actual update mechanism.
AGENT_VERSION = '1.12.0'


# Mirrors agent_collector.ONLINE_WINDOW_SEC / WARN_WINDOW_SEC. Duplicated
# (rather than imported) because collector.agent_collector imports storage,
# so importing it back here would be circular.
_AGENT_ONLINE_WINDOW_SEC = 15
_AGENT_WARN_WINDOW_SEC = 60


def compute_collection_state(device_row, warn_at=1, crit_at=2):
    """Derives the 5-value collection-health status (정상/주의/장애/미수집/알 수
    없음) from persisted fields alone, so it's always consistent with what
    the device list/drawer show and never drifts out of sync with a
    separately-cached value.

      good ('정상')     - responding normally
      warn ('주의')     - a few consecutive misses; likely transient, not yet
                          declared down (this is the buffer the packet-loss
                          requirement asked for)
      crit ('장애')     - misses have persisted past the threshold
      nodata ('미수집') - monitoring is off, or it has never been polled yet
      unknown ('알 수 없음') - the collector itself errored (a bug, a library
                          crash, ...) rather than getting a clean
                          reachable/unreachable answer

    warn_at/crit_at are consecutive-failure-count thresholds for ping/snmp/
    local; agent mode instead reuses its own existing time-window constants
    (report freshness, not poll count) since it's push- not poll-based.
    """
    if not device_row.get('monitoring_enabled', 1):
        return 'nodata'
    reason = device_row.get('last_failure_reason') or ''
    failures = device_row.get('consecutive_failures') or 0
    if failures > 0 and reason.startswith('COLLECTOR_ERROR'):
        return 'unknown'
    if device_row.get('mode') == 'agent':
        last_success = device_row.get('last_success_at')
        if not last_success:
            return 'nodata'
        age_sec = (time.time() * 1000 - last_success) / 1000.0
        if age_sec <= _AGENT_ONLINE_WINDOW_SEC:
            return 'good'
        return 'crit' if age_sec > _AGENT_WARN_WINDOW_SEC else 'warn'
    if not device_row.get('last_collected_at'):
        return 'nodata'
    if failures <= 0:
        return 'good'
    return 'crit' if failures >= crit_at else 'warn' if failures >= warn_at else 'good'


def _find_related_network_failure(conn, device_id):
    """신규 기능(2026-10-17, "상위 네트워크 장비 장애와 하위 장비 장애의
    연관성을 분석할 수 있도록 한다"): device_id와 device_links로 바로
    연결된 'net' 카테고리 장비 중 지금 연속 실패 중인(consecutive_
    failures>0) 것들을 돌려준다. device_id 자신이 'net'이어도 제외하지
    않음(스위치 체인에서 한쪽이 다른 쪽 장애의 영향을 받는 경우도
    유효한 상관관계이기 때문). 호출자(add_incident)가 이미 열어둔
    connection을 그대로 받는다 -- 같은 트랜잭션 중에 새 connection을 또
    여는 걸 피하기 위함."""
    links = conn.execute(
        "SELECT from_device_id, to_device_id FROM device_links WHERE from_device_id=? OR to_device_id=?",
        (device_id, device_id)).fetchall()
    neighbor_ids = {l['to_device_id'] if l['from_device_id'] == device_id else l['from_device_id'] for l in links}
    neighbor_ids.discard(device_id)
    if not neighbor_ids:
        return None
    placeholders = ','.join('?' * len(neighbor_ids))
    rows = conn.execute(
        f"SELECT id, name FROM devices WHERE id IN ({placeholders}) AND category='net' AND consecutive_failures > 0",
        tuple(neighbor_ids)).fetchall()
    return [dict(r) for r in rows] or None


def add_incident(severity, source, category, message, device_id=None, event_type=None, _no_alert=False, maintenance=False):
    """Records an event.

    Phase 2 upgrade: when device_id+event_type are given, this folds repeated
    occurrences of the *same* problem on the *same* device into one row
    (occurrence_count++, last_occurred_at refreshed) instead of spawning a new
    row every poll -- this is what section 10/11 of the directive calls
    "event dedup". A recovery ('info' severity) closes out any still-open row
    for that device_id+event_type (status -> 'resolved', resolved_at set) --
    this is the "Recovery" behavior for Phase 2: without it, a device that
    goes crit -> good never leaves the "미해결" (unresolved) count on the
    dashboard, which was confirmed as a real gap while planning this phase.

    Call sites that don't pass device_id/event_type (e.g. device registration)
    keep the exact old behavior: always a new row, status derived from
    severity alone.

    Phase 4: fires an email alert (if configured) exactly when this call
    creates a brand-new open incident or escalates an existing one's
    severity -- never on a mere occurrence_count bump, so a device stuck
    flapping at the same severity doesn't spam an inbox once per poll.
    _no_alert is only for the alert engine's own failure-notice message, to
    avoid alerting about "alert failed" in a loop if SMTP is broken.

    2-3 fix: maintenance used to mean every caller skipped this function
    entirely (`if not storage.in_maintenance(...): add_incident(...)`), which
    conflated "don't page anyone about this" with "this never happened" --
    a real failure during a maintenance window left literally no record
    anywhere, contradicting the ticket's own "점검 중 실제 장애 발생 시 이벤트
    기록 유지" requirement. Now every caller always calls this (passing
    maintenance=storage.in_maintenance(device_row) instead of guarding the
    call), and only the alert dispatch is skipped here -- the incident row
    itself, dedup, and occurrence counting all behave exactly as outside
    maintenance, just tagged during_maintenance=1 so the UI can tell the two
    apart without hiding either.
    """
    now = int(time.time() * 1000)
    is_new_or_escalated = False
    recovered_something = False
    # PC 장애에는 그 PC의 그룹(부서·위치)을 앞에 붙이고, 그룹 담당자 이메일로도 보낸다.
    pc_group = None
    if device_id and str(device_id).startswith('pc:'):
        try:
            from collector import pc_groups
            pc_group = pc_groups.for_device_id(device_id)
        except Exception:
            pc_group = None
        if pc_group and not str(message).startswith(f"[{pc_group['name']}]"):
            message = f"[{pc_group['name']}] {message}"
    conn = get_db()
    try:
        if device_id and event_type and severity != 'info':
            # 'ack' included here, not just 'open': acknowledging an incident
            # records that a human has seen it, but the underlying problem
            # hasn't actually gone away -- treating 'ack' as "not open anymore"
            # (the bug this fixes) meant a device that was ack'd while crit
            # and then actually recovered never got a recovery row (the
            # lookup below for severity=='info' only ever matched status=
            # 'open'), so the incident sat at status='ack' forever with no
            # resolved_at, permanently inflating SLA downtime and silencing
            # the recovery alert. 'ack' and 'open' are both "still ongoing";
            # only 'resolved' means the problem actually went away.
            existing = conn.execute(
                "SELECT id, severity, status FROM incidents WHERE device_id=? AND event_type=? AND status IN ('open','ack') ORDER BY id DESC LIMIT 1",
                (device_id, event_type)).fetchone()
            is_new_or_escalated = (existing['severity'] != severity) if existing else True
            # 신규 기능(2026-10-17, "상위 네트워크 장비 장애와 하위 장비
            # 장애의 연관성을 분석할 수 있도록 한다"): 새로 열리거나
            # 악화되는 REACHABILITY 장애에만(반복되는 occurrence_count
            # 증가만으로는 매 poll tick마다 DB 조회가 추가되는 과부하라서
            # 제외) 토폴로지상 바로 연결된 'net' 장비 중 지금 같이 연속
            # 실패 중인 게 있는지 확인해서 메시지에 덧붙인다 -- 완전한
            # "유일한 경로" 인과관계 분석은 이 프로젝트의 토폴로지가 고정
            # 트리를 보장하지 않아 할 수 없고, 대신 "바로 옆 네트워크 장비도
            # 지금 같이 안 보임"이라는 더 보수적이지만 틀릴 위험이 적은
            # 상관관계만 표시한다(see _find_related_network_failure).
            if is_new_or_escalated and event_type == 'REACHABILITY':
                related = _find_related_network_failure(conn, device_id)
                if related:
                    names = ', '.join(r['name'] for r in related)
                    message = f"{message} (연결된 네트워크 장비 '{names}'도 현재 응답 없음 -- 상위 장비 장애의 영향일 수 있습니다)"
            if existing:
                # An ack'd incident that gets worse (severity actually
                # changes) is re-flagged as 'open' -- whoever acked it did so
                # for the old severity, not this new one.
                new_status = 'open' if (is_new_or_escalated and existing['status'] == 'ack') else existing['status']
                conn.execute(
                    'UPDATE incidents SET severity=?, message=?, last_occurred_at=?, occurrence_count=occurrence_count+1, during_maintenance=?, status=? WHERE id=?',
                    (severity, message, now, 1 if maintenance else 0, new_status, existing['id']))
            else:
                conn.execute(
                    'INSERT INTO incidents(ts,severity,source,category,message,status,device_id,event_type,'
                    'first_occurred_at,last_occurred_at,occurrence_count,during_maintenance) VALUES (?,?,?,?,?,?,?,?,?,?,1,?)',
                    (now, severity, source, category, message, 'open', device_id, event_type, now, now, 1 if maintenance else 0))
        else:
            status = 'resolved' if severity == 'info' else 'open'
            is_new_or_escalated = status == 'open'
            conn.execute(
                'INSERT INTO incidents(ts,severity,source,category,message,status,device_id,event_type,'
                'first_occurred_at,last_occurred_at,resolved_at,occurrence_count,during_maintenance) VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?)',
                (now, severity, source, category, message, status, device_id, event_type,
                 now, now, now if status == 'resolved' else None, 1 if maintenance else 0))
            if device_id and event_type and severity == 'info':
                # Same 'ack' inclusion as the lookup above -- an ack'd
                # incident must still be closeable by a real recovery.
                cur = conn.execute(
                    "UPDATE incidents SET status='resolved', resolved_at=? WHERE device_id=? AND event_type=? AND status IN ('open','ack')",
                    (now, device_id, event_type))
                # Only a *real* recovery -- this device/event actually had an
                # open incident that just got closed -- should notify, not
                # every 'info' call (device registration also goes through
                # this branch with no open incident to close).
                recovered_something = cur.rowcount > 0
        conn.commit()
    finally:
        conn.close()

    # Alert suppression (not detection) is what maintenance mode actually
    # means -- see the docstring above. The row above was written exactly as
    # it would be outside maintenance; only the page/email/webhook is held
    # back here.
    if is_new_or_escalated and not _no_alert and not maintenance:
        _dispatch_alert(severity, source, message)
        if pc_group:
            _dispatch_group_alert(pc_group, severity, source, message)
    elif recovered_something and not _no_alert and not maintenance:
        _dispatch_alert(severity, source, message, force=True)
        if pc_group:
            _dispatch_group_alert(pc_group, severity, source, message, force=True)


def _dispatch_group_alert(group, severity, source, message, force=False):
    """PC 그룹 담당자 이메일(그룹 설정)로 추가 발송 -- 메일 서버(SMTP)가 설정돼 있어야 한다."""
    emails = ','.join(group.get('emails') or [])
    if not emails:
        return
    if not force and _SEVERITY_RANK.get(severity, 0) < _SEVERITY_RANK.get(group.get('minSeverity') or 'warn', 2):
        return
    resolved = resolve_alert_channel('email')
    if not resolved:
        return
    channel = resolved[0]

    def _send():
        # 재시도 큐(enqueue_alert_retry)는 쓰지 않는다 -- 큐는 재시도 때 받는 사람을 전체 알림 주소로
        # 다시 정하므로, 그룹 메일이 실패하면 전체 담당자에게 같은 알림이 한 번 더 가게 된다.
        ok, err = send_via_channel('email', channel, emails, severity, source, message)
        record_email_alert(int(time.time() * 1000), severity, source, message, emails,
                           'success' if ok else 'failed', None if ok else err, 1)
    threading.Thread(target=_send, daemon=True).start()


def ack_incident(incident_id, acknowledged_by=None):
    now = int(time.time() * 1000)
    conn = get_db()
    conn.execute(
        "UPDATE incidents SET status='ack', acknowledged_by=?, acknowledged_at=? WHERE id=? AND status='open'",
        (acknowledged_by, now, incident_id))
    conn.commit()
    conn.close()


# ------------------------------------------------------------------- 2-5 --
# 알림 에스컬레이션: configured contact tiers + per-incident progress through
# them. Notification delivery itself (collector/escalation.py's tick()) only
# ever uses the email channel -- see that module's docstring for why a named
# 담당자 maps naturally to a personal email address where a team channel
# like Slack (not an individual) doesn't.

def get_escalation_settings_public():
    return {
        'enabled': get_setting('escalation_enabled') == '1',
        'minSeverity': get_setting('escalation_min_severity', 'crit'),
    }


def set_escalation_settings(enabled, min_severity):
    set_setting('escalation_enabled', '1' if enabled else '0')
    set_setting('escalation_min_severity', min_severity)


def create_escalation_tier(name, email, timeout_minutes):
    conn = get_db()
    row = conn.execute('SELECT COALESCE(MAX(tier_order),0)+1 AS n FROM escalation_tiers').fetchone()
    tier_order = row['n']
    now = int(time.time() * 1000)
    cur = conn.execute(
        'INSERT INTO escalation_tiers(tier_order,name,email,timeout_minutes,enabled,created_at) VALUES (?,?,?,?,1,?)',
        (tier_order, name, email, timeout_minutes, now))
    tier_id = cur.lastrowid
    conn.commit()
    conn.close()
    return tier_id


def load_escalation_tiers():
    conn = get_db()
    rows = conn.execute('SELECT * FROM escalation_tiers ORDER BY tier_order').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_escalation_tier(tier_id, name=None, email=None, timeout_minutes=None, enabled=None):
    conn = get_db()
    row = conn.execute('SELECT * FROM escalation_tiers WHERE id=?', (tier_id,)).fetchone()
    if not row:
        conn.close()
        return False
    d = dict(row)
    conn.execute(
        'UPDATE escalation_tiers SET name=?, email=?, timeout_minutes=?, enabled=? WHERE id=?',
        (name if name is not None else d['name'], email if email is not None else d['email'],
         timeout_minutes if timeout_minutes is not None else d['timeout_minutes'],
         1 if enabled else 0 if enabled is not None else d['enabled'], tier_id))
    conn.commit()
    conn.close()
    return True


def delete_escalation_tier(tier_id):
    conn = get_db()
    conn.execute('DELETE FROM escalation_tiers WHERE id=?', (tier_id,))
    conn.commit()
    conn.close()


def has_open_incident(device_id, event_type):
    conn = get_db()
    try:
        row = conn.execute("SELECT 1 FROM incidents WHERE device_id=? AND event_type=? AND status='open' LIMIT 1",
                           (device_id, event_type)).fetchone()
        return row is not None
    finally:
        conn.close()


def load_open_incidents():
    conn = get_db()
    rows = conn.execute("SELECT * FROM incidents WHERE status='open'").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_escalation_state(incident_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM escalation_state WHERE incident_id=?', (incident_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def upsert_escalation_state(incident_id, current_tier, last_notified_at, completed):
    conn = get_db()
    conn.execute(
        'INSERT INTO escalation_state(incident_id,current_tier,last_notified_at,completed) VALUES (?,?,?,?) '
        'ON CONFLICT(incident_id) DO UPDATE SET current_tier=excluded.current_tier, '
        'last_notified_at=excluded.last_notified_at, completed=excluded.completed',
        (incident_id, current_tier, last_notified_at, 1 if completed else 0))
    conn.commit()
    conn.close()


def record_escalation_notify(incident_id, tier_order, contact_name, email, ok, error):
    conn = get_db()
    conn.execute(
        'INSERT INTO escalation_log(incident_id,tier_order,contact_name,email,notified_at,ok,error) VALUES (?,?,?,?,?,?,?)',
        (incident_id, tier_order, contact_name, email, int(time.time() * 1000), 1 if ok else 0, error))
    conn.commit()
    conn.close()


def load_escalation_log(incident_id=None, limit=50):
    conn = get_db()
    q = 'SELECT * FROM escalation_log'
    params = []
    if incident_id is not None:
        q += ' WHERE incident_id=?'
        params.append(incident_id)
    q += ' ORDER BY notified_at DESC LIMIT ?'
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def in_maintenance(device_row):
    """True if this device's incidents should go out tagged during_maintenance
    (and their alert held back) right now. Polling and incident *recording*
    are never skipped because of this -- see add_incident()'s docstring; this
    flag only ever reaches a suppression decision, never a detection one."""
    if not device_row.get('maintenance_enabled'):
        return False
    now = int(time.time() * 1000)
    start = device_row.get('maintenance_start')
    end = device_row.get('maintenance_end')
    if start and now < start:
        return False
    if end and now > end:
        return False
    return True


def set_maintenance(device_id, enabled, start=None, end=None, reason=None, window_id=None, started_by=None):
    """The single place devices.maintenance_* actually changes -- used both
    by the manual drawer toggle (window_id=None) and by collector/
    maintenance.py's scheduler tick (window_id=that window's id). Always
    clears maintenance_window_id on enabled=False (and on a manual
    enabled=True, since window_id=None there) so a device's current
    maintenance_window_id reliably answers "is a schedule, not a person,
    responsible for this right now" -- see the column's own comment above
    _NEW_DEVICE_COLUMNS for why that distinction exists.

    2-3: every call now also writes a maintenance_log row (enabled=True opens
    one, enabled=False closes the most recent still-open one for this
    device) -- "점검 이력 기록", covering manual toggles the same as scheduled
    windows rather than only the latter.
    """
    conn = get_db()
    conn.execute(
        'UPDATE devices SET maintenance_enabled=?, maintenance_start=?, maintenance_end=?, maintenance_reason=?, maintenance_window_id=? WHERE id=?',
        (1 if enabled else 0, start, end, reason, window_id, device_id))
    now = int(time.time() * 1000)
    still_open_during_maintenance = []
    if enabled:
        conn.execute(
            'INSERT INTO maintenance_log(device_id,window_id,reason,started_at,started_by) VALUES (?,?,?,?,?)',
            (device_id, window_id, reason, now, started_by))
    else:
        conn.execute(
            'UPDATE maintenance_log SET ended_at=? WHERE id=(SELECT id FROM maintenance_log WHERE device_id=? AND ended_at IS NULL ORDER BY id DESC LIMIT 1)',
            (now, device_id))
        # Bug found live (2026-10-16): an incident that opened (or escalated)
        # during this window had its alert suppressed (add_incident's
        # maintenance=True path) and tagged during_maintenance=1, but if the
        # device's severity never changes again after the window ends,
        # neither ping_collector/snmp_collector/agent_collector's rank check
        # nor add_incident's dedup ever re-fires for it -- so the primary
        # channel stays silent forever, and only escalation (if enabled and
        # the severity clears its floor) ever eventually leaks it out, late
        # and through the wrong channel. This is the single place a window
        # actually ends (scheduled tick and the manual drawer toggle both
        # call this), so it's also the single place to catch up: any still-
        # open incident on this device that's still marked during_maintenance
        # gets re-dispatched once, right now, and the flag cleared so it
        # can't fire again on a later unrelated update.
        still_open_during_maintenance = conn.execute(
            "SELECT * FROM incidents WHERE device_id=? AND status IN ('open','ack') AND during_maintenance=1",
            (device_id,)).fetchall()
        for inc in still_open_during_maintenance:
            conn.execute('UPDATE incidents SET during_maintenance=0 WHERE id=?', (inc['id'],))
    conn.commit()
    conn.close()
    for inc in still_open_during_maintenance:
        _dispatch_alert(inc['severity'], inc['source'], inc['message'])


def load_maintenance_log(device_id=None, limit=50):
    conn = get_db()
    q = 'SELECT * FROM maintenance_log'
    params = []
    if device_id:
        q += ' WHERE device_id=?'
        params.append(device_id)
    q += ' ORDER BY started_at DESC LIMIT ?'
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def load_maintenance_log_range(device_id, start_ms, end_ms):
    """Every maintenance_log row for this device whose [started_at, ended_at)
    overlaps [start_ms, end_ms) -- unlike load_maintenance_log() above (a
    recent-history list for the UI, capped at 50 rows), this is for 3-1's
    uptime calculation, which needs a complete, date-range-scoped set
    regardless of how many maintenance periods happened. A still-open period
    (ended_at IS NULL) is treated as ongoing through end_ms for overlap
    purposes -- it hasn't ended yet, so it covers up to "now"/the report's
    own end, whichever the caller clips to."""
    conn = get_db()
    rows = conn.execute(
        'SELECT * FROM maintenance_log WHERE device_id=? AND started_at<? AND (ended_at IS NULL OR ended_at>?) '
        'ORDER BY started_at',
        (device_id, end_ms, start_ms)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def load_incidents_in_range(device_id, event_types, start_ms, end_ms):
    """Every incident row for this device whose [first_occurred_at,
    resolved_at) overlaps [start_ms, end_ms), restricted to event_types
    (e.g. ['REACHABILITY'] for downtime, ['COLLECTION_ERROR'] for collection
    gaps -- see collector/sla.py). A still-open incident (resolved_at IS
    NULL) is treated as ongoing through end_ms, same reasoning as the
    maintenance-log range query above."""
    conn = get_db()
    placeholders = ','.join('?' * len(event_types))
    rows = conn.execute(
        f'SELECT * FROM incidents WHERE device_id=? AND event_type IN ({placeholders}) '
        f'AND first_occurred_at IS NOT NULL AND first_occurred_at<? AND (resolved_at IS NULL OR resolved_at>?) '
        f'ORDER BY first_occurred_at',
        (device_id, *event_types, end_ms, start_ms)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_sla_settings_public():
    return {
        # Which REACHABILITY incident severities count as real downtime for
        # uptime% -- default both, since this app's reachability smoothing
        # (collector/state.py's evaluate_status) already only escalates to
        # 'warn' after a real consecutive-failure streak, not a single
        # blip, so a 'warn'-only reachability incident is still a
        # meaningful outage, not noise.
        'downtimeSeverities': (get_setting('sla_downtime_severities') or 'warn,crit').split(','),
    }


def set_sla_settings(downtime_severities):
    set_setting('sla_downtime_severities', ','.join(downtime_severities))


# ------------------------------------------------------------------- 2-3 --
# 점검창 자동화: schedule definitions that drive devices.maintenance_* above
# automatically (collector/maintenance.py's tick()), on top of the existing
# manual per-device toggle rather than replacing it.

def create_maintenance_window(scope, scope_id, kind, start_at, end_at, weekday, start_time, end_time, reason, created_by):
    conn = get_db()
    now = int(time.time() * 1000)
    cur = conn.execute(
        'INSERT INTO maintenance_windows(scope,scope_id,kind,start_at,end_at,weekday,start_time,end_time,reason,enabled,created_by,created_at) '
        'VALUES (?,?,?,?,?,?,?,?,?,1,?,?)',
        (scope, scope_id, kind, start_at, end_at, weekday, start_time, end_time, reason, created_by, now))
    window_id = cur.lastrowid
    conn.commit()
    conn.close()
    return window_id


def load_maintenance_windows():
    conn = get_db()
    rows = conn.execute('SELECT * FROM maintenance_windows ORDER BY created_at DESC').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_maintenance_window(window_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM maintenance_windows WHERE id=?', (window_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def set_maintenance_window_enabled(window_id, enabled):
    conn = get_db()
    conn.execute('UPDATE maintenance_windows SET enabled=? WHERE id=?', (1 if enabled else 0, window_id))
    conn.commit()
    conn.close()


def delete_maintenance_window(window_id):
    conn = get_db()
    conn.execute('DELETE FROM maintenance_windows WHERE id=?', (window_id,))
    conn.commit()
    conn.close()


def create_license(name, quantity, vendor, expires_at, note, created_by):
    conn = get_db()
    now = int(time.time() * 1000)
    cur = conn.execute(
        'INSERT INTO software_licenses(name,quantity,vendor,expires_at,note,created_by,created_at) '
        'VALUES (?,?,?,?,?,?,?)',
        (name, quantity, vendor, expires_at, note, created_by, now))
    license_id = cur.lastrowid
    conn.commit()
    conn.close()
    return license_id


def load_licenses():
    conn = get_db()
    rows = conn.execute('SELECT * FROM software_licenses ORDER BY created_at DESC').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_license(license_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM software_licenses WHERE id=?', (license_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_license(license_id, name, quantity, vendor, expires_at, note):
    conn = get_db()
    conn.execute(
        'UPDATE software_licenses SET name=?, quantity=?, vendor=?, expires_at=?, note=? WHERE id=?',
        (name, quantity, vendor, expires_at, note, license_id))
    conn.commit()
    conn.close()


def delete_license(license_id):
    conn = get_db()
    conn.execute('DELETE FROM software_licenses WHERE id=?', (license_id,))
    conn.commit()
    conn.close()


# ------------------------------------------------- 장비 설정(config) 백업 --
CONFIG_BACKUP_SETTING_KEY = 'config_backup_settings'


def get_config_backup_settings():
    """{'enabled': bool, 'intervalHours': int}. 기본값은 꺼짐 -- 등록된
    네트워크 장비 전부에 SSH/Telnet 계정이 미리 등록돼 있다는 보장이 없어서,
    사용자가 명시적으로 켜기 전까지는 아무 장비에도 접속을 시도하지 않는다."""
    raw = get_setting(CONFIG_BACKUP_SETTING_KEY)
    if not raw:
        return {'enabled': False, 'intervalHours': 24}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {'enabled': False, 'intervalHours': 24}
    return {'enabled': bool(data.get('enabled')), 'intervalHours': int(data.get('intervalHours') or 24)}


def set_config_backup_settings(enabled, interval_hours):
    set_setting(CONFIG_BACKUP_SETTING_KEY, json.dumps({'enabled': bool(enabled), 'intervalHours': int(interval_hours)}))


# 기기당 남기는 "변경 없음/확인 실패" 기록 수 -- 1시간 주기면 약 2일치.
CONFIG_BACKUP_CHECK_HISTORY = 48


def save_config_backup(device_id, success, changed, content, content_hash, error):
    conn = get_db()
    now = int(time.time() * 1000)
    if not changed:
        # 변경 없음/실패 행은 기기당 최근 CONFIG_BACKUP_CHECK_HISTORY개만 남긴다
        # (새로 넣을 자리 1개를 빼고 정리, 테이블 스키마 주석 참고) -- 실제
        # 변경(changed=1) 행은 여기서 절대 안 지움.
        conn.execute(
            'DELETE FROM device_config_backups WHERE device_id=? AND changed=0 AND id NOT IN ('
            'SELECT id FROM device_config_backups WHERE device_id=? AND changed=0 '
            'ORDER BY captured_at DESC, id DESC LIMIT ?)',
            (device_id, device_id, CONFIG_BACKUP_CHECK_HISTORY - 1))
    conn.execute(
        'INSERT INTO device_config_backups(device_id,captured_at,success,changed,content,content_hash,error) '
        'VALUES (?,?,?,?,?,?,?)',
        (device_id, now, 1 if success else 0, 1 if changed else 0, content, content_hash, error))
    conn.commit()
    conn.close()
    return now


def list_config_backup_contents():
    """내용이 저장된 모든 백업의 (device_id, captured_at, content) --
    config_backup.export_missing_backup_files()가 파일로 안 남은 옛 백업을
    채울 때 쓴다."""
    conn = get_db()
    rows = conn.execute(
        'SELECT device_id, captured_at, content FROM device_config_backups WHERE content IS NOT NULL '
        'ORDER BY captured_at').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def load_config_backups(device_id, limit=50):
    conn = get_db()
    rows = conn.execute(
        'SELECT * FROM device_config_backups WHERE device_id=? ORDER BY captured_at DESC LIMIT ?',
        (device_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def config_backup_heads():
    """({장비: 내용이 있는 가장 최근 백업의 id/시각}, {장비: 마지막으로 성공한 확인 시각}) -- 설정 내용은 읽지 않는다."""
    conn = get_db()
    try:
        latest = {r['device_id']: dict(r) for r in conn.execute(
            'SELECT device_id, id, MAX(captured_at) AS captured_at FROM device_config_backups WHERE content IS NOT NULL GROUP BY device_id')}
        checked = {r['device_id']: r['at'] for r in conn.execute(
            'SELECT device_id, MAX(captured_at) AS at FROM device_config_backups WHERE success=1 GROUP BY device_id')}
    finally:
        conn.close()
    return latest, checked


def get_config_backup(backup_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM device_config_backups WHERE id=?', (backup_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_last_config_backup_attempt_at(device_id):
    """성공/실패/변경여부 가리지 않고 이 장비에 마지막으로 시도한 시각
    (ms) -- 스케줄러가 "이 장비, 지금 백업할 때 됐나?"를 판단하는 기준."""
    conn = get_db()
    row = conn.execute(
        'SELECT MAX(captured_at) as m FROM device_config_backups WHERE device_id=?', (device_id,)).fetchone()
    conn.close()
    return row['m'] if row and row['m'] is not None else None


def get_latest_config_backup_content(device_id):
    """content가 실제로 들어있는(changed=1) 가장 최근 백업 -- 다음 번
    조회 결과와 비교할 "이전 설정" 기준점."""
    conn = get_db()
    row = conn.execute(
        'SELECT * FROM device_config_backups WHERE device_id=? AND content IS NOT NULL '
        'ORDER BY captured_at DESC LIMIT 1', (device_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_previous_config_backup_content(device_id, before_captured_at):
    """before_captured_at보다 앞선, 내용이 있는(changed=1) 가장 최근 백업 --
    "이 버전을 바로 이전 버전과 비교" 기본값용. 없으면(최초 백업) None."""
    conn = get_db()
    row = conn.execute(
        'SELECT * FROM device_config_backups WHERE device_id=? AND content IS NOT NULL AND captured_at<? '
        'ORDER BY captured_at DESC LIMIT 1', (device_id, before_captured_at)).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_config_backups_for_device(device_id):
    conn = get_db()
    conn.execute('DELETE FROM device_config_backups WHERE device_id=?', (device_id,))
    conn.commit()
    conn.close()


def devices_owned_by_window(window_id):
    """Devices currently in maintenance because of this specific window --
    used when deleting/disabling a window so it doesn't leave a device stuck
    'in maintenance' forever with nothing left to ever turn it back off."""
    conn = get_db()
    rows = conn.execute('SELECT * FROM devices WHERE maintenance_window_id=?', (window_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def category_label(cat):
    return {'server': 'SMS', 'db': 'DBMS', 'net': 'NMS', 'fac': 'FMS'}.get(cat, cat)


# --------------------------------------------------------------- Phase 3 --
# Login (originally single-admin only; Security Hardening Phase B added
# ADMIN/OPERATOR/VIEWER roles, account lockout, and session_version), an
# audit trail for every authenticated action, and moving SNMP community
# strings out of devices.fields (a plain JSON blob) into a dedicated table.

def create_admin_if_missing(username, password, must_change_password=False):
    """Only ever creates the very first account. Never overwrites an existing
    password on restart -- if an admin already exists, this is a no-op, so a
    password the user has since changed is never silently reset back.

    must_change_password=True is what install.ps1 uses for the installer's
    admin/admin default: the account works immediately, but every login
    (and every restored session -- see server.py's /api/auth/me) is routed
    through a forced password-change screen until it's cleared, which
    change_password() does as soon as a new password is actually set."""
    conn = get_db()
    row = conn.execute('SELECT id FROM users LIMIT 1').fetchone()
    if row:
        conn.close()
        return False
    conn.execute(
        'INSERT INTO users(username,password_hash,role,created_at,must_change_password) VALUES (?,?,?,?,?)',
        (username, generate_password_hash(password, method='scrypt'), 'ADMIN', int(time.time() * 1000),
         1 if must_change_password else 0))
    conn.commit()
    conn.close()
    return True


_DUMMY_HASH = generate_password_hash('not-a-real-password-just-for-timing', method='scrypt')


def verify_login(username, password):
    """Returns {'status': 'ok', username, role, session_version} on success,
    or {'status': 'locked'|'invalid', ...}. Never raises on a bad/missing
    username -- a nonexistent account still runs a (dummy) hash check so the
    response time doesn't reveal which usernames exist."""
    conn = get_db()
    row = conn.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    now = int(time.time() * 1000)
    if not row:
        check_password_hash(_DUMMY_HASH, password)
        conn.close()
        return {'status': 'invalid'}
    if not row['is_active']:
        conn.close()
        return {'status': 'disabled'}
    if row['locked_until'] and row['locked_until'] > now:
        conn.close()
        return {'status': 'locked', 'locked_until': row['locked_until']}
    if not check_password_hash(row['password_hash'], password):
        attempts = (row['failed_attempts'] or 0) + 1
        newly_locked = attempts >= MAX_FAILED_ATTEMPTS
        locked_until = now + LOCK_MINUTES * 60 * 1000 if newly_locked else None
        conn.execute(
            'UPDATE users SET failed_attempts=?, locked_until=? WHERE username=?',
            (0 if newly_locked else attempts, locked_until, username))
        conn.commit()
        conn.close()
        return {'status': 'locked' if newly_locked else 'invalid', 'locked_until': locked_until}
    conn.execute(
        'UPDATE users SET failed_attempts=0, locked_until=NULL, last_login_at=? WHERE username=?',
        (now, username))
    conn.commit()
    session_version = row['session_version'] or 0
    conn.close()
    return {'status': 'ok', 'user_id': row['id'], 'username': row['username'], 'role': row['role'],
            'session_version': session_version, 'must_change_password': bool(row['must_change_password']),
            'totp_enabled': bool(row['totp_enabled'])}


def get_session_version(username):
    conn = get_db()
    row = conn.execute('SELECT session_version FROM users WHERE username=?', (username,)).fetchone()
    conn.close()
    return row['session_version'] if row else None


def bump_session_version(username):
    """Invalidates every existing session cookie for this user (logout,
    password change) -- the next request bearing an old cookie will find its
    embedded session_version no longer matches and get treated as logged out."""
    conn = get_db()
    conn.execute('UPDATE users SET session_version=session_version+1 WHERE username=?', (username,))
    conn.commit()
    conn.close()


PASSWORD_HISTORY_KEEP = 10


def _remember_old_password(conn, user_id, old_hash):
    conn.execute('INSERT INTO password_history(user_id,password_hash,changed_at) VALUES (?,?,?)',
                 (user_id, old_hash, int(time.time() * 1000)))
    conn.execute('''DELETE FROM password_history WHERE user_id=? AND rowid NOT IN
                    (SELECT rowid FROM password_history WHERE user_id=? ORDER BY changed_at DESC, rowid DESC LIMIT ?)''',
                 (user_id, user_id, PASSWORD_HISTORY_KEEP))


def password_recently_used(user_id, password, history=None):
    """지금 비밀번호이거나 그 전 history개(기본 password_policy.HISTORY) 안에 있으면 True."""
    import password_policy
    history = password_policy.HISTORY if history is None else history
    conn = get_db()
    try:
        row = conn.execute('SELECT password_hash FROM users WHERE id=?', (user_id,)).fetchone()
        old = conn.execute('SELECT password_hash FROM password_history WHERE user_id=? ORDER BY changed_at DESC, rowid DESC LIMIT ?',
                           (user_id, history)).fetchall()
    finally:
        conn.close()
    hashes = ([row['password_hash']] if row else []) + [r['password_hash'] for r in old]
    return any(check_password_hash(h, password) for h in hashes)


def change_password(username, current_password, new_password):
    """본인 변경 -> 'ok' / 'wrong'(지금 비밀번호가 틀림) / 'reused'(최근에 쓴 비밀번호).
    규칙(password_policy.check) 검사는 부르는 쪽에서 먼저 한다."""
    conn = get_db()
    row = conn.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    conn.close()
    if not row or not check_password_hash(row['password_hash'], current_password):
        return 'wrong'
    if password_recently_used(row['id'], new_password):
        return 'reused'
    conn = get_db()
    _remember_old_password(conn, row['id'], row['password_hash'])
    conn.execute(
        'UPDATE users SET password_hash=?, session_version=session_version+1, must_change_password=0, password_weak=0 WHERE username=?',
        (generate_password_hash(new_password, method='scrypt'), username))
    conn.commit()
    conn.close()
    return 'ok'


def set_password_weak(user_id, weak):
    conn = get_db()
    conn.execute('UPDATE users SET password_weak=? WHERE id=?', (1 if weak else 0, user_id))
    conn.commit()
    conn.close()


def get_password_weak(username):
    if not username:
        return False
    conn = get_db()
    row = conn.execute('SELECT password_weak FROM users WHERE username=?', (username,)).fetchone()
    conn.close()
    return bool(row and row['password_weak'])


def get_must_change_password(username):
    if not username:
        return False
    conn = get_db()
    row = conn.execute('SELECT must_change_password FROM users WHERE username=?', (username,)).fetchone()
    conn.close()
    return bool(row['must_change_password']) if row else False


# ------------------------------------------------------------------- 5-1 --
# 2FA (TOTP). The secret itself lives in the `credentials` table (encrypted,
# keyed 'user:<id>'/'totp_secret' during enrollment, 'totp_secret_pending'
# while a QR has been shown but not yet confirmed with a code -- see
# server.py's enroll/confirm endpoints) rather than a users column, reusing
# the exact mechanism already used for SMTP/webhook secrets. Everything
# here is the bookkeeping around that: enabled flag, lockout, recovery
# codes.

TOTP_MAX_FAILED_ATTEMPTS = 5
TOTP_LOCK_MINUTES = 10


def get_user_totp_enabled(user_id):
    conn = get_db()
    row = conn.execute('SELECT totp_enabled FROM users WHERE id=?', (user_id,)).fetchone()
    conn.close()
    return bool(row['totp_enabled']) if row else False


def set_user_totp_enabled(user_id, enabled):
    conn = get_db()
    conn.execute(
        'UPDATE users SET totp_enabled=?, totp_enrolled_at=? WHERE id=?',
        (1 if enabled else 0, int(time.time() * 1000) if enabled else None, user_id))
    conn.commit()
    conn.close()


def totp_lockout_state(user_id):
    conn = get_db()
    row = conn.execute('SELECT totp_failed_attempts, totp_locked_until FROM users WHERE id=?', (user_id,)).fetchone()
    conn.close()
    return dict(row) if row else {'totp_failed_attempts': 0, 'totp_locked_until': None}


def record_totp_failure(user_id):
    """Same shape as verify_login()'s password lockout -- separate counter,
    see _NEW_USER_COLUMNS' comment on why TOTP gets its own budget."""
    conn = get_db()
    row = conn.execute('SELECT totp_failed_attempts FROM users WHERE id=?', (user_id,)).fetchone()
    attempts = ((row['totp_failed_attempts'] or 0) if row else 0) + 1
    now = int(time.time() * 1000)
    newly_locked = attempts >= TOTP_MAX_FAILED_ATTEMPTS
    locked_until = now + TOTP_LOCK_MINUTES * 60 * 1000 if newly_locked else None
    conn.execute(
        'UPDATE users SET totp_failed_attempts=?, totp_locked_until=? WHERE id=?',
        (0 if newly_locked else attempts, locked_until, user_id))
    conn.commit()
    conn.close()
    return locked_until


def clear_totp_failures(user_id):
    conn = get_db()
    conn.execute('UPDATE users SET totp_failed_attempts=0, totp_locked_until=NULL WHERE id=?', (user_id,))
    conn.commit()
    conn.close()


def disable_totp(user_id):
    """Used by both self-service disable and an admin-initiated reset
    (server.py's /api/users/<id>/totp/reset) -- wipes the secret, every
    recovery code, and the enabled flag so the next enrollment starts
    completely clean rather than layering a new secret over stale state."""
    delete_credential(f'user:{user_id}', 'totp_secret')
    delete_credential(f'user:{user_id}', 'totp_secret_pending')
    conn = get_db()
    conn.execute('DELETE FROM totp_recovery_codes WHERE user_id=?', (user_id,))
    conn.execute(
        'UPDATE users SET totp_enabled=0, totp_enrolled_at=NULL, totp_failed_attempts=0, totp_locked_until=NULL WHERE id=?',
        (user_id,))
    conn.commit()
    conn.close()


def generate_recovery_codes(user_id, count=10):
    """Returns the PLAINTEXT codes (shown to the user exactly once, same
    policy as an API token) -- only their SHA-256 hash is stored, same
    one-way pattern as hash_token()/device agent tokens, since a recovery
    code is also full-entropy random with nothing for a slow KDF to protect.
    Replaces any existing unused codes outright (re-generating implies the
    old set should no longer work)."""
    conn = get_db()
    conn.execute('DELETE FROM totp_recovery_codes WHERE user_id=?', (user_id,))
    now = int(time.time() * 1000)
    codes = []
    for _ in range(count):
        # Grouped like XXXX-XXXX for readability when written down --
        # secrets.token_hex(5) is 10 hex chars, split 5/5.
        raw = secrets.token_hex(5).upper()
        code = f'{raw[:5]}-{raw[5:]}'
        codes.append(code)
        conn.execute(
            'INSERT INTO totp_recovery_codes(user_id,code_hash,created_at) VALUES (?,?,?)',
            (user_id, hash_token(code), now))
    conn.commit()
    conn.close()
    return codes


def count_unused_recovery_codes(user_id):
    conn = get_db()
    n = conn.execute('SELECT COUNT(*) c FROM totp_recovery_codes WHERE user_id=? AND used_at IS NULL', (user_id,)).fetchone()['c']
    conn.close()
    return n


def consume_recovery_code(user_id, code):
    """Atomically checks-and-burns a recovery code -- returns True exactly
    once per code. Matches by hash, same as an API token/device token, so
    the plaintext code is never compared or stored anywhere after this."""
    conn = get_db()
    code_hash = hash_token((code or '').strip().upper())
    row = conn.execute(
        'SELECT id FROM totp_recovery_codes WHERE user_id=? AND code_hash=? AND used_at IS NULL',
        (user_id, code_hash)).fetchone()
    if not row:
        conn.close()
        return False
    conn.execute('UPDATE totp_recovery_codes SET used_at=? WHERE id=?', (int(time.time() * 1000), row['id']))
    conn.commit()
    conn.close()
    return True


# ------------------------------------------------------------------- 5-2 --
# API tokens. See api_tokens' CREATE TABLE comment in init_db() for the
# storage shape/reasoning; these are the CRUD + verification functions.

def create_api_token(user_id, name, scope, expires_at):
    """Returns (token_id, plaintext_token) -- the plaintext is never stored
    or returned again after this call, same one-time-reveal contract as
    recovery codes and the original device-agent token."""
    token = secrets.token_urlsafe(32)
    conn = get_db()
    now = int(time.time() * 1000)
    cur = conn.execute(
        'INSERT INTO api_tokens(user_id,name,token_hash,scope,created_at,expires_at) VALUES (?,?,?,?,?,?)',
        (user_id, name, hash_token(token), scope, now, expires_at))
    token_id = cur.lastrowid
    conn.commit()
    conn.close()
    return token_id, token


def find_api_token(token):
    """Looks up a token by its hash for request authentication -- returns
    None for anything that doesn't verify (unknown, revoked, expired) so
    the caller (require_role()) doesn't have to re-derive those checks.
    Joins in the owning username/role for audit logging and for capping a
    token's scope at its owner's current role (a demoted user's
    already-issued OPERATOR token shouldn't silently keep OPERATOR access)."""
    conn = get_db()
    row = conn.execute(
        'SELECT api_tokens.*, users.username AS owner_username, users.role AS owner_role, users.is_active AS owner_active '
        'FROM api_tokens JOIN users ON users.id = api_tokens.user_id WHERE token_hash=?',
        (hash_token(token),)).fetchone()
    conn.close()
    if not row:
        return None
    row = dict(row)
    if row['revoked_at']:
        return None
    if row['expires_at'] and row['expires_at'] < int(time.time() * 1000):
        return None
    if not row['owner_active']:
        return None
    if ROLE_RANK.get(row['scope'], 0) > ROLE_RANK.get(row['owner_role'], 0):
        row['scope'] = row['owner_role']
    return row


def touch_api_token_last_used(token_id):
    conn = get_db()
    conn.execute('UPDATE api_tokens SET last_used_at=? WHERE id=?', (int(time.time() * 1000), token_id))
    conn.commit()
    conn.close()


def list_api_tokens(user_id=None):
    conn = get_db()
    q = ('SELECT api_tokens.id,api_tokens.user_id,api_tokens.name,api_tokens.scope,api_tokens.created_at,'
         'api_tokens.expires_at,api_tokens.last_used_at,api_tokens.revoked_at,users.username AS owner_username '
         'FROM api_tokens JOIN users ON users.id = api_tokens.user_id')
    params = []
    if user_id is not None:
        q += ' WHERE api_tokens.user_id=?'
        params.append(user_id)
    q += ' ORDER BY api_tokens.created_at DESC'
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_api_token(token_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM api_tokens WHERE id=?', (token_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def revoke_api_token(token_id):
    conn = get_db()
    conn.execute('UPDATE api_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL', (int(time.time() * 1000), token_id))
    conn.commit()
    conn.close()


def record_api_token_usage(token_id, method, path, status_code, source_ip):
    conn = get_db()
    conn.execute(
        'INSERT INTO api_token_usage(token_id,method,path,status_code,ts,source_ip) VALUES (?,?,?,?,?,?)',
        (token_id, method, path, status_code, int(time.time() * 1000), source_ip))
    conn.commit()
    conn.close()


def load_api_token_usage(token_id=None, limit=50):
    conn = get_db()
    q = 'SELECT * FROM api_token_usage'
    params = []
    if token_id is not None:
        q += ' WHERE token_id=?'
        params.append(token_id)
    q += ' ORDER BY ts DESC LIMIT ?'
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


API_TOKEN_USAGE_RETENTION_DAYS = 30


def run_api_token_usage_retention():
    cutoff = int(time.time() * 1000) - API_TOKEN_USAGE_RETENTION_DAYS * 86400 * 1000
    conn = get_db()
    conn.execute('DELETE FROM api_token_usage WHERE ts < ?', (cutoff,))
    conn.commit()
    conn.close()


def create_user(username, password, role):
    if role not in ROLES:
        raise ValueError('invalid role')
    conn = get_db()
    if conn.execute('SELECT 1 FROM users WHERE username=?', (username,)).fetchone():
        conn.close()
        raise ValueError('username already exists')
    conn.execute(
        'INSERT INTO users(username,password_hash,role,created_at) VALUES (?,?,?,?)',
        (username, generate_password_hash(password, method='scrypt'), role, int(time.time() * 1000)))
    conn.commit()
    conn.close()


def list_users():
    conn = get_db()
    rows = conn.execute(
        'SELECT id,username,role,created_at,last_login_at,locked_until,is_active,totp_enabled,device_scope,password_weak FROM users ORDER BY id'
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def set_device_scope(user_id, scope_json):
    conn = get_db()
    conn.execute('UPDATE users SET device_scope=? WHERE id=?', (scope_json, user_id))
    conn.commit()
    conn.close()


def count_active_admins():
    conn = get_db()
    n = conn.execute("SELECT COUNT(*) c FROM users WHERE role='ADMIN' AND is_active=1").fetchone()['c']
    conn.close()
    return n


def set_user_active(user_id, active):
    """Deactivating bumps session_version, same reasoning as a role
    downgrade or forced password reset above -- an already-open session
    shouldn't be able to outlive the account being turned off."""
    conn = get_db()
    conn.execute('UPDATE users SET is_active=?, session_version=session_version+1 WHERE id=?',
                 (1 if active else 0, user_id))
    conn.commit()
    conn.close()


def get_user_by_id(user_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_username(username):
    conn = get_db()
    row = conn.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    conn.close()
    return dict(row) if row else None


def count_admins():
    conn = get_db()
    n = conn.execute("SELECT COUNT(*) c FROM users WHERE role='ADMIN'").fetchone()['c']
    conn.close()
    return n


def delete_user(user_id):
    conn = get_db()
    conn.execute('DELETE FROM users WHERE id=?', (user_id,))
    conn.execute('DELETE FROM password_history WHERE user_id=?', (user_id,))
    conn.commit()
    conn.close()


def update_user(user_id, role=None, new_password=None):
    """Admin-initiated edit of another account's role and/or password (the
    account's own self-service change_password() above is separate and
    still requires the current password). Bumps session_version on either
    change so a role downgrade or a forced password reset can't be
    outlived by a session someone's already holding."""
    conn = get_db()
    if role:
        conn.execute('UPDATE users SET role=?, session_version=session_version+1 WHERE id=?', (role, user_id))
    if new_password:
        old = conn.execute('SELECT password_hash FROM users WHERE id=?', (user_id,)).fetchone()
        if old:
            _remember_old_password(conn, user_id, old['password_hash'])
        conn.execute('UPDATE users SET password_hash=?, session_version=session_version+1, password_weak=0 WHERE id=?',
                     (generate_password_hash(new_password, method='scrypt'), user_id))
    conn.commit()
    conn.close()


def unlock_user(username):
    conn = get_db()
    conn.execute('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE username=?', (username,))
    conn.commit()
    conn.close()


def load_audit_log(limit=200, before_id=None, action=None, username=None, offset=0):
    """신규 기능(2026-10-17, "감사 로그에... 기록하고 조회 권한을
    제한한다"): write_audit는 처음부터 있었지만 이걸 다시 읽어오는 경로가
    단 하나도 없었음 -- DB 파일을 직접 열거나 logs/security.log를 텍스트로
    읽는 것 말고는 "누가 언제 뭘 했는지"를 확인할 방법이 web UI/API
    어디에도 없었다. 이 함수를 쓰는 라우트(server.py)는 ADMIN 전용으로
    게이트한다 -- 다른 모든 사용자의 행적이 담긴 기록이라 OPERATOR보다도
    더 민감함.
    before_id: 커서 기반 페이지네이션(이 id보다 작은 것만) -- 한번에 다
    긁어오지 않고 "더 보기"로 과거까지 거슬러 올라갈 수 있게.
    offset: 번호 페이지네이션(1/2/3/4, 보안 화면의 감사 로그 카드)용."""
    limit = max(1, min(limit, 500))
    conn = get_db()
    q = 'SELECT * FROM audit_log WHERE 1=1'
    params = []
    if before_id is not None:
        q += ' AND id < ?'
        params.append(before_id)
    if action:
        q += ' AND action = ?'
        params.append(action)
    if username:
        q += ' AND username = ?'
        params.append(username)
    q += ' ORDER BY id DESC LIMIT ? OFFSET ?'
    params += [limit, max(0, offset)]
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [{k: r[k] for k in r.keys() if k != 'chain'} for r in rows]


def count_audit_log(action=None, username=None):
    """load_audit_log()와 같은 필터(action/username)의 전체 건수 -- 번호 페이지네이션용."""
    q = 'SELECT COUNT(*) c FROM audit_log WHERE 1=1'
    params = []
    if action:
        q += ' AND action = ?'
        params.append(action)
    if username:
        q += ' AND username = ?'
        params.append(username)
    conn = get_db()
    n = conn.execute(q, params).fetchone()['c']
    conn.close()
    return n


def _device_history_cte(actions):
    """load_device_history()/count_device_history()가 공유하는 UNION ALL
    본문을 한 곳에서만 관리하기 위해 뽑아냄(아래 두 함수의 독스트링 참고).
    (cte_sql, params) 튜플을 돌려준다."""
    actions_ph = ",".join("?" * len(actions)) if actions else None
    cte = f'''
        SELECT a.id AS src_id, 'audit' AS src, a.ts AS ts, a.action AS action,
               a.target AS device_id, d.name AS device_name, a.username AS username,
               a.details AS details, a.source_ip AS source_ip
        FROM audit_log a LEFT JOIN devices d ON d.id = a.target
        {f'WHERE a.action IN ({actions_ph})' if actions_ph else ''}
        UNION ALL
        SELECT dal.id AS src_id, 'syslog' AS src, dal.ts AS ts, dal.event_type AS action,
               dal.device_id AS device_id, COALESCE(d2.name, dal.device_ip) AS device_name,
               dal.username AS username, dal.details AS details, dal.source_ip AS source_ip
        FROM device_access_log dal LEFT JOIN devices d2 ON d2.id = dal.device_id
    '''
    params = list(actions) if actions else []
    return cte, params


def _device_history_q_clause(q):
    """load_device_history()/count_device_history()가 공유하는 검색어(q)
    WHERE 절 조각. (sql_fragment, params) 튜플을 돌려주며, q가 없으면
    ('', [])."""
    if not q:
        return '', []
    like = f'%{q}%'
    frag = (' AND (device_name LIKE ? OR username LIKE ? OR action LIKE ? OR details LIKE ? '
            'OR device_id LIKE ? OR source_ip LIKE ?)')
    return frag, [like, like, like, like, like, like]


def load_device_history(limit=50, offset=0, actions=None, q=None):
    """이벤트/장애 관리 화면의 "접속/설정 이력" 탭(ADMIN 전용, server.py
    api_devices_history)용 전용 쿼리. load_audit_log()의 범용 쿼리로는
    대상 장비의 "이름"으로 검색할 수 없다 -- audit_log.target은
    device_id일 뿐 이름을 모른다. devices 테이블과 LEFT JOIN(INNER JOIN이면
    이미 삭제된 장비의 과거 기록이 통째로 사라짐)해서 장비명/사용자/작업/
    상세 내용을 한 검색창으로 한꺼번에 찾을 수 있게 한다.

    audit_log(InfraSight 사이트를 거친 작업)와 device_access_log(장비가
    보낸 syslog 기반 접속 기록, PuTTY 등 직접 접속)를 UNION ALL로 합쳐서
    하나의 시간순 타임라인으로 보여준다 -- 사용자 요청("PuTTY로 직접
    접속했는데 접속이력이 보이질 않아")으로 추가됨.

    offset/limit: 번호 페이지네이션(1/2/3/4...) 지원을 위한 통상적인
    OFFSET 방식 -- 사용자 요청("접속/설정이력 ... 한 화면이 넘어가면
    1/2/3/4 이런식으로 표시할 수 있게 해줘")으로 기존 ts 커서 기반
    "더 보기" 방식에서 전환. 페이지 번호를 직접 눌러 임의 페이지로
    이동할 수 있어야 하므로 커서 방식(이전 페이지의 마지막 ts가 있어야
    다음 페이지를 구할 수 있음)으로는 불가능했다.
    actions: audit_log 쪽에서 보여줄 action 종류 한정(IN 절) -- server.py의
    DEVICE_HISTORY_ACTIONS. device_access_log 쪽은 모든 행이 이미
    "접속 이력"이라는 단 하나의 목적으로만 쌓이므로 별도 필터가 필요 없음.
    q: 장비명/사용자/작업/상세 중 하나라도 포함하면 매치(LIKE, 대소문자
    무시)."""
    limit = max(1, min(limit, 500))
    offset = max(0, offset)
    conn = get_db()
    cte, params = _device_history_cte(actions)
    query = f'SELECT * FROM ({cte}) WHERE 1=1'
    q_frag, q_params = _device_history_q_clause(q)
    query += q_frag
    params += q_params
    query += ' ORDER BY ts DESC, src_id DESC LIMIT ? OFFSET ?'
    params.append(limit)
    params.append(offset)
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def count_device_history(actions=None, q=None):
    """load_device_history()와 같은 필터(actions/q)로 전체 건수만 센다 --
    접속/설정 이력 탭의 번호 페이지네이션이 총 페이지 수를 표시하려면
    전체 건수를 알아야 해서 추가."""
    conn = get_db()
    cte, params = _device_history_cte(actions)
    query = f'SELECT COUNT(*) c FROM ({cte}) WHERE 1=1'
    q_frag, q_params = _device_history_q_clause(q)
    query += q_frag
    params += q_params
    row = conn.execute(query, params).fetchone()
    conn.close()
    return row['c']


def infer_session_source_ip(device_id, username, before_ts):
    """사용자 보고("접속/이력 ... cisco 접속해서 설정 변경했는데 IP가
    보이질 않는게 잇어"): Cisco의 %PARSER-5-CFGLOG_LOGGEDCMD(설정 변경
    한 줄 한 줄을 기록하는 그 트랩, cisco_syslog_parser.py 참고)는 원본
    메시지 자체에 접속 IP가 전혀 없다 -- 날조할 수도 없고 그렇다고
    항상 공백으로 둘 이유도 없다. 바로 그 설정 변경을 가능하게 한
    세션을 연 LOGIN_SUCCESS 이벤트는 source_ip를 갖고 있으므로, "이
    device_id+username으로 가장 최근에 로그인 성공했고 아직 로그아웃
    기록이 없는 세션"의 source_ip를 그대로 재사용한다 -- 추측이 아니라
    실제 같은 세션의 로그인 기록에서 가져오는 값. 조건에 맞는 로그인이
    없거나 그 사이 로그아웃이 있었으면(세션이 이미 끝났으면) None을
    돌려줘서 엉뚱한 IP를 붙이지 않는다."""
    if not device_id or not username:
        return None
    conn = get_db()
    try:
        login = conn.execute(
            "SELECT ts, source_ip FROM device_access_log WHERE device_id=? AND username=? "
            "AND event_type='LOGIN_SUCCESS' AND source_ip IS NOT NULL AND ts<=? "
            "ORDER BY ts DESC LIMIT 1",
            (device_id, username, before_ts)).fetchone()
        if not login:
            return None
        logout = conn.execute(
            "SELECT 1 FROM device_access_log WHERE device_id=? AND username=? "
            "AND event_type='LOGOUT' AND ts>? AND ts<=? LIMIT 1",
            (device_id, username, login['ts'], before_ts)).fetchone()
        if logout:
            return None
        return login['source_ip']
    finally:
        conn.close()


def record_device_access(device_id, device_ip, ts, event_type, username, details, raw_message, source_ip=None):
    """collector/syslog_listener.py가 장비의 syslog(%SEC_LOGIN-*)를 파싱한
    뒤 호출. device_id는 device_ip로 devices 테이블을 찾아 매칭되면 호출
    쪽에서 채워 넘기고, 매칭 안 되면 None(그래도 device_ip는 항상 남음).
    source_ip: 접속한 쪽의 IP(장비 자신의 IP인 device_ip와는 다름) --
    벤더/이벤트 종류에 따라 원본 트랩 자체에 없을 수 있어(예: Comware의
    LOGINAUTHFAIL) None일 수 있다."""
    conn = get_db()
    conn.execute(
        'INSERT INTO device_access_log(device_id,device_ip,ts,event_type,username,details,raw_message,source_ip) '
        'VALUES (?,?,?,?,?,?,?,?)',
        (device_id, device_ip, ts, event_type, username, details, raw_message, source_ip))
    conn.commit()
    conn.close()


LOGIN_SUCCESS_ACTIONS = ('LOGIN', 'LOGIN (TOTP)', 'LOGIN (recovery code)', 'LOGIN (approved)')
AUTH_FAILURE_ACTIONS = ('LOGIN_FAILED', 'TOTP_FAILED', 'STEP_UP_FAILED', 'ACCOUNT_LOCKED')


def has_prior_login(username, ip=None):
    """이 계정이 (이 IP에서) 로그인에 성공한 기록이 감사 로그에 있는지."""
    conn = get_db()
    q = 'SELECT 1 FROM audit_log WHERE username=? AND action IN (?,?,?,?)'
    args = [username, *LOGIN_SUCCESS_ACTIONS]
    if ip is not None:
        q += ' AND source_ip=?'
        args.append(ip)
    row = conn.execute(q + ' LIMIT 1', args).fetchone()
    conn.close()
    return row is not None


def auth_failures_since(ip, since_ms):
    """since_ms 이후 이 IP의 로그인/2FA/재확인 실패 횟수와 시도된 계정 이름들."""
    conn = get_db()
    rows = conn.execute('SELECT username FROM audit_log WHERE ts>=? AND source_ip=? AND action IN (?,?,?,?)',
                        (since_ms, ip, *AUTH_FAILURE_ACTIONS)).fetchall()
    conn.close()
    names = list(dict.fromkeys(r['username'] for r in rows if r['username']))
    return len(rows), names


def write_audit(username, action, target=None, details=None, source_ip=None):
    conn = get_db()
    try:
        audit_chain.append(conn, username, action, target, int(time.time() * 1000), source_ip, details)
        conn.commit()
    finally:
        conn.close()
    # Security hardening Phase F: a redundant file trail alongside the DB
    # row, so the security history survives even if infrasight.db itself is
    # ever unavailable/corrupted, and is greppable without a DB client. Local
    # import to keep applog.py dependency-free of storage (no cycle either
    # way) and to avoid paying import cost for callers that never audit.
    from applog import security_logger, safe_log_value
    security_logger.info(
        'user=%s action=%s target=%s ip=%s details=%s',
        safe_log_value(username), safe_log_value(action), safe_log_value(target),
        safe_log_value(source_ip), safe_log_value(details))


def verify_audit_chain():
    conn = get_db()
    try:
        return audit_chain.verify(conn)
    finally:
        conn.close()


def rebaseline_audit_chain():
    conn = get_db()
    try:
        audit_chain.rebaseline(conn)
        conn.commit()
    finally:
        conn.close()


def check_audit_chain():
    """1시간마다(scheduler) -- 감사 로그가 바뀌거나 지워졌으면 이벤트/장애에 위험으로 알린다. 같은 이상은 한 번만."""
    res = verify_audit_chain()
    if res['ok']:
        return res
    sig = json.dumps([res['status'], res['problemCount'], [(p['kind'], p['id']) for p in res['problems']]])
    if get_setting(audit_chain.ALERTED_KEY) != sig:
        set_setting(audit_chain.ALERTED_KEY, sig)
        from applog import security_logger
        security_logger.error('audit chain check failed: %s', sig)
        add_incident('crit', 'InfraSight 보안', 'SECURITY',
                     audit_chain.describe(res) + " -- 보안 화면의 감사 로그에서 확인해주세요")
    return res


def get_credential(device_id, cred_type):
    """Transparently decrypts (directive section 9/31) -- every caller
    (snmp_collector, the SMTP alert dispatcher) just gets the plaintext back
    and never has to know the value is encrypted in the DB."""
    conn = get_db()
    row = conn.execute('SELECT secret FROM credentials WHERE device_id=? AND type=?', (device_id, cred_type)).fetchone()
    conn.close()
    if not row:
        return None
    return secrets_crypto.decrypt(row['secret'])


def set_credential(device_id, cred_type, secret):
    if secret is None:
        return
    conn = get_db()
    conn.execute(
        'INSERT INTO credentials(device_id,type,secret) VALUES (?,?,?) '
        'ON CONFLICT(device_id,type) DO UPDATE SET secret=excluded.secret',
        (device_id, cred_type, secrets_crypto.encrypt(secret)))
    conn.commit()
    conn.close()


def delete_credential(device_id, cred_type):
    """Single-key delete, unlike delete_credentials() (plural) which wipes
    every credential for a device_id -- needed for 5-1's enrollment flow to
    discard a pending/unused TOTP secret without touching anything else."""
    conn = get_db()
    conn.execute('DELETE FROM credentials WHERE device_id=? AND type=?', (device_id, cred_type))
    conn.commit()
    conn.close()


def migrate_credential_encryption():
    """One-time upgrade: encrypts any credential still sitting in the table
    as plaintext from before Phase C. Safe to run every startup -- a value
    that's already a valid Fernet token is left alone (is_encrypted), so this
    never double-encrypts."""
    conn = get_db()
    rows = conn.execute('SELECT device_id, type, secret FROM credentials').fetchall()
    for r in rows:
        if r['secret'] and not secrets_crypto.is_encrypted(r['secret']):
            conn.execute(
                'UPDATE credentials SET secret=? WHERE device_id=? AND type=?',
                (secrets_crypto.encrypt(r['secret']), r['device_id'], r['type']))
    conn.commit()
    conn.close()


def delete_credentials(device_id):
    conn = get_db()
    conn.execute('DELETE FROM credentials WHERE device_id=?', (device_id,))
    conn.commit()
    conn.close()


def migrate_snmp_credentials():
    """One-time move of any SNMP community string still sitting in a device's
    fields JSON into the credentials table, run on every startup (idempotent:
    devices without a 'community' field are untouched). Existing data is
    preserved, not deleted -- it's relocated, and get_credential() falls back
    to the pre-migration default ('public') exactly like the old fields.get()
    did, so snmp_collector's behavior for already-registered switches doesn't
    change."""
    conn = get_db()
    rows = conn.execute("SELECT id, fields FROM devices WHERE mode='snmp'").fetchall()
    for r in rows:
        fields = json.loads(r['fields'])
        if 'community' in fields:
            community = fields.pop('community')
            set_credential(r['id'], 'snmp_community', community)
            conn.execute('UPDATE devices SET fields=? WHERE id=?', (json.dumps(fields), r['id']))
    conn.commit()
    conn.close()


# --------------------------------------------------------------- Phase C --
# Agent token security (directive section 10): the token is looked up by its
# SHA-256 hash, never stored or matched as plaintext. A plain hash (not
# scrypt/bcrypt) is the right tool here -- unlike a user password, an agent
# token is already a full-entropy random value (uuid4().hex[:16] = 64 bits
# from secrets-grade randomness), so there's nothing for a slow KDF to
# protect against that a fast hash doesn't already: nobody can feasibly
# brute-force 64 random bits either way, and a fast hash keeps every agent's
# report (sent every few seconds by every agent) cheap to verify.

def hash_token(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def find_device_by_token(token):
    conn = get_db()
    row = conn.execute('SELECT * FROM devices WHERE token_hash=?', (hash_token(token),)).fetchone()
    conn.close()
    return dict(row, fields=json.loads(row['fields'])) if row else None


def set_device_token_hash(device_id, token):
    conn = get_db()
    conn.execute('UPDATE devices SET token_hash=?, token=NULL WHERE id=?', (hash_token(token), device_id))
    conn.commit()
    conn.close()


def revoke_device_token(device_id):
    conn = get_db()
    conn.execute('UPDATE devices SET token_hash=NULL, token=NULL WHERE id=?', (device_id,))
    conn.commit()
    conn.close()


def migrate_token_hashes():
    """One-time upgrade: any device that still has a plaintext token (every
    device registered before Phase C) gets its hash computed and the
    plaintext cleared. Already-migrated devices (token IS NULL) are skipped,
    so this is safe to run on every startup. This doesn't affect any already
    -deployed InfraSightAgent.exe: the agent only ever SENDS its token, it
    never reads it back from the server, so nothing on the agent side needs
    to change."""
    conn = get_db()
    rows = conn.execute("SELECT id, token FROM devices WHERE token IS NOT NULL AND token != ''").fetchall()
    for r in rows:
        conn.execute('UPDATE devices SET token_hash=?, token=NULL WHERE id=?', (hash_token(r['token']), r['id']))
    conn.commit()
    conn.close()


# --------------------------------------------------------------- Phase 5 --
# Metrics retention/aggregation (directive section 25) and DB backup
# (section 26). Raw samples are cheap and short-lived; the 5m/1h rollups are
# what makes a chart still show real history a week or a year later.

RAW_RETENTION_MS = 3 * 24 * 3600 * 1000        # 3 days of raw per-poll samples
FIVE_MIN_RETENTION_MS = 90 * 24 * 3600 * 1000  # 90 days of 5-minute rollups
ONE_HOUR_RETENTION_MS = 365 * 24 * 3600 * 1000  # 1 year of hourly rollups

FIVE_MIN_MS = 5 * 60 * 1000
ONE_HOUR_MS = 60 * 60 * 1000


def record_metrics(rows):
    """rows: iterable of (device_id, metric, ts_ms, value). Batched into one
    transaction so a full poll tick (several metrics x several devices) is a
    single write instead of one commit per value."""
    rows = [r for r in rows if r[3] is not None]
    if not rows:
        return
    conn = get_db()
    conn.executemany('INSERT INTO metrics_raw(device_id,metric,ts,value) VALUES (?,?,?,?)', rows)
    conn.commit()
    conn.close()


def _aggregate_into(conn, table, bucket_ms, device_id=None, metric=None):
    where = 'WHERE device_id=? AND metric=?' if device_id is not None else ''
    conn.execute(f'''
        INSERT INTO {table}(device_id, metric, bucket_ts, avg_value, min_value, max_value, sample_count)
        SELECT device_id, metric, (ts/{bucket_ms})*{bucket_ms} AS bucket_ts,
               AVG(value), MIN(value), MAX(value), COUNT(*)
        FROM metrics_raw {where}
        GROUP BY device_id, metric, bucket_ts
        ON CONFLICT(device_id, metric, bucket_ts) DO UPDATE SET
            avg_value=excluded.avg_value, min_value=excluded.min_value,
            max_value=excluded.max_value, sample_count=excluded.sample_count
    ''', (device_id, metric) if device_id is not None else ())


# 4-3: NetFlow/sFlow flow buckets. 14 days at 1-minute resolution is enough
# for the "기간별 트래픽 그래프" range options (1h/6h/24h/7d) without the
# unbounded growth a raw per-flow table would risk under real traffic.
FLOW_RETENTION_MS = 14 * 24 * 3600 * 1000
FLOW_BUCKET_MS = 60 * 1000


def record_flow_bandwidth(rows):
    """rows: iterable of (device_id, bucket_ts, bytes_total, packets_total).
    Each bucket is flushed exactly once by collector/flow_listener.py (its
    in-memory buffer for a minute is cleared right after flushing it), so a
    plain overwrite-on-conflict is correct here -- this isn't meant to
    accumulate across repeated calls for the same bucket, unlike the
    exporter upsert below."""
    if not rows:
        return
    conn = get_db()
    conn.executemany('''
        INSERT INTO flow_bandwidth_1m(device_id, bucket_ts, bytes_total, packets_total)
        VALUES (?,?,?,?)
        ON CONFLICT(device_id, bucket_ts) DO UPDATE SET
            bytes_total=excluded.bytes_total, packets_total=excluded.packets_total
    ''', rows)
    conn.commit()
    conn.close()


def record_flow_protocols(rows):
    """rows: iterable of (device_id, bucket_ts, protocol, bytes_total, packets_total)."""
    if not rows:
        return
    conn = get_db()
    conn.executemany('''
        INSERT INTO flow_protocol_1m(device_id, bucket_ts, protocol, bytes_total, packets_total)
        VALUES (?,?,?,?,?)
        ON CONFLICT(device_id, bucket_ts, protocol) DO UPDATE SET
            bytes_total=excluded.bytes_total, packets_total=excluded.packets_total
    ''', rows)
    conn.commit()
    conn.close()


def record_flow_top_pairs(rows):
    """rows: iterable of (device_id, bucket_ts, src_ip, dst_ip, bytes_total, packets_total)."""
    if not rows:
        return
    conn = get_db()
    conn.executemany('''
        INSERT INTO flow_top_pairs_1m(device_id, bucket_ts, src_ip, dst_ip, bytes_total, packets_total)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(device_id, bucket_ts, src_ip, dst_ip) DO UPDATE SET
            bytes_total=excluded.bytes_total, packets_total=excluded.packets_total
    ''', rows)
    conn.commit()
    conn.close()


def record_flow_exporters(rows):
    """rows: iterable of (exporter_ip, protocol, last_seen_at, record_count).
    Batched once per flush cycle (not once per packet) by flow_listener.py --
    record_count accumulates (an exporter sends many packets over time);
    first_seen_at is set only on the row's first-ever insert, never touched
    again."""
    if not rows:
        return
    conn = get_db()
    conn.executemany('''
        INSERT INTO flow_exporters(exporter_ip, protocol, first_seen_at, last_seen_at, record_count)
        VALUES (?,?,?,?,?)
        ON CONFLICT(exporter_ip) DO UPDATE SET
            protocol=excluded.protocol, last_seen_at=excluded.last_seen_at,
            record_count=record_count+excluded.record_count
    ''', [(ip, proto, last_seen, last_seen, cnt) for ip, proto, last_seen, cnt in rows])
    conn.commit()
    conn.close()


def record_flow_parse_errors(rows):
    """rows: iterable of (exporter_ip, protocol, last_seen_at, error_count,
    last_error). Same batched-once-per-flush-cycle pattern as
    record_flow_exporters -- error_count accumulates, last_error is
    overwritten with whichever error this flush cycle saw last (good enough
    for "what's currently going wrong", not meant as a full error log)."""
    if not rows:
        return
    conn = get_db()
    conn.executemany('''
        INSERT INTO flow_parse_errors(exporter_ip, protocol, first_seen_at, last_seen_at, error_count, last_error)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(exporter_ip, protocol) DO UPDATE SET
            last_seen_at=excluded.last_seen_at, error_count=error_count+excluded.error_count,
            last_error=excluded.last_error
    ''', [(ip, proto, last_seen, last_seen, cnt, err) for ip, proto, last_seen, cnt, err in rows])
    conn.commit()
    conn.close()


def pc_watch_save(pc_id, key, kind, level, title, detail, ts):
    """저장 -> 아직 확인하지 않은 상태인지. 확인한 뒤의 일이면 다시 "확인 안 함"으로 돌아간다. 늦게 온 예전 기록은 횟수만 더한다."""
    conn = get_db()
    try:
        r = conn.execute('SELECT last_ts, ack_at FROM pc_watch WHERE pc_id=? AND key=?', (pc_id, key)).fetchone()
        if not r:
            conn.execute('INSERT INTO pc_watch(pc_id,key,kind,level,title,detail,first_ts,last_ts) VALUES (?,?,?,?,?,?,?,?)', (pc_id, key, kind, level, title, detail, ts, ts))
            ack = None
        else:
            ack = r['ack_at'] if r['ack_at'] and ts <= r['ack_at'] else None
            if ts >= r['last_ts']:
                conn.execute('UPDATE pc_watch SET level=?, title=?, detail=?, last_ts=?, count=count+1, ack_at=?, ack_by=CASE WHEN ? IS NULL THEN NULL ELSE ack_by END '
                             'WHERE pc_id=? AND key=?', (level, title, detail, ts, ack, ack, pc_id, key))
            else:
                conn.execute('UPDATE pc_watch SET count=count+1, first_ts=MIN(first_ts,?) WHERE pc_id=? AND key=?', (ts, pc_id, key))
                ack = 1                     # 더 새로운 판정이 이미 있다 -- 예전 기록으로 다시 알리지 않는다
        conn.commit()
        return ack is None
    finally:
        conn.close()


def pc_watch_list(since_ms, limit=5000):
    conn = get_db()
    try:
        return [dict(r) for r in conn.execute('SELECT * FROM pc_watch WHERE last_ts>=? ORDER BY last_ts DESC LIMIT ?', (since_ms, limit))]
    finally:
        conn.close()


def pc_watch_ack(pc_id, key, by, ts):
    conn = get_db()
    try:
        n = conn.execute('UPDATE pc_watch SET ack_at=?, ack_by=? WHERE pc_id=? AND key=? AND ack_at IS NULL', (ts, by, pc_id, key)).rowcount
        conn.commit()
        return n > 0
    finally:
        conn.close()


def threat_list_save(source, nets, note, fetched_at):
    conn = get_db()
    try:
        conn.execute('INSERT OR REPLACE INTO threat_lists(source,fetched_at,count,nets,note) VALUES (?,?,?,?,?)', (source, fetched_at, len(nets), '\n'.join(nets), note))
        conn.commit()
    finally:
        conn.close()


def threat_list_delete(source):
    conn = get_db()
    try:
        conn.execute('DELETE FROM threat_lists WHERE source=?', (source,))
        conn.commit()
    finally:
        conn.close()


def threat_lists():
    """{목록: [네트워크, ...]}"""
    conn = get_db()
    try:
        return {r['source']: r['nets'].split('\n') for r in conn.execute('SELECT source, nets FROM threat_lists') if r['nets']}
    finally:
        conn.close()


def threat_list_heads():
    conn = get_db()
    try:
        return [dict(r) for r in conn.execute('SELECT source, fetched_at, count FROM threat_lists')]
    finally:
        conn.close()


def threat_list_text(source):
    conn = get_db()
    try:
        r = conn.execute('SELECT note FROM threat_lists WHERE source=?', (source,)).fetchone()
        return (r['note'] if r else None) or ''
    finally:
        conn.close()


def threat_hits_save(rows):
    """[(내부 IP, 악성 IP, 값)] 저장 -> {(내부 IP, 악성 IP): 저장하기 전의 마지막 보낸 시각}"""
    before = {}
    conn = get_db()
    try:
        for local, remote, v in rows:
            r = conn.execute('SELECT last_sent FROM threat_hits WHERE local_ip=? AND remote_ip=?', (local, remote)).fetchone()
            before[(local, remote)] = r['last_sent'] if r else None
            conn.execute("""INSERT INTO threat_hits(local_ip,remote_ip,source,via,detail,bytes,first_seen,last_seen,last_sent) VALUES (?,?,?,?,?,?,?,?,?)
                ON CONFLICT(local_ip,remote_ip) DO UPDATE SET source=excluded.source, via=excluded.via, detail=COALESCE(excluded.detail,detail),
                bytes=bytes+excluded.bytes, last_seen=excluded.last_seen, last_sent=COALESCE(excluded.last_sent,last_sent)""",
                         (local, remote, v['source'], v['via'], v['detail'], v['bytes'], v['first'], v['last'], v['last'] if v['sent'] else None))
        conn.commit()
    finally:
        conn.close()
    return before


def threat_hits(since_ms):
    conn = get_db()
    try:
        return [dict(r) for r in conn.execute('SELECT * FROM threat_hits WHERE last_seen>=? ORDER BY last_seen DESC LIMIT 5000', (since_ms,))]
    finally:
        conn.close()


def run_flow_retention():
    """Purges flow_*_1m rows (and exporters not heard from in a while) past
    FLOW_RETENTION_MS. Called from the same daily cron as
    run_metrics_retention() -- no separate schedule needed."""
    now = int(time.time() * 1000)
    cutoff = now - FLOW_RETENTION_MS
    conn = get_db()
    try:
        conn.execute('DELETE FROM flow_bandwidth_1m WHERE bucket_ts < ?', (cutoff,))
        conn.execute('DELETE FROM flow_protocol_1m WHERE bucket_ts < ?', (cutoff,))
        conn.execute('DELETE FROM flow_top_pairs_1m WHERE bucket_ts < ?', (cutoff,))
        conn.execute('DELETE FROM flow_exporters WHERE last_seen_at < ?', (cutoff,))
        conn.execute('DELETE FROM flow_parse_errors WHERE last_seen_at < ?', (cutoff,))
        conn.execute('DELETE FROM threat_hits WHERE last_seen < ?', (now - 90 * 86400000,))
        conn.commit()
    finally:
        conn.close()


# 2-6: discovery scan history. 90 days is plenty for "did I already scan
# this range recently" context without keeping it forever.
DISCOVERY_SCAN_RETENTION_MS = 90 * 24 * 3600 * 1000


def save_discovery_scan(range_text, requested_by, started_at, finished_at, host_count, results):
    """results: the same list api_discovery_scan already builds for the HTTP
    response ({ip, hostname, latencyMs, guessedType, alreadyRegistered}) --
    persisted as-is rather than re-derived, so the history shows exactly
    what the user saw at the time. Returns the new scan's id."""
    conn = get_db()
    cur = conn.execute(
        'INSERT INTO discovery_scans(range_text,requested_by,started_at,finished_at,host_count,found_count) '
        'VALUES (?,?,?,?,?,?)',
        (range_text, requested_by, started_at, finished_at, host_count, len(results)))
    scan_id = cur.lastrowid
    if results:
        conn.executemany(
            'INSERT INTO discovery_scan_results(scan_id,ip,hostname,latency_ms,guessed_type,already_registered) '
            'VALUES (?,?,?,?,?,?)',
            [(scan_id, r['ip'], r.get('hostname'), r.get('latencyMs'), r.get('guessedType'),
              1 if r.get('alreadyRegistered') else 0) for r in results])
    conn.commit()
    conn.close()
    return scan_id


def load_discovery_scans(limit=20):
    conn = get_db()
    rows = conn.execute(
        'SELECT id,range_text,requested_by,started_at,finished_at,host_count,found_count '
        'FROM discovery_scans ORDER BY started_at DESC LIMIT ?', (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def load_discovery_scan_detail(scan_id):
    conn = get_db()
    scan = conn.execute('SELECT * FROM discovery_scans WHERE id=?', (scan_id,)).fetchone()
    if not scan:
        conn.close()
        return None
    results = conn.execute(
        'SELECT ip,hostname,latency_ms,guessed_type,already_registered FROM discovery_scan_results '
        'WHERE scan_id=? ORDER BY ip', (scan_id,)
    ).fetchall()
    conn.close()
    out = dict(scan)
    out['results'] = [dict(r) for r in results]
    return out


def run_discovery_retention():
    cutoff = int(time.time() * 1000) - DISCOVERY_SCAN_RETENTION_MS
    conn = get_db()
    try:
        old_ids = [r['id'] for r in conn.execute(
            'SELECT id FROM discovery_scans WHERE started_at < ?', (cutoff,)).fetchall()]
        if old_ids:
            placeholders = ','.join('?' * len(old_ids))
            conn.execute(f'DELETE FROM discovery_scan_results WHERE scan_id IN ({placeholders})', old_ids)
            conn.execute(f'DELETE FROM discovery_scans WHERE id IN ({placeholders})', old_ids)
            conn.commit()
    finally:
        conn.close()


def load_flow_status():
    """Every exporter ever heard from, each annotated with whichever
    registered device (any category) has a matching IP -- the runtime
    answer to "which of my devices actually support/are configured for
    NetFlow/sFlow", independent of whether it's even a registered device.

    신규 기능(2026-10-16, "파싱 오류를 명확히 표시"): parseErrorCount/
    lastParseError를 같이 내려줌 -- 성공적으로 파싱된 적이 한 번도 없는
    exporter(완전히 잘못된 패킷만 보내서 flow_exporters에는 행이 전혀
    없는 경우)도 flow_parse_errors 쪽에만 있으면 여기 그대로 나타나도록
    (exporter_ip, protocol) 기준으로 두 테이블을 합친다 -- 이전엔 로그
    파일을 직접 열어야만 알 수 있던 정보."""
    conn = get_db()
    exp_rows = conn.execute('SELECT * FROM flow_exporters').fetchall()
    err_rows = conn.execute('SELECT * FROM flow_parse_errors').fetchall()
    conn.close()
    devices_by_ip = {d['ip']: d for d in load_devices() if d.get('ip')}
    exp_by_key = {(r['exporter_ip'], r['protocol']): r for r in exp_rows}
    err_by_key = {(r['exporter_ip'], r['protocol']): r for r in err_rows}
    out = []
    for key in sorted(set(exp_by_key) | set(err_by_key)):
        exporter_ip, protocol = key
        e, err = exp_by_key.get(key), err_by_key.get(key)
        d = devices_by_ip.get(exporter_ip)
        last_seen = max(v for v in (e['last_seen_at'] if e else None, err['last_seen_at'] if err else None) if v is not None)
        out.append({
            'exporterIp': exporter_ip, 'protocol': protocol,
            'firstSeenAt': (e or err)['first_seen_at'], 'lastSeenAt': last_seen,
            'recordCount': e['record_count'] if e else 0,
            'parseErrorCount': err['error_count'] if err else 0,
            'lastParseError': err['last_error'] if err else None,
            'deviceId': d['id'] if d else None, 'deviceName': d['name'] if d else None,
        })
    out.sort(key=lambda r: r['lastSeenAt'], reverse=True)
    return out


def load_flow_summary(device_id, since_ms):
    conn = get_db()
    q = 'SELECT COALESCE(SUM(bytes_total),0) b, COALESCE(SUM(packets_total),0) p FROM flow_bandwidth_1m WHERE bucket_ts >= ?'
    params = [since_ms]
    if device_id:
        q += ' AND device_id=?'
        params.append(device_id)
    row = conn.execute(q, params).fetchone()
    conn.close()
    return {'bytesTotal': row['b'], 'packetsTotal': row['p']}


def load_flow_timeseries(device_id, since_ms, bucket_ms=FLOW_BUCKET_MS):
    """bucket_ms lets the caller pick a coarser resolution for a longer
    range (e.g. hourly buckets over 7 days) so the chart isn't handed
    thousands of 1-minute points."""
    conn = get_db()
    q = f'''SELECT (bucket_ts/{bucket_ms})*{bucket_ms} AS b, SUM(bytes_total) bytes, SUM(packets_total) packets
            FROM flow_bandwidth_1m WHERE bucket_ts >= ?'''
    params = [since_ms]
    if device_id:
        q += ' AND device_id=?'
        params.append(device_id)
    q += ' GROUP BY b ORDER BY b'
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [{'ts': r['b'], 'bytes': r['bytes'], 'packets': r['packets']} for r in rows]


def load_flow_protocols(device_id, since_ms):
    conn = get_db()
    q = 'SELECT protocol, SUM(bytes_total) bytes, SUM(packets_total) packets FROM flow_protocol_1m WHERE bucket_ts >= ?'
    params = [since_ms]
    if device_id:
        q += ' AND device_id=?'
        params.append(device_id)
    q += ' GROUP BY protocol ORDER BY bytes DESC'
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [{'protocol': r['protocol'], 'bytes': r['bytes'], 'packets': r['packets']} for r in rows]


def load_flow_top_pairs(device_id, since_ms, limit=10):
    conn = get_db()
    q = '''SELECT src_ip, dst_ip, SUM(bytes_total) bytes, SUM(packets_total) packets
           FROM flow_top_pairs_1m WHERE bucket_ts >= ?'''
    params = [since_ms]
    if device_id:
        q += ' AND device_id=?'
        params.append(device_id)
    q += ' GROUP BY src_ip, dst_ip ORDER BY bytes DESC LIMIT ?'
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [{'srcIp': r['src_ip'], 'dstIp': r['dst_ip'], 'bytes': r['bytes'], 'packets': r['packets']} for r in rows]


def run_metrics_retention():
    """Rolls the currently-buffered raw samples up into the 5m/1h tables
    (idempotent -- re-aggregating an already-aggregated bucket just overwrites
    it with the same numbers), then purges anything past its tier's retention
    window. Intended to run once a day; safe to run more often too."""
    now = int(time.time() * 1000)
    conn = get_db()
    try:
        # 장비·항목별로 따로 커밋한다 -- 예전엔 3일 치 raw 전체(운영 약 80만
        # 행)를 한 트랜잭션으로 집계/삭제해 쓰기 잠금을 15초 넘게 잡았고,
        # 그동안 수집 스레드가 "database is locked"로 실패해 매일 03:10에
        # 수집이 끊기고 supervisor가 백엔드를 강제 재시작하기도 했다
        # (운영 2026-11-22). 잘게 나누면 트랜잭션마다 짧아 수집 쓰기가
        # 그 사이사이에 들어갈 수 있다. (device_id, metric, ts) 인덱스를 탄다.
        series = conn.execute('SELECT DISTINCT device_id, metric FROM metrics_raw').fetchall()
        raw_cutoff = now - RAW_RETENTION_MS
        for device_id, metric in series:
            _aggregate_into(conn, 'metrics_5m', FIVE_MIN_MS, device_id, metric)
            _aggregate_into(conn, 'metrics_1h', ONE_HOUR_MS, device_id, metric)
            conn.execute('DELETE FROM metrics_raw WHERE device_id=? AND metric=? AND ts < ?',
                         (device_id, metric, raw_cutoff))
            conn.commit()
        conn.execute('DELETE FROM metrics_5m WHERE bucket_ts < ?', (now - FIVE_MIN_RETENTION_MS,))
        conn.execute('DELETE FROM metrics_1h WHERE bucket_ts < ?', (now - ONE_HOUR_RETENTION_MS,))
        conn.commit()
    finally:
        conn.close()


# Code review pass, finding #3: metrics had a retention policy; incidents
# and audit_log never did, so both grow without bound for as long as the
# app runs. An *open* incident is still something someone needs to act on
# no matter how old it is, so only resolved/ack'd ones are ever purged here
# -- audit_log has no such "still needs attention" concept, so it's purged
# by age alone.
INCIDENT_RETENTION_DAYS = 90
AUDIT_LOG_RETENTION_DAYS = 365
# device_access_log(장비 syslog 기반 접속 기록)도 같은 "아직 조치할 일이
# 남았는지"라는 개념이 없어 나이로만 지운다는 점에서 audit_log와 같은
# 종류지만, 등록된 모든 장비의 로그인/로그아웃마다 한 행씩 쌓여(사람이
# 직접 하는 관리자 작업보다 훨씬 자주 발생) audit_log보다 훨씬 빨리
# 불어날 수 있어 더 짧은 보존 기간을 둠.
DEVICE_ACCESS_LOG_RETENTION_DAYS = 180


def run_incident_retention():
    now = int(time.time() * 1000)
    incident_cutoff = now - INCIDENT_RETENTION_DAYS * 86400 * 1000
    audit_cutoff = now - AUDIT_LOG_RETENTION_DAYS * 86400 * 1000
    access_log_cutoff = now - DEVICE_ACCESS_LOG_RETENTION_DAYS * 86400 * 1000
    conn = get_db()
    try:
        conn.execute("DELETE FROM incidents WHERE status!='open' AND ts<?", (incident_cutoff,))
        audit_chain.prune(conn, audit_cutoff)
        conn.execute('DELETE FROM device_access_log WHERE ts<?', (access_log_cutoff,))
        conn.commit()
    finally:
        conn.close()


def load_metric_history(device_id, metric, granularity='raw', since_ms=None, limit=500):
    """granularity: 'raw' | '5m' | '1h'. Returns rows oldest-first as
    {ts, value} (raw) or {ts, avg, min, max} (rollups)."""
    conn = get_db()
    try:
        if granularity == 'raw':
            q = 'SELECT ts, value FROM metrics_raw WHERE device_id=? AND metric=?'
            params = [device_id, metric]
            if since_ms:
                q += ' AND ts >= ?'; params.append(since_ms)
            q += ' ORDER BY ts DESC LIMIT ?'; params.append(limit)
            rows = conn.execute(q, params).fetchall()
            return [{'ts': r['ts'], 'value': r['value']} for r in reversed(rows)]
        table = 'metrics_5m' if granularity == '5m' else 'metrics_1h'
        q = f'SELECT bucket_ts, avg_value, min_value, max_value FROM {table} WHERE device_id=? AND metric=?'
        params = [device_id, metric]
        if since_ms:
            q += ' AND bucket_ts >= ?'; params.append(since_ms)
        q += ' ORDER BY bucket_ts DESC LIMIT ?'; params.append(limit)
        rows = conn.execute(q, params).fetchall()
        return [{'ts': r['bucket_ts'], 'avg': r['avg_value'], 'min': r['min_value'], 'max': r['max_value']}
                for r in reversed(rows)]
    finally:
        conn.close()


def create_report_schedule(name, frequency, report_type, fmt, device_id, group_name, recipients, created_by):
    conn = get_db()
    now = int(time.time() * 1000)
    cur = conn.execute(
        'INSERT INTO report_schedules(name,frequency,report_type,format,device_id,group_name,recipients,enabled,created_at,created_by) '
        'VALUES (?,?,?,?,?,?,?,1,?,?)',
        (name, frequency, report_type, fmt, device_id, group_name, json.dumps(recipients), now, created_by))
    schedule_id = cur.lastrowid
    conn.commit()
    conn.close()
    return schedule_id


def load_report_schedules():
    conn = get_db()
    rows = conn.execute('SELECT * FROM report_schedules ORDER BY created_at DESC').fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d['recipients'] = json.loads(d['recipients'])
        out.append(d)
    return out


def get_report_schedule(schedule_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM report_schedules WHERE id=?', (schedule_id,)).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d['recipients'] = json.loads(d['recipients'])
    return d


def set_report_schedule_enabled(schedule_id, enabled):
    conn = get_db()
    conn.execute('UPDATE report_schedules SET enabled=? WHERE id=?', (1 if enabled else 0, schedule_id))
    conn.commit()
    conn.close()


def delete_report_schedule(schedule_id):
    conn = get_db()
    conn.execute('DELETE FROM report_schedules WHERE id=?', (schedule_id,))
    conn.execute('DELETE FROM report_delivery_log WHERE schedule_id=?', (schedule_id,))
    conn.commit()
    conn.close()


def update_report_schedule_last_run(schedule_id, run_at, status):
    conn = get_db()
    conn.execute('UPDATE report_schedules SET last_run_at=?, last_run_status=? WHERE id=?', (run_at, status, schedule_id))
    conn.commit()
    conn.close()


def record_report_delivery(schedule_id, run_at, status, error, attempts):
    conn = get_db()
    conn.execute(
        'INSERT INTO report_delivery_log(schedule_id,run_at,status,error,attempts) VALUES (?,?,?,?,?)',
        (schedule_id, run_at, status, error, attempts))
    conn.commit()
    conn.close()


def record_email_alert(ts, severity, source, message, recipient, status, error, attempts):
    conn = get_db()
    conn.execute(
        'INSERT INTO email_alert_log(ts,severity,source,message,recipient,status,error,attempts) VALUES (?,?,?,?,?,?,?,?)',
        (ts, severity, source, message, recipient, status, error, attempts))
    conn.commit()
    conn.close()


def load_email_alert_log(limit=50):
    conn = get_db()
    rows = conn.execute('SELECT * FROM email_alert_log ORDER BY ts DESC LIMIT ?', (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# 알림 재시도 큐 -- pending_alert_retries 테이블 설명은 그 CREATE TABLE 바로
# 위 주석 참고. destination을 저장하지 않고 재시도 시점에 매번 현재 설정을
# 다시 읽어오는 이유: kakao 같은 채널은 destination이 토큰까지 포함한 설정
# dict 전체라, 큐에 넣은 뒤 사용자가 설정을 바꾸면(토큰 재발급 등) 저장해둔
# destination이 바로 낡은 값이 되기 때문 -- 매번 현재 설정으로 재시도하는
# 쪽이 "몇 분 전 토큰으로 계속 실패"보다 안전하다.
ALERT_RETRY_BACKOFF_MIN = [2, 10, 30]  # 분 단위, 시도 실패마다 다음 지연
ALERT_RETRY_MAX_ATTEMPTS = len(ALERT_RETRY_BACKOFF_MIN)


def enqueue_alert_retry(channel, severity, source, message, error):
    now = int(time.time() * 1000)
    next_at = now + ALERT_RETRY_BACKOFF_MIN[0] * 60000
    conn = get_db()
    conn.execute(
        'INSERT INTO pending_alert_retries(created_at,channel,severity,source,message,attempts,next_attempt_at,last_error) '
        'VALUES (?,?,?,?,?,0,?,?)',
        (now, channel, severity, source, message, next_at, error))
    conn.commit()
    conn.close()


def load_due_alert_retries():
    now = int(time.time() * 1000)
    conn = get_db()
    rows = conn.execute('SELECT * FROM pending_alert_retries WHERE next_attempt_at<=? ORDER BY id', (now,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_alert_retry(retry_id):
    conn = get_db()
    conn.execute('DELETE FROM pending_alert_retries WHERE id=?', (retry_id,))
    conn.commit()
    conn.close()


def bump_alert_retry(retry_id, attempts, error):
    now = int(time.time() * 1000)
    backoff_idx = min(attempts, len(ALERT_RETRY_BACKOFF_MIN) - 1)
    next_at = now + ALERT_RETRY_BACKOFF_MIN[backoff_idx] * 60000
    conn = get_db()
    conn.execute(
        'UPDATE pending_alert_retries SET attempts=?, next_attempt_at=?, last_error=? WHERE id=?',
        (attempts, next_at, error, retry_id))
    conn.commit()
    conn.close()


def load_report_delivery_log(schedule_id=None, limit=50):
    conn = get_db()
    q = 'SELECT * FROM report_delivery_log'
    params = []
    if schedule_id is not None:
        q += ' WHERE schedule_id=?'
        params.append(schedule_id)
    q += ' ORDER BY run_at DESC LIMIT ?'
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------- 3-4 --
def create_public_service(label, device_id, description):
    conn = get_db()
    now = int(time.time() * 1000)
    max_order = conn.execute('SELECT COALESCE(MAX(display_order),0) m FROM public_services').fetchone()['m']
    cur = conn.execute(
        'INSERT INTO public_services(label,device_id,description,enabled,display_order,created_at) VALUES (?,?,?,0,?,?)',
        (label, device_id, description, max_order + 1, now))
    service_id = cur.lastrowid
    conn.commit()
    conn.close()
    return service_id


def load_public_services():
    """Full rows, device_id included -- for the AUTHENTICATED admin
    management screen only. The public-facing serialization that strips
    device_id/label-adjacent internals lives in collector/public_status.py,
    never here."""
    conn = get_db()
    rows = conn.execute('SELECT * FROM public_services ORDER BY display_order').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_public_service(service_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM public_services WHERE id=?', (service_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def update_public_service(service_id, label=None, description=None, enabled=None, display_order=None):
    conn = get_db()
    row = conn.execute('SELECT * FROM public_services WHERE id=?', (service_id,)).fetchone()
    if not row:
        conn.close()
        return False
    d = dict(row)
    conn.execute(
        'UPDATE public_services SET label=?, description=?, enabled=?, display_order=? WHERE id=?',
        (label if label is not None else d['label'],
         description if description is not None else d['description'],
         (1 if enabled else 0) if enabled is not None else d['enabled'],
         display_order if display_order is not None else d['display_order'],
         service_id))
    conn.commit()
    conn.close()
    return True


def delete_public_service(service_id):
    conn = get_db()
    conn.execute('DELETE FROM public_services WHERE id=?', (service_id,))
    conn.execute('UPDATE public_announcements SET service_id=NULL WHERE service_id=?', (service_id,))
    conn.commit()
    conn.close()


def create_public_announcement(service_id, title, body, status, created_by):
    conn = get_db()
    now = int(time.time() * 1000)
    cur = conn.execute(
        'INSERT INTO public_announcements(service_id,title,body,status,created_at,created_by) VALUES (?,?,?,?,?,?)',
        (service_id, title, body, status, now, created_by))
    ann_id = cur.lastrowid
    conn.commit()
    conn.close()
    return ann_id


def update_public_announcement(ann_id, body=None, status=None):
    """Appends the progress of an ongoing incident (조사 중 -> 확인됨 ->
    모니터링 중 -> 해결됨) on the SAME announcement row rather than creating
    a new one each time -- resolved_at is stamped the moment status is set
    to 'resolved', same one-way transition the internal incidents table
    uses for its own resolved_at."""
    conn = get_db()
    row = conn.execute('SELECT * FROM public_announcements WHERE id=?', (ann_id,)).fetchone()
    if not row:
        conn.close()
        return False
    d = dict(row)
    new_status = status if status is not None else d['status']
    resolved_at = d['resolved_at']
    if new_status == 'resolved' and not resolved_at:
        resolved_at = int(time.time() * 1000)
    conn.execute(
        'UPDATE public_announcements SET body=?, status=?, resolved_at=? WHERE id=?',
        (body if body is not None else d['body'], new_status, resolved_at, ann_id))
    conn.commit()
    conn.close()
    return True


def delete_public_announcement(ann_id):
    conn = get_db()
    conn.execute('DELETE FROM public_announcements WHERE id=?', (ann_id,))
    conn.commit()
    conn.close()


def load_public_announcements(service_id=None, limit=50):
    conn = get_db()
    q = 'SELECT * FROM public_announcements'
    params = []
    if service_id is not None:
        q += ' WHERE service_id=?'
        params.append(service_id)
    q += ' ORDER BY created_at DESC LIMIT ?'
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def summarize_metric_range(device_id, metric, start_ms, end_ms):
    """One (avg, max, sampleCount) summary for a metric over [start_ms,
    end_ms) -- for 3-2's 자원 사용률 보고서, which wants "평균/최대 사용률
    for the period" per device, not a time series. Tries metrics_1h first
    (cheapest, and the only tier retention guarantees survives for an
    older/longer report range), falls back to metrics_5m, then metrics_raw,
    returning None only if genuinely no data exists at any tier -- a device
    registered mid-period, or one that's been offline the whole time, is
    exactly when that matters."""
    conn = get_db()
    try:
        for table, is_rollup in (('metrics_1h', True), ('metrics_5m', True), ('metrics_raw', False)):
            ts_col = 'bucket_ts' if is_rollup else 'ts'
            if is_rollup:
                row = conn.execute(
                    f'SELECT AVG(avg_value) a, MAX(max_value) m, SUM(sample_count) c FROM {table} '
                    f'WHERE device_id=? AND metric=? AND {ts_col}>=? AND {ts_col}<?',
                    (device_id, metric, start_ms, end_ms)).fetchone()
            else:
                row = conn.execute(
                    f'SELECT AVG(value) a, MAX(value) m, COUNT(*) c FROM {table} '
                    f'WHERE device_id=? AND metric=? AND {ts_col}>=? AND {ts_col}<?',
                    (device_id, metric, start_ms, end_ms)).fetchone()
            if row and row['c']:
                return {'avg': row['a'], 'max': row['m'], 'sampleCount': row['c']}
        return None
    finally:
        conn.close()


# Data backup pass: the single knob for "최근 N일간 백업 유지" -- both the
# daily scheduled job (collector/scheduler.py's _run_backup_job) and the
# manual "지금 백업" admin button (server.py's /api/system/backup) call
# backup_database with this instead of their own literal, so there's one
# place to change the retention window rather than two that could drift out
# of sync with each other.
#
# 2nd-dev-pass finding #5: this used to be BACKUP_RETENTION_COUNT=14, a
# "keep the latest 14 files" count -- which only equals "14 days" if backup
# runs exactly once a day. The manual "지금 백업" button shares this same
# cleanup, so a few manual backups taken between daily runs silently pushed
# older-but-still-recent daily backups out of the window early. Retention is
# now based on each file's actual age, matching what the comment (and the
# 2nd-dev-pass spec's "최근 30일 검토") always said it did.
BACKUP_RETENTION_DAYS = 30


def backup_database(backup_dir, keep_days=BACKUP_RETENTION_DAYS):
    """Uses sqlite3's own backup API (not a raw file copy) so a backup taken
    while the collector thread is mid-write is still a consistent snapshot.
    Deletes backup files older than `keep_days`, regardless of how many
    accumulated in that window (daily cron + any manual ones).

    Phase F addition: runs PRAGMA integrity_check on the freshly-written copy
    before trusting it. A backup that never gets restored until the day it's
    actually needed is the worst time to discover it was silently corrupt --
    a failed check here deletes that copy and raises, so the caller's normal
    failure path (BACKUP_FAILURE audit entry / incident) fires instead of a
    bad file quietly sitting in the rotation."""
    os.makedirs(backup_dir, exist_ok=True)
    stamp = time.strftime('%Y-%m-%d_%H%M%S')
    dest_path = os.path.join(backup_dir, f'infrasight_{stamp}.db')
    src = sqlite3.connect(DB_PATH)
    try:
        dest = sqlite3.connect(dest_path)
        try:
            src.backup(dest)
            result = dest.execute('PRAGMA integrity_check').fetchone()[0]
            if result != 'ok':
                raise sqlite3.DatabaseError(f'backup integrity_check failed: {result}')
        finally:
            dest.close()
    except Exception:
        if os.path.exists(dest_path):
            try:
                os.remove(dest_path)
            except OSError:
                pass
        raise
    finally:
        src.close()
    prune_backups(backup_dir, keep_days)
    return dest_path


# 백업 폴더 전체 용량 상한(사용자 요청 2026-12-03 "몇 달 후에도 접속 가능한지"
# 확인 중 추가): 30일 보관만으로는 DB 크기(현장 약 220MB) x (매일 1개 + 패치마다
# 1개)라 늘 7~8GB, 패치를 많이 한 달엔 이 PC처럼 19GB까지 찼다 -- 디스크가 작은
# 현장 PC에선 디스크를 채워 InfraSight 자체가 멈출 수 있다. 최신 것부터 세어
# 상한을 넘는 오래된 백업은 지우되, 최신 BACKUP_MIN_KEEP개는 용량과 무관하게 남긴다.
BACKUP_MAX_TOTAL_BYTES = 10 * 1024 ** 3
BACKUP_MIN_KEEP = 3


def prune_backups(backup_dir, keep_days=BACKUP_RETENTION_DAYS, max_total_bytes=BACKUP_MAX_TOTAL_BYTES,
                  min_keep=BACKUP_MIN_KEEP):
    """keep_days보다 오래된 백업과, 최신부터 합산해 max_total_bytes를 넘는 백업을
    지운다(최신 min_keep개는 항상 남김). 지운 파일 이름 목록을 돌려준다."""
    files = []
    for f in os.listdir(backup_dir):
        if not (f.startswith('infrasight_') and f.endswith('.db')):
            continue
        path = os.path.join(backup_dir, f)
        try:
            files.append((os.path.getmtime(path), os.path.getsize(path), f, path))
        except OSError:
            pass
    files.sort(reverse=True)  # 최신 먼저
    cutoff = time.time() - keep_days * 86400
    removed = []
    total = 0
    for i, (mtime, size, name, path) in enumerate(files):
        total += size
        if i >= min_keep and (mtime < cutoff or total > max_total_bytes):
            try:
                os.remove(path)
                removed.append(name)
            except OSError:
                pass
    return removed


def list_backups(backup_dir):
    if not os.path.isdir(backup_dir):
        return []
    out = []
    for f in os.listdir(backup_dir):
        if not (f.startswith('infrasight_') and f.endswith('.db')):
            continue
        path = os.path.join(backup_dir, f)
        try:
            stat = os.stat(path)
        except OSError:
            continue
        out.append({'file': f, 'sizeBytes': stat.st_size, 'mtime': int(stat.st_mtime * 1000)})
    out.sort(key=lambda b: b['mtime'], reverse=True)
    return out


def restore_database(backup_dir, filename):
    """Bug fixed 2026-10-16: backup_database() existed, but nothing ever read
    a backup back in -- restoring meant stopping the server and manually
    swapping the .db file. Uses sqlite3's backup() API the same direction
    backup_database() does (just source/dest swapped): copies the chosen
    file's pages into the live DB in place, which stays safe even while the
    collector thread pool is mid-poll (SQLite's own locking covers a brief
    writer conflict -- the accepted cost already noted on get_db(), not a
    new one; this only ever runs for a rare, deliberate admin action).

    filename is validated against list_backups()'s own naming convention and
    resolved strictly inside backup_dir -- an admin picks from a listing,
    never types a path, but this still refuses to open anything outside that
    directory (no path traversal via a crafted filename).

    The CURRENT live DB is backed up first (same backup_database() the
    "지금 백업" button uses) -- choosing to restore an old backup doesn't
    mean losing the ability to undo that choice.

    Returns (safety_backup_path, key_mismatch_warning_or_None). See
    secrets_crypto.py's own docstring: encrypted credentials rely on a key
    file kept OUTSIDE the DB on purpose, so a backup restored without that
    same key file present decrypts every SNMP/SSH credential to garbage --
    silently (secrets_crypto.decrypt() degrades to "treated as plaintext"
    rather than raising, so one bad row doesn't crash a poll cycle). Checking
    one real row right after the restore turns that into an actionable
    warning instead of "every device mysteriously stopped connecting"."""
    if not filename.startswith('infrasight_') or not filename.endswith('.db') or '/' in filename or '\\' in filename or '..' in filename:
        raise ValueError('invalid backup filename')
    backup_path = os.path.join(backup_dir, filename)
    if not os.path.isfile(backup_path) or os.path.dirname(os.path.abspath(backup_path)) != os.path.abspath(backup_dir):
        raise FileNotFoundError(backup_path)

    check_conn = sqlite3.connect(backup_path)
    try:
        result = check_conn.execute('PRAGMA integrity_check').fetchone()[0]
        if result != 'ok':
            raise sqlite3.DatabaseError(f'restore source integrity_check failed: {result}')
    finally:
        check_conn.close()

    # 신규 기능(2026-10-17, "별도 경로 복원 절차를 검증한다"): 이전엔 백업
    # 파일 자체만 integrity_check하고, 바로 운영 DB_PATH 위에 sqlite3
    # backup() API로 덮어썼음 -- 그 복사 자체가 중간에 실패하면(디스크
    # 공간 부족, 강제 종료 등) 운영 DB가 반쪽만 덮어써진 상태로 남을 수
    # 있었음. 이제 먼저 별도의 임시 경로에 "실제로 복원"해보고, 그
    # 결과물을 다시 integrity_check해서(백업 파일 자체는 멀쩡해도 복사
    # 과정에서 문제가 생기는 경우까지 잡기 위해) 검증까지 통과한 뒤에만
    # 운영 DB에 적용한다 -- 지금 이 테스트에서 쓰는 "별도 복사본으로
    # 검증" 방식을 실제 운영 restore 절차 자체에도 반영.
    tmp_restore_path = DB_PATH + '.restore_verify.tmp'
    if os.path.exists(tmp_restore_path):
        os.remove(tmp_restore_path)
    verify_src = sqlite3.connect(backup_path)
    try:
        verify_dest = sqlite3.connect(tmp_restore_path)
        try:
            verify_src.backup(verify_dest)
            verify_result = verify_dest.execute('PRAGMA integrity_check').fetchone()[0]
            if verify_result != 'ok':
                raise sqlite3.DatabaseError(f'restored copy integrity_check failed: {verify_result}')
        finally:
            verify_dest.close()
    except Exception:
        if os.path.exists(tmp_restore_path):
            try:
                os.remove(tmp_restore_path)
            except OSError:
                pass
        raise
    finally:
        verify_src.close()
    try:
        safety_backup_path = backup_database(backup_dir)

        src = sqlite3.connect(backup_path)
        try:
            dest = sqlite3.connect(DB_PATH)
            try:
                src.backup(dest)
            finally:
                dest.close()
        finally:
            src.close()
        init_db()       # 예전 버전에서 만든 백업이면 그 뒤에 생긴 표/열을 채운다 (없으면 로그인부터 실패한다)
    finally:
        if os.path.exists(tmp_restore_path):
            try:
                os.remove(tmp_restore_path)
            except OSError:
                pass

    warning = None
    conn = get_db()
    try:
        # 예전 백업에는 감사 로그 검증값(chain 열)이 없을 수 있다 -- 바로 이어서 쓰는 기록부터 붙게 한다
        audit_chain.reset_memory()
        audit_chain.init(conn)
        conn.commit()
        row = conn.execute("SELECT secret FROM credentials WHERE secret IS NOT NULL AND secret!='' LIMIT 1").fetchone()
        if row and not secrets_crypto.is_encrypted(row['secret']):
            warning = ('이 백업의 자격증명이 지금 이 PC의 암호화 키(.infrasight_credentials_key)와 '
                        '맞지 않는 것으로 보입니다 -- SNMP/SSH 등 장비 자격증명을 다시 입력해야 할 수 있습니다.')
    finally:
        conn.close()
    return safety_backup_path, warning


# --------------------------------------------------------------- Phase 7 --
# SNMP vendor profile selection, SNMPv3 credentials, and LLDP-based topology
# link discovery (directive sections 18/19/31).

def set_vendor_profile(device_id, profile):
    conn = get_db()
    conn.execute('UPDATE devices SET vendor_profile=? WHERE id=?', (profile, device_id))
    conn.commit()
    conn.close()


def find_device_by_name_or_ip(name=None, ip=None, exclude_id=None):
    """Best-effort match for LLDP neighbor correlation: a neighbor is only
    ever linked to a device that is ALREADY registered in InfraSight -- this
    never invents a new device from LLDP data."""
    conn = get_db()
    try:
        if ip:
            row = conn.execute('SELECT id FROM devices WHERE ip=? AND id!=?', (ip, exclude_id or '')).fetchone()
            if row:
                return row['id']
        if name:
            row = conn.execute('SELECT id FROM devices WHERE lower(name)=lower(?) AND id!=?', (name, exclude_id or '')).fetchone()
            if row:
                return row['id']
        return None
    finally:
        conn.close()


def replace_lldp_links(from_device_id, current_links):
    """Upserts every (to_device_id, local_port, remote_port) this device's
    latest LLDP walk actually saw, then deletes any of this device's existing
    'lldp' links that weren't in that set.

    Bug fixed 2026-10-16: the old upsert_device_link() only ever added/
    updated a row -- nothing ever deleted one, so a neighbor that stopped
    showing up (cable unplugged, LLDP disabled on the far end, device moved)
    left a stale link in the table forever (the UI hides it by checking both
    endpoints still exist, but the DB row itself never went away). Each LLDP
    walk sees the neighbor table in full, so "not in this walk's result" is
    exactly the signal needed to tell a real removal apart from "just didn't
    get re-discovered yet" -- replacing the whole set every walk, instead of
    only ever adding to it, is what makes that distinction available."""
    conn = get_db()
    now = int(time.time() * 1000)
    keep = set()
    for to_device_id, local_port, remote_port in current_links:
        local_port = local_port or ''
        keep.add((to_device_id, local_port))
        conn.execute(
            'INSERT INTO device_links(from_device_id,to_device_id,link_type,local_port,remote_port,discovered_at) VALUES (?,?,?,?,?,?) '
            'ON CONFLICT(from_device_id,to_device_id,link_type,local_port) DO UPDATE SET remote_port=excluded.remote_port, discovered_at=excluded.discovered_at',
            (from_device_id, to_device_id, 'lldp', local_port, remote_port, now))
    existing = conn.execute(
        "SELECT to_device_id, local_port FROM device_links WHERE from_device_id=? AND link_type='lldp'",
        (from_device_id,)).fetchall()
    for row in existing:
        key = (row['to_device_id'], row['local_port'] or '')
        if key not in keep:
            conn.execute(
                "DELETE FROM device_links WHERE from_device_id=? AND to_device_id=? AND link_type='lldp' AND local_port=?",
                (from_device_id, row['to_device_id'], row['local_port']))
    conn.commit()
    conn.close()


def load_device_links():
    """신규 기능(2026-10-16, "LLDP 양방향 확인 여부"): link_type='lldp'인 각
    행에 대해, 반대 방향(from/to가 뒤집히고 local_port<->remote_port도
    뒤집힌) 행이 실제로 있는지 확인해서 confirmed 필드로 붙여준다.

    이전엔 한쪽 장비의 LLDP walk 결과만으로 바로 링크를 만들어서 화면에
    그렸음 -- A가 "포트 X에서 B를 봤다"고만 보고해도 B가 LLDP를 꺼놨거나
    InfraSight에 등록 안 돼 있어도(그래서 B 쪽에선 절대 이 링크가 안
    만들어짐) 똑같이 "링크 있음"으로 표시됐다. confirmed=True는 두 장비
    다 서로를 봤다는 뜻(로컬/원격 포트가 정확히 맞교대로 일치), False는
    한쪽에서만 관측됐다는 뜻 -- "틀렸다"는 게 아니라 반대쪽이 LLDP
    미지원/미등록일 수 있다는 걸 화면에서 구분해서 보여주라는 신호.
    수동으로 그린 링크(link_type != 'lldp')는 이 개념이 없어 confirmed를
    None으로 둔다(확인 대상 자체가 아님, "확인 안 됨"과 다른 의미)."""
    conn = get_db()
    rows = [dict(r) for r in conn.execute('SELECT * FROM device_links').fetchall()]
    conn.close()
    lldp_pairs = {(r['from_device_id'], r['to_device_id'], r['local_port'] or '', r['remote_port'] or '')
                  for r in rows if r['link_type'] == 'lldp'}
    for r in rows:
        if r['link_type'] == 'lldp':
            reverse = (r['to_device_id'], r['from_device_id'], r['remote_port'] or '', r['local_port'] or '')
            r['confirmed'] = reverse in lldp_pairs
        else:
            r['confirmed'] = None
    return rows


def _norm_sys_name(name):
    """LLDP/CDP 이웃 이름 비교용: 소문자, 도메인(.corp.local 등)과 CDP 일련번호
    괄호("SW1(FOC123)")를 떼어 낸다. IP 주소처럼 생긴 건 그대로 둔다."""
    s = str(name or '').strip().lower()
    if '(' in s:
        s = s.split('(', 1)[0].strip()
    if s and not s.replace('.', '').isdigit():
        s = s.split('.', 1)[0]
    return s


def save_device_identity(device_id, chassis_mac=None, sys_name=None, own_macs=None):
    """장비가 스스로 알려준 자기 MAC/이름을 저장(값이 없으면 이전 값 유지).
    own_macs: 표준 SNMP로 읽은 장비 자신의 MAC 목록(브리지 MAC, 인터페이스 MAC)."""
    own = ','.join(sorted({str(m).lower() for m in (own_macs or []) if m})) or None
    if not chassis_mac and not sys_name and not own:
        return
    conn = get_db()
    try:
        conn.execute(
            'INSERT INTO device_identity(device_id, chassis_mac, sys_name, own_macs, updated_at) VALUES (?,?,?,?,?) '
            'ON CONFLICT(device_id) DO UPDATE SET chassis_mac=COALESCE(excluded.chassis_mac, chassis_mac), '
            'sys_name=COALESCE(excluded.sys_name, sys_name), own_macs=COALESCE(excluded.own_macs, own_macs), '
            'updated_at=excluded.updated_at',
            (device_id, chassis_mac or None, (str(sys_name).strip() or None) if sys_name else None, own,
             int(time.time() * 1000)))
        conn.commit()
    finally:
        conn.close()


def load_device_identities():
    conn = get_db()
    try:
        return {r['device_id']: dict(r) for r in conn.execute('SELECT * FROM device_identity').fetchall()}
    finally:
        conn.close()


def match_neighbor_device(name=None, ip=None, chassis_mac=None, exclude_id=None):
    """LLDP/CDP 이웃을 이미 등록된 장비와 맞춘다(새 장비를 만들지는 않음).
    순서: 관리 IP = 등록 IP -> 이웃 MAC = 그 장비가 알려준 자기 MAC(또는 ARP로 본
    그 장비 IP의 MAC) -> 이름 = 장비가 알려준 sysName 또는 등록 이름(대소문자,
    도메인 무시). 예전엔 이름이 등록 이름과 글자까지 같아야만 맞춰졌다."""
    ex = exclude_id or ''
    conn = get_db()
    try:
        if ip:
            row = conn.execute('SELECT id FROM devices WHERE ip=? AND id!=?', (ip, ex)).fetchone()
            if row:
                return row['id']
        mac = str(chassis_mac or '').lower()
        if len(mac) == 17:
            row = conn.execute('SELECT device_id FROM device_identity WHERE lower(chassis_mac)=? AND device_id!=?', (mac, ex)).fetchone()
            if row:
                return row['device_id']
            row = conn.execute('SELECT d.id FROM devices d JOIN arp_table a ON a.ip=d.ip WHERE lower(a.mac)=? AND d.id!=? LIMIT 1', (mac, ex)).fetchone()
            if row:
                return row['id']
        want = _norm_sys_name(name)
        if want:
            for r in conn.execute('SELECT device_id, sys_name FROM device_identity WHERE device_id!=?', (ex,)).fetchall():
                if _norm_sys_name(r['sys_name']) == want:
                    return r['device_id']
            for r in conn.execute('SELECT id, name FROM devices WHERE id!=?', (ex,)).fetchall():
                if _norm_sys_name(r['name']) == want:
                    return r['id']
        return None
    finally:
        conn.close()


def load_topology_sources():
    """collector/topology.py가 연결을 추정할 재료를 한 번에 읽는다."""
    conn = get_db()
    try:
        devices = [dict(r) for r in conn.execute('SELECT id, category, name, ip FROM devices').fetchall()]
        macs = [dict(r) for r in conn.execute('SELECT device_id, mac, if_name, last_seen FROM mac_table').fetchall()]
        arps = [dict(r) for r in conn.execute('SELECT ip, mac, last_seen FROM arp_table').fetchall()]
        links = [dict(r) for r in conn.execute("SELECT * FROM device_links WHERE link_type='lldp'").fetchall()]
    finally:
        conn.close()
    return devices, macs, arps, links, load_device_identities()


def replace_mac_table(device_id, entries):
    """Same whole-set-replace pattern as replace_lldp_links -- see mac_table's
    CREATE TABLE comment above for why no separate aging logic is needed."""
    conn = get_db()
    now = int(time.time() * 1000)
    keep = []
    for e in entries:
        keep.append(e['mac'])
        conn.execute(
            'INSERT INTO mac_table(device_id,mac,if_index,if_name,vlan_id,last_seen) VALUES (?,?,?,?,?,?) '
            'ON CONFLICT(device_id,mac) DO UPDATE SET if_index=excluded.if_index, if_name=excluded.if_name, vlan_id=excluded.vlan_id, last_seen=excluded.last_seen',
            (device_id, e['mac'], e.get('ifIndex'), e.get('ifName'), e.get('vlanId'), now))
    if keep:
        placeholders = ','.join('?' * len(keep))
        conn.execute(f'DELETE FROM mac_table WHERE device_id=? AND mac NOT IN ({placeholders})', (device_id, *keep))
    else:
        conn.execute('DELETE FROM mac_table WHERE device_id=?', (device_id,))
    conn.commit()
    conn.close()


def nac_load_all():
    conn = get_db()
    rows = conn.execute('SELECT * FROM nac_devices').fetchall()
    conn.close()
    return {r['mac']: dict(r) for r in rows}


def nac_get(mac):
    conn = get_db()
    row = conn.execute('SELECT * FROM nac_devices WHERE mac=?', (mac,)).fetchone()
    conn.close()
    return dict(row) if row else None


def nac_observe(rows, now_ms):
    """rows: [{mac, status, note, device_id, if_index, if_name, vlan_id, port_mac_count, new: bool, move: bool}]
    new=True면 새로 넣고, 아니면 last_seen(그리고 move=True면 위치)만 갱신한다."""
    conn = get_db()
    try:
        for r in rows:
            if r.get('new'):
                conn.execute('INSERT OR IGNORE INTO nac_devices(mac,status,first_seen,last_seen,device_id,if_index,if_name,vlan_id,'
                             'port_mac_count,note,decided_by,decided_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                             (r['mac'], r['status'], now_ms, now_ms, r.get('device_id'), r.get('if_index'), r.get('if_name'),
                              r.get('vlan_id'), r.get('port_mac_count'), r.get('note'), r.get('decided_by'),
                              now_ms if r.get('decided_by') else None))
            elif r.get('move'):
                conn.execute('UPDATE nac_devices SET last_seen=?, device_id=?, if_index=?, if_name=?, vlan_id=?, port_mac_count=? WHERE mac=?',
                             (now_ms, r.get('device_id'), r.get('if_index'), r.get('if_name'), r.get('vlan_id'),
                              r.get('port_mac_count'), r['mac']))
            else:
                conn.execute('UPDATE nac_devices SET last_seen=? WHERE mac=?', (now_ms, r['mac']))
        conn.commit()
    finally:
        conn.close()


def nac_set_status(mac, status, by, note=None):
    conn = get_db()
    if note is None:
        cur = conn.execute('UPDATE nac_devices SET status=?, decided_by=?, decided_at=? WHERE mac=?',
                           (status, by, int(time.time() * 1000), mac))
    else:
        cur = conn.execute('UPDATE nac_devices SET status=?, decided_by=?, decided_at=?, note=? WHERE mac=?',
                           (status, by, int(time.time() * 1000), note, mac))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def nac_approve_all_new(by, note):
    conn = get_db()
    macs = [r[0] for r in conn.execute("SELECT mac FROM nac_devices WHERE status='new'")]
    conn.execute("UPDATE nac_devices SET status='approved', decided_by=?, decided_at=?, note=COALESCE(note, ?) WHERE status='new'",
                 (by, int(time.time() * 1000), note))
    conn.commit()
    conn.close()
    return macs


def nac_delete(mac):
    conn = get_db()
    cur = conn.execute('DELETE FROM nac_devices WHERE mac=?', (mac,))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def latest_ip_by_mac():
    """ARP 표 전체에서 MAC별 가장 최근 IP."""
    conn = get_db()
    rows = conn.execute('SELECT mac, ip, MAX(last_seen) AS ls FROM arp_table GROUP BY mac').fetchall()
    conn.close()
    return {r['mac']: r['ip'] for r in rows}


def quarantine_add(mac, label, device_id, if_index, if_name, reason, by):
    conn = get_db()
    cur = conn.execute('INSERT INTO quarantine(mac,label,device_id,if_index,if_name,reason,status,created_by,created_at) '
                       "VALUES (?,?,?,?,?,?,'active',?,?)",
                       (mac, label, device_id, if_index, if_name, reason, by, int(time.time() * 1000)))
    conn.commit()
    qid = cur.lastrowid
    conn.close()
    return qid


def quarantine_get(qid):
    conn = get_db()
    row = conn.execute('SELECT * FROM quarantine WHERE id=?', (qid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def quarantine_list(limit=100):
    conn = get_db()
    rows = conn.execute("SELECT * FROM quarantine ORDER BY (status='active') DESC, created_at DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def quarantine_active_for(mac=None, device_id=None, if_name=None):
    conn = get_db()
    if mac:
        row = conn.execute("SELECT * FROM quarantine WHERE status='active' AND mac=?", (mac,)).fetchone()
    else:
        row = conn.execute("SELECT * FROM quarantine WHERE status='active' AND device_id=? AND if_name=?",
                           (device_id, if_name)).fetchone()
    conn.close()
    return dict(row) if row else None


def quarantine_release(qid, by):
    conn = get_db()
    cur = conn.execute("UPDATE quarantine SET status='released', released_by=?, released_at=? WHERE id=? AND status='active'",
                       (by, int(time.time() * 1000), qid))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def load_mac_table(device_id):
    conn = get_db()
    rows = conn.execute('SELECT * FROM mac_table WHERE device_id=? ORDER BY vlan_id, mac', (device_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def replace_arp_table(device_id, entries):
    """이 장비의 ARP 표를 이번 walk 결과로 통째로 교체(mac_table과 같은 이유 --
    장비가 내려놓은 항목은 다음 walk에 안 보일 뿐이라 별도 aging 불필요).
    entries: [{ip, mac, ifIndex, ifName}]. 같은 IP가 두 번 오면 마지막 것."""
    conn = get_db()
    now = int(time.time() * 1000)
    try:
        conn.execute('DELETE FROM arp_table WHERE device_id=?', (device_id,))
        conn.executemany(
            'INSERT OR REPLACE INTO arp_table(device_id,ip,mac,if_index,if_name,last_seen) VALUES (?,?,?,?,?,?)',
            [(device_id, e['ip'], e['mac'], e.get('ifIndex'), e.get('ifName'), now) for e in entries])
        conn.commit()
    finally:
        conn.close()


def find_arp_by_ip(ip):
    """등록된(지금 있는) 장비들의 ARP 중 이 IP 항목 -- 최근 것 먼저."""
    conn = get_db()
    rows = conn.execute(
        'SELECT a.*, d.name AS device_name FROM arp_table a JOIN devices d ON d.id=a.device_id '
        'WHERE a.ip=? ORDER BY a.last_seen DESC', (ip,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def find_arp_by_mac(mac):
    conn = get_db()
    rows = conn.execute(
        'SELECT a.*, d.name AS device_name FROM arp_table a JOIN devices d ON d.id=a.device_id '
        'WHERE a.mac=? ORDER BY a.last_seen DESC', (mac,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def find_mac_locations(mac):
    """이 MAC을 학습한 모든 스위치 포트 + 그 포트에서 학습된 MAC 개수(port_mac_count).
    접속(액세스) 포트는 보통 1~몇 개, 업링크는 하위 PC 전부라 많다 -- PC 찾기가
    여러 스위치 중 실제로 PC가 꽂힌 포트를 고르는 핵심 근거. 삭제된 장비의 옛
    행은 제외(장비 삭제 시 mac_table은 따로 지우지 않음)."""
    conn = get_db()
    rows = conn.execute(
        'SELECT m.*, d.name AS device_name, '
        '(SELECT COUNT(*) FROM mac_table m2 WHERE m2.device_id=m.device_id AND m2.if_index IS m.if_index) AS port_mac_count '
        'FROM mac_table m JOIN devices d ON d.id=m.device_id WHERE m.mac=? ORDER BY m.last_seen DESC', (mac,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def search_mac_table(query, limit=100):
    """MAC 주소 검색 (2026-12-24, "맥주소가 검색 가능하게") -- 등록된 모든 스위치의 MAC 표에서
    MAC 일부(구분자 아무거나: aa:bb, aabb.ccdd, AA-BB)나 IP 앞부분으로 찾는다. IP는 수집한 ARP로 붙인다.
    port_mac_count가 작은 포트(실제로 기기가 꽂힌 접속 포트)가 먼저 오게 정렬 -- 큰 포트는 상위 연결.
    돌려주는 값: {'rows': [...], 'total': 전체 건수, 'kind': 'mac'|'ip'|'mac+ip'|None}"""
    q = (query or '').strip().lower()
    hexq = re.sub(r'[^0-9a-f]', '', q)
    # 다른 글자가 섞이면(장비 이름 등) MAC으로 보지 않는다 -- 구분자 : - . 공백만 허용
    is_ip = re.fullmatch(r'\d{1,3}(\.\d{0,3}){1,3}', q) is not None
    # IP 모양(점으로 나뉜 1~3자리 숫자)이면 IP로만 본다 -- Cisco식 MAC(0011.2233)은 4자리 묶음이라 MAC으로 남는다
    is_mac = not is_ip and len(hexq) >= 4 and re.fullmatch(r'[0-9a-f:.\- ]+', q) is not None
    if not (is_mac or is_ip):
        return {'rows': [], 'total': 0, 'kind': None}
    conds, args = [], []
    if is_mac:
        conds.append("replace(m.mac, ':', '') LIKE ?")
        args.append('%' + hexq + '%')
    if is_ip:
        conds.append('m.mac IN (SELECT mac FROM arp_table WHERE ip LIKE ?)')
        args.append(q + '%')
    where = ' OR '.join(conds)
    conn = get_db()
    try:
        total = conn.execute(f'SELECT COUNT(*) c FROM mac_table m JOIN devices d ON d.id=m.device_id WHERE {where}', args).fetchone()['c']
        rows = conn.execute(
            'SELECT m.device_id, m.mac, m.if_index, m.if_name, m.vlan_id, m.last_seen, d.name AS device_name, d.ip AS device_ip, '
            '(SELECT COUNT(*) FROM mac_table m2 WHERE m2.device_id=m.device_id AND m2.if_index IS m.if_index) AS port_mac_count '
            f'FROM mac_table m JOIN devices d ON d.id=m.device_id WHERE {where} '
            'ORDER BY port_mac_count, d.name, m.mac LIMIT ?', args + [int(limit)]).fetchall()
    finally:
        conn.close()
    out = [dict(r) for r in rows]
    ip_map = load_mac_ip_map()
    for r in out:
        r['ip'] = ip_map.get(r['mac'])
    kind = 'mac+ip' if is_mac and is_ip else ('mac' if is_mac else 'ip')
    return {'rows': out, 'total': total, 'kind': kind}


def list_macs_on_port(device_id, if_index, limit=50):
    conn = get_db()
    rows = conn.execute(
        'SELECT mac, vlan_id, last_seen FROM mac_table WHERE device_id=? AND if_index IS ? ORDER BY mac LIMIT ?',
        (device_id, if_index, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ------------------------------------------------------------ PC 에이전트 --
PC_HISTORY_KEEP_DAYS = 3
PC_EVENTS_KEEP_DAYS = 14
PC_EVENTS_MAX_PER_PC = 300


def get_pc_enroll_key(create=True):
    """PC 에이전트 공용 등록 키 -- 설치 파일 다운로드 주소와 PC의 자동 등록에
    쓴다(장비별 토큰 대신 하나의 키로 500대를 설치할 수 있게). 키를 아는 사람은
    PC를 등록할 수 있으므로 관리자가 언제든 새로 만들 수 있다(rotate)."""
    import secrets
    conn = get_db()
    try:
        row = conn.execute("SELECT value FROM settings WHERE key='pc_enroll_key'").fetchone()
        if row and row['value']:
            return row['value']
        if not create:
            return None
        key = secrets.token_urlsafe(18)
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES ('pc_enroll_key',?)", (key,))
        conn.commit()
        return key
    finally:
        conn.close()


def rotate_pc_enroll_key():
    conn = get_db()
    conn.execute("DELETE FROM settings WHERE key='pc_enroll_key'")
    conn.commit()
    conn.close()
    return get_pc_enroll_key()


def enroll_pc_agent(machine_id, hostname, mac, os_name, token):
    """같은 PC(machine_id, 없으면 hostname+mac)가 다시 설치하면 기존 기록을 이어
    쓰고 토큰만 새로 발급. -> pc_id"""
    import uuid
    now = int(time.time() * 1000)
    conn = get_db()
    try:
        row = None
        if machine_id:
            row = conn.execute('SELECT id FROM pc_agents WHERE machine_id=?', (machine_id,)).fetchone()
        if not row and hostname and mac:
            row = conn.execute('SELECT id FROM pc_agents WHERE lower(hostname)=lower(?) AND mac=?', (hostname, mac)).fetchone()
        if row:
            pc_id = row['id']
            conn.execute('UPDATE pc_agents SET machine_id=?, hostname=?, mac=?, os=?, token_hash=?, enrolled_at=? WHERE id=?',
                         (machine_id, hostname, mac, os_name, hash_token(token), now, pc_id))
        else:
            pc_id = 'pc-' + uuid.uuid4().hex[:12]
            conn.execute('INSERT INTO pc_agents(id,machine_id,hostname,mac,os,token_hash,enrolled_at) VALUES (?,?,?,?,?,?,?)',
                         (pc_id, machine_id, hostname, mac, os_name, hash_token(token), now))
        conn.commit()
        return pc_id
    finally:
        conn.close()


def find_pc_by_token(token):
    conn = get_db()
    row = conn.execute('SELECT * FROM pc_agents WHERE token_hash=?', (hash_token(token or ''),)).fetchone()
    conn.close()
    return dict(row) if row else None


def save_pc_snapshot(pc_id, hostname, mac, ip, os_name, username, agent_version, last_seen, report_json):
    conn = get_db()
    conn.execute('UPDATE pc_agents SET hostname=?, mac=?, ip=?, os=?, username=?, agent_version=?, last_seen=?, last_report=? WHERE id=?',
                 (hostname, mac, ip, os_name, username, agent_version, last_seen, report_json, pc_id))
    conn.commit()
    conn.close()


def save_pc_check(pc_id, ts, check_json):
    conn = get_db()
    conn.execute('UPDATE pc_agents SET last_check=?, last_check_at=? WHERE id=?', (check_json, ts, pc_id))
    conn.commit()
    conn.close()


def insert_pc_history(pc_id, ts, row):
    conn = get_db()
    conn.execute('INSERT OR REPLACE INTO pc_history(pc_id,ts,cpu_avg,cpu_max,mem_pct,disk_busy,gw_ms,gw_loss,srv_ms,inet_ms,wifi_signal) '
                 'VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                 (pc_id, ts, row.get('cpu_avg'), row.get('cpu_max'), row.get('mem_pct'), row.get('disk_busy'), row.get('gw_ms'),
                  row.get('gw_loss'), row.get('srv_ms'), row.get('inet_ms'), row.get('wifi_signal')))
    conn.commit()
    conn.close()


def insert_pc_event(pc_id, ts, type_, summary, detail_json):
    conn = get_db()
    conn.execute('INSERT INTO pc_events(pc_id,ts,type,summary,detail) VALUES (?,?,?,?,?)', (pc_id, ts, type_, summary, detail_json))
    conn.commit()
    conn.close()


def list_pc_agents():
    conn = get_db()
    rows = conn.execute('SELECT id,machine_id,hostname,mac,ip,os,username,agent_version,enrolled_at,last_seen,last_report,last_check_at,group_id '
                        'FROM pc_agents ORDER BY lower(hostname)').fetchall()
    conn.close()
    return [dict(r) for r in rows]


_PC_GROUP_FIELDS = ('name', 'cidrs', 'host_patterns', 'alert_emails', 'alert_min_severity', 'note', 'sort', 'tray')


def pc_group_list():
    conn = get_db()
    rows = conn.execute('SELECT * FROM pc_groups ORDER BY sort, lower(name)').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def pc_group_save(group_id, fields):
    """새 그룹(group_id=None)이면 id를 돌려준다. 이름이 겹치면 sqlite3.IntegrityError."""
    vals = [fields[k] for k in _PC_GROUP_FIELDS]
    conn = get_db()
    try:
        if group_id is None:
            cur = conn.execute(f"INSERT INTO pc_groups({','.join(_PC_GROUP_FIELDS)},created_at) VALUES ({','.join('?' * len(_PC_GROUP_FIELDS))},?)",
                               vals + [int(time.time() * 1000)])
            group_id = cur.lastrowid
        else:
            conn.execute(f"UPDATE pc_groups SET {','.join(k + '=?' for k in _PC_GROUP_FIELDS)} WHERE id=?", vals + [group_id])
        conn.commit()
    finally:
        conn.close()
    return group_id


def pc_group_delete(group_id):
    """그룹을 지우고, 그 그룹에 직접 지정돼 있던 PC는 자동 배정으로 되돌린다."""
    conn = get_db()
    cur = conn.execute('DELETE FROM pc_groups WHERE id=?', (group_id,))
    conn.execute('UPDATE pc_agents SET group_id=NULL WHERE group_id=?', (group_id,))
    conn.commit()
    conn.close()
    return cur.rowcount > 0


def pc_set_group(pc_ids, group_id):
    """group_id: None=자동 배정으로, 0=직접 "그룹 없음", >0=직접 지정. 바뀐 PC 수."""
    if not pc_ids:
        return 0
    conn = get_db()
    n = 0
    for i in range(0, len(pc_ids), 500):
        chunk = pc_ids[i:i + 500]
        cur = conn.execute(f"UPDATE pc_agents SET group_id=? WHERE id IN ({','.join('?' * len(chunk))})", [group_id] + list(chunk))
        n += cur.rowcount
    conn.commit()
    conn.close()
    return n


def load_pc_agent(pc_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM pc_agents WHERE id=?', (pc_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def delete_pc_agent(pc_id):
    conn = get_db()
    for sql in ('DELETE FROM pc_history WHERE pc_id=?', 'DELETE FROM pc_events WHERE pc_id=?',
                'DELETE FROM pc_security WHERE pc_id=?', 'DELETE FROM pc_watch WHERE pc_id=?', 'DELETE FROM pc_agents WHERE id=?'):
        conn.execute(sql, (pc_id,))
    conn.execute('DELETE FROM agent_report_clock WHERE key=?', ('pc:' + pc_id,))
    conn.commit()
    conn.close()


def save_pc_security(pc_id, ts, posture_json, status, score, findings_json):
    conn = get_db()
    conn.execute('INSERT INTO pc_security(pc_id,ts,posture,status,score,findings) VALUES (?,?,?,?,?,?) '
                 'ON CONFLICT(pc_id) DO UPDATE SET ts=excluded.ts, posture=excluded.posture, status=excluded.status, '
                 'score=excluded.score, findings=excluded.findings',
                 (pc_id, ts, posture_json, status, score, findings_json))
    conn.commit()
    conn.close()


def update_pc_security_result(pc_id, status, score, findings_json):
    conn = get_db()
    conn.execute('UPDATE pc_security SET status=?, score=?, findings=? WHERE pc_id=?', (status, score, findings_json, pc_id))
    conn.commit()
    conn.close()


def load_pc_security(pc_id):
    conn = get_db()
    row = conn.execute('SELECT * FROM pc_security WHERE pc_id=?', (pc_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def pc_security_statuses():
    """{pc_id: 'crit'|'warn'|'good'} -- 토플로지 스위치별 PC 요약용(무거운 posture 열은 안 읽음)."""
    conn = get_db()
    try:
        return {r['pc_id']: r['status'] for r in conn.execute('SELECT pc_id, status FROM pc_security').fetchall()}
    finally:
        conn.close()


def list_pc_security():
    conn = get_db()
    rows = conn.execute('SELECT * FROM pc_security').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def load_pc_history(pc_id, since_ms):
    conn = get_db()
    rows = conn.execute('SELECT * FROM pc_history WHERE pc_id=? AND ts>=? ORDER BY ts', (pc_id, since_ms)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def load_pc_events(pc_id, since_ms, limit=50):
    conn = get_db()
    rows = conn.execute('SELECT * FROM pc_events WHERE pc_id=? AND ts>=? ORDER BY ts DESC LIMIT ?', (pc_id, since_ms, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def count_pc_events_since(since_ms):
    conn = get_db()
    rows = conn.execute("SELECT pc_id, COUNT(*) AS n FROM pc_events WHERE ts>=? AND type!='check' GROUP BY pc_id", (since_ms,)).fetchall()
    conn.close()
    return {r['pc_id']: r['n'] for r in rows}


PORT_HISTORY_KEEP_DAYS = 3


def insert_port_history(device_id, ts, ifaces):
    conn = get_db()
    try:
        conn.executemany(
            'INSERT OR REPLACE INTO port_history(device_id,if_index,ts,status,admin_status,speed_mbps,in_mbps,out_mbps,util_in,util_out,err_recent) '
            'VALUES (?,?,?,?,?,?,?,?,?,?,?)',
            [(device_id, str(f.get('idx')), ts, f.get('status'), f.get('adminStatus'), f.get('speedMbps'), f.get('inMbps'),
              f.get('outMbps'), f.get('utilInPct'), f.get('utilOutPct'), f.get('errRecent')) for f in ifaces])
        conn.commit()
    finally:
        conn.close()


def load_port_history(device_id, if_index, since_ms, until_ms):
    conn = get_db()
    rows = conn.execute('SELECT * FROM port_history WHERE device_id=? AND if_index=? AND ts BETWEEN ? AND ? ORDER BY ts',
                        (device_id, str(if_index), since_ms, until_ms)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def load_report_clock(key):
    conn = get_db()
    row = conn.execute('SELECT last_ts, skew_ms, at FROM agent_report_clock WHERE key=?', (key,)).fetchone()
    conn.close()
    return dict(row) if row else None


def save_report_clock(key, last_ts, skew_ms, at):
    conn = get_db()
    try:
        conn.execute('INSERT INTO agent_report_clock(key, last_ts, skew_ms, at) VALUES(?,?,?,?) '
                     'ON CONFLICT(key) DO UPDATE SET last_ts=MAX(last_ts, excluded.last_ts), skew_ms=excluded.skew_ms, at=excluded.at',
                     (key, int(last_ts), int(skew_ms), int(at)))
        conn.commit()
    finally:
        conn.close()


def delete_report_clock(key):
    conn = get_db()
    try:
        conn.execute('DELETE FROM agent_report_clock WHERE key=?', (key,))
        conn.commit()
    finally:
        conn.close()


def prune_pc_data(now_ms=None):
    """PC 이력 3일, 이벤트 14일(+PC당 최근 300개)만 남긴다 -- 500대 x 5분 = 하루
    14.4만 행이라 무한히 쌓이면 DB가 커진다. 일일 보존 작업에서 호출."""
    now_ms = now_ms or int(time.time() * 1000)
    conn = get_db()
    try:
        conn.execute('DELETE FROM pc_history WHERE ts<?', (now_ms - PC_HISTORY_KEEP_DAYS * 86400000,))
        conn.execute('DELETE FROM port_history WHERE ts<?', (now_ms - PORT_HISTORY_KEEP_DAYS * 86400000,))
        conn.execute('DELETE FROM pc_events WHERE ts<?', (now_ms - PC_EVENTS_KEEP_DAYS * 86400000,))
        conn.execute('DELETE FROM pc_watch WHERE last_ts<?', (now_ms - 90 * 86400000,))
        conn.execute('DELETE FROM pc_events WHERE id IN (SELECT id FROM (SELECT id, ROW_NUMBER() OVER '
                     '(PARTITION BY pc_id ORDER BY ts DESC) AS rn FROM pc_events) WHERE rn>?)', (PC_EVENTS_MAX_PER_PC,))
        conn.commit()
    finally:
        conn.close()


def load_net_devices_brief():
    conn = get_db()
    try:
        return [dict(r) for r in conn.execute("SELECT id, name, ip FROM devices WHERE category='net'").fetchall()]
    finally:
        conn.close()


def load_mac_ip_map():
    """MAC -> 가장 최근 IP (모든 장비의 ARP 합침) -- 포트맵의 학습된 MAC 옆에 IP를
    붙여 보여주는 데 쓴다."""
    conn = get_db()
    rows = conn.execute('SELECT mac, ip, last_seen FROM arp_table ORDER BY last_seen').fetchall()
    conn.close()
    return {r['mac']: r['ip'] for r in rows}


# --------------------------------------------------------------- Phase 4 --
# Alert engine: email notifications on new/escalated incidents (directive
# sections 23/24). SMTP host/port/username/etc. live in `settings`; the
# password reuses the `credentials` table under a synthetic device_id, so it
# never sits in plaintext next to ordinary config values.

SMTP_SYSTEM_ID = '__system__'
_SEVERITY_RANK = {'good': 0, 'info': 0, 'warn': 1, 'crit': 2}


TOPOLOGY_LAYOUT_SETTING_KEY = 'topology_layout'


def get_topology_layout():
    """신규 기능(2026-10-16, "수동 토폴로지 배치 정보를 자동 갱신 중
    보존"): 이전엔 노드 위치가 각 브라우저의 localStorage에만 있어서
    서버에는 전혀 저장이 안 됐음(다른 브라우저/PC에서 열면 늘 기본
    배치로 보임, 같은 브라우저에서도 캐시를 지우면 사라짐). 기존
    settings(key,value) 테이블을 그대로 재사용(새 테이블/마이그레이션
    불필요) -- 값은 {nodeId: {x,y}} 형태의 JSON 문자열."""
    raw = get_setting(TOPOLOGY_LAYOUT_SETTING_KEY)
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def set_topology_layout(layout):
    set_setting(TOPOLOGY_LAYOUT_SETTING_KEY, json.dumps(layout))


# 토플로지 1단계(2026-12-21): 아이콘 위치 말고도 아이콘 크기, 직접 추가한 아이콘,
# 직접 그린 연결선, 숨긴 연결선/장비를 서버에 저장해 어느 PC에서 열어도 같은 지도가
# 보이게 한다(예전엔 위치만 서버, 나머지는 브라우저마다 따로였음).
TOPOLOGY_EXTRAS_SETTING_KEY = 'topology_extras'
TOPOLOGY_EXTRA_FIELDS = ('sizes', 'customNodes', 'customLinks', 'hiddenLinks', 'hiddenNodes')


def get_topology_state():
    raw = get_setting(TOPOLOGY_EXTRAS_SETTING_KEY)
    extras = {}
    if raw:
        try:
            parsed = json.loads(raw)
            extras = parsed if isinstance(parsed, dict) else {}
        except Exception:
            extras = {}
    out = {'layout': get_topology_layout(), 'saved': bool(raw)}
    for k in TOPOLOGY_EXTRA_FIELDS:
        out[k] = extras.get(k) if isinstance(extras.get(k), (dict, list)) else ({} if k == 'sizes' else [])
    return out


def topo_plan_list():
    """도면 목록(그림 바이트는 빼고)."""
    conn = get_db()
    try:
        rows = conn.execute('SELECT id, name, grp, mime, width, height, positions, image_at, updated_at, length(image) AS bytes '
                            'FROM topo_plans ORDER BY id').fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        try:
            pos = json.loads(r['positions'] or '{}')
        except Exception:
            pos = {}
        out.append({'id': r['id'], 'name': r['name'], 'group': r['grp'] or '', 'mime': r['mime'], 'width': r['width'],
                    'height': r['height'], 'positions': pos if isinstance(pos, dict) else {}, 'imageAt': r['image_at'],
                    'updatedAt': r['updated_at'], 'bytes': r['bytes']})
    return out


def topo_plan_get(plan_id):
    return next((p for p in topo_plan_list() if p['id'] == plan_id), None)


def topo_plan_image(plan_id):
    conn = get_db()
    try:
        r = conn.execute('SELECT mime, image, image_at FROM topo_plans WHERE id=?', (plan_id,)).fetchone()
    finally:
        conn.close()
    return (r['mime'], bytes(r['image']), r['image_at']) if r else None


def topo_plan_add(name, grp, mime, image, width, height):
    now_ms = int(time.time() * 1000)
    conn = get_db()
    try:
        cur = conn.execute('INSERT INTO topo_plans(name, grp, mime, image, width, height, positions, image_at, updated_at) '
                           'VALUES (?,?,?,?,?,?,?,?,?)', (name, grp or '', mime, image, width, height, '{}', now_ms, now_ms))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def topo_plan_update(plan_id, name=None, grp=None, positions=None):
    sets, vals = [], []
    if name is not None:
        sets.append('name=?'); vals.append(name)
    if grp is not None:
        sets.append('grp=?'); vals.append(grp)
    if positions is not None:
        sets.append('positions=?'); vals.append(json.dumps(positions))
    sets.append('updated_at=?'); vals.append(int(time.time() * 1000))
    conn = get_db()
    try:
        cur = conn.execute(f"UPDATE topo_plans SET {','.join(sets)} WHERE id=?", vals + [plan_id])
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def topo_plan_delete(plan_id):
    conn = get_db()
    try:
        cur = conn.execute('DELETE FROM topo_plans WHERE id=?', (plan_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def set_topology_extras(extras):
    set_setting(TOPOLOGY_EXTRAS_SETTING_KEY, json.dumps({k: extras[k] for k in TOPOLOGY_EXTRA_FIELDS if k in extras}))


# 네트워크 화면 그룹 탭 순서 (2026-12-24, "그룹의 순서를 변경할 수 있게"): 그룹 이름 목록(JSON).
# 목록에 없는 그룹은 뒤에 가나다순. 모든 사용자가 같은 순서를 본다.
NET_GROUP_ORDER_KEY = 'net_group_order'
NET_GROUP_ORDER_MAX = 500


def get_net_group_order():
    try:
        v = json.loads(get_setting(NET_GROUP_ORDER_KEY) or '[]')
    except ValueError:
        return []
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def set_net_group_order(names):
    set_setting(NET_GROUP_ORDER_KEY, json.dumps(list(names)[:NET_GROUP_ORDER_MAX], ensure_ascii=False))


def get_setting(key, default=None):
    conn = get_db()
    row = conn.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
    conn.close()
    return row['value'] if row else default


def set_setting(key, value):
    conn = get_db()
    conn.execute(
        'INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
        (key, value))
    conn.commit()
    conn.close()


# 보안 정책 (제로 트러스트, 2026-12-18): 관리자 2FA 의무화 + 관리자 접속
# 허용 IP. 둘 다 기본은 꺼짐(설치/업데이트만으로 아무도 막히지 않게) --
# 보안 화면의 "보안 정책" 카드에서 ADMIN이 켠다.
SECURITY_REQUIRE_ADMIN_TOTP_KEY = 'security_require_admin_totp'
SECURITY_ADMIN_NETWORKS_KEY = 'security_admin_allowed_networks'
# 2026-12-20 추가: 운영자(OPERATOR)까지 2FA 의무화, 관리자 접속 허용 시간. 역시 기본은 꺼짐.
SECURITY_REQUIRE_OPERATOR_TOTP_KEY = 'security_require_operator_totp'
SECURITY_ADMIN_HOURS_KEY = 'security_admin_hours'
ADMIN_HOURS_DEFAULT = {'enabled': False, 'start': 8, 'end': 20, 'weekend': False}
# 2026-12-29 (가이드라인 1.2.2 "세션 관리"): 로그인 유지 최대 시간. 30분 유휴 로그아웃은 화면을 띄워 두면
# (실시간 갱신이 계속 요청하므로) 걸리지 않고, 관리자는 유휴 로그아웃에서도 빠져 있어서 사실상 끝이 없었다.
# 이 시간이 지나면 쓰는 중이어도 다시 로그인한다. 0 = 제한 없음. 다른 정책과 달리 기본이 켜짐(12시간) --
# 아무도 막지 않고 하루 두 번 정도 다시 로그인하게 할 뿐이라서.
SECURITY_SESSION_MAX_HOURS_KEY = 'security_session_max_hours'
SESSION_MAX_HOURS_DEFAULT = 12
SESSION_MAX_HOURS_CHOICES = (0, 4, 8, 12, 24)


def get_security_policy():
    conn = get_db()
    rows = conn.execute('SELECT key, value FROM settings WHERE key IN (?,?,?,?,?)',
                        (SECURITY_REQUIRE_ADMIN_TOTP_KEY, SECURITY_ADMIN_NETWORKS_KEY,
                         SECURITY_REQUIRE_OPERATOR_TOTP_KEY, SECURITY_ADMIN_HOURS_KEY,
                         SECURITY_SESSION_MAX_HOURS_KEY)).fetchall()
    conn.close()
    d = {r['key']: r['value'] for r in rows}
    nets = [n.strip() for n in (d.get(SECURITY_ADMIN_NETWORKS_KEY) or '').split('\n') if n.strip()]
    hours = dict(ADMIN_HOURS_DEFAULT)
    try:
        saved = json.loads(d.get(SECURITY_ADMIN_HOURS_KEY) or '{}')
        if isinstance(saved, dict):
            hours.update({k: v for k, v in saved.items() if k in hours})
    except ValueError:
        pass
    try:
        max_hours = int(d.get(SECURITY_SESSION_MAX_HOURS_KEY, SESSION_MAX_HOURS_DEFAULT))
    except (TypeError, ValueError):
        max_hours = SESSION_MAX_HOURS_DEFAULT
    return {'requireAdminTotp': d.get(SECURITY_REQUIRE_ADMIN_TOTP_KEY) == '1',
            'requireOperatorTotp': d.get(SECURITY_REQUIRE_OPERATOR_TOTP_KEY) == '1',
            'adminAllowedNetworks': nets, 'adminHours': hours,
            'sessionMaxHours': max_hours if max_hours in SESSION_MAX_HOURS_CHOICES else SESSION_MAX_HOURS_DEFAULT}


def set_security_policy(require_admin_totp, networks, require_operator_totp=None, admin_hours=None, session_max_hours=None):
    """require_operator_totp / admin_hours / session_max_hours가 None이면 지금 값을 그대로 둔다."""
    items = [(SECURITY_REQUIRE_ADMIN_TOTP_KEY, '1' if require_admin_totp else '0'),
             (SECURITY_ADMIN_NETWORKS_KEY, '\n'.join(networks or []))]
    if require_operator_totp is not None:
        items.append((SECURITY_REQUIRE_OPERATOR_TOTP_KEY, '1' if require_operator_totp else '0'))
    if admin_hours is not None:
        items.append((SECURITY_ADMIN_HOURS_KEY, json.dumps(admin_hours)))
    if session_max_hours is not None:
        items.append((SECURITY_SESSION_MAX_HOURS_KEY, str(int(session_max_hours))))
    conn = get_db()
    for key, value in items:
        conn.execute(
            'INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
            (key, value))
    conn.commit()
    conn.close()


def list_admins_without_totp(role='ADMIN'):
    conn = get_db()
    rows = conn.execute("SELECT username FROM users WHERE role=? AND is_active=1 AND "
                        "(totp_enabled IS NULL OR totp_enabled=0) ORDER BY username", (role,)).fetchall()
    conn.close()
    return [r['username'] for r in rows]


def get_smtp_config():
    """Returns the SMTP config dict (including the password) if fully
    configured and enabled, else None. Used internally by _dispatch_alert and
    by the manual test-send endpoint -- never returned to the frontend as-is
    (the API layer strips the password before responding)."""
    if get_setting('smtp_enabled') != '1':
        return None
    host = get_setting('smtp_host')
    port = get_setting('smtp_port')
    username = get_setting('smtp_username')
    alert_to = get_setting('smtp_alert_to')
    password = get_credential(SMTP_SYSTEM_ID, 'smtp_password')
    if not (host and port and username and password and alert_to):
        return None
    return {
        'host': host, 'port': int(port), 'username': username, 'password': password,
        'use_tls': get_setting('smtp_use_tls', '1') == '1',
        'alert_to': alert_to,
        'min_severity': get_setting('smtp_min_severity', 'crit'),
    }


def get_smtp_config_public():
    """Same fields, minus the password, for the settings API/UI."""
    return {
        'enabled': get_setting('smtp_enabled') == '1',
        'host': get_setting('smtp_host'),
        'port': get_setting('smtp_port'),
        'username': get_setting('smtp_username'),
        'useTls': get_setting('smtp_use_tls', '1') == '1',
        'alertTo': get_setting('smtp_alert_to'),
        'minSeverity': get_setting('smtp_min_severity', 'crit'),
        'passwordSet': bool(get_credential(SMTP_SYSTEM_ID, 'smtp_password')),
    }


def set_smtp_config(host, port, username, password=None, use_tls=True, alert_to=None, enabled=True, min_severity='crit'):
    set_setting('smtp_host', host)
    set_setting('smtp_port', str(port))
    set_setting('smtp_username', username)
    set_setting('smtp_use_tls', '1' if use_tls else '0')
    set_setting('smtp_alert_to', alert_to or username)
    set_setting('smtp_min_severity', min_severity)
    set_setting('smtp_enabled', '1' if enabled else '0')
    if password:  # blank password on an update means "keep the existing one"
        set_credential(SMTP_SYSTEM_ID, 'smtp_password', password)


# 2-4: Slack is a plain incoming-webhook POST -- one URL *is* the
# destination, unlike email's separate host/port/credentials vs. alert_to.
# Reuses the same settings+credentials split as SMTP (the URL is treated as
# a credential, same as the SMTP password, since a leaked webhook URL lets
# anyone post into that channel) under the same synthetic SMTP_SYSTEM_ID row
# -- one extra credential key per channel, not a new table.
def get_webhook_config(prefix):
    """prefix: 'slack'. Returns {url, min_severity} if enabled and a URL is
    set, else None -- same "fully configured or not used" contract as
    get_smtp_config()."""
    if get_setting(f'{prefix}_enabled') != '1':
        return None
    url = get_credential(SMTP_SYSTEM_ID, f'{prefix}_webhook_url')
    if not url:
        return None
    return {'url': url, 'min_severity': get_setting(f'{prefix}_min_severity', 'crit')}


def get_webhook_config_public(prefix):
    return {
        'enabled': get_setting(f'{prefix}_enabled') == '1',
        'minSeverity': get_setting(f'{prefix}_min_severity', 'crit'),
        'urlSet': bool(get_credential(SMTP_SYSTEM_ID, f'{prefix}_webhook_url')),
    }


def set_webhook_config(prefix, url=None, enabled=True, min_severity='crit'):
    set_setting(f'{prefix}_enabled', '1' if enabled else '0')
    set_setting(f'{prefix}_min_severity', min_severity)
    if url:  # blank on an update means "keep the existing one", same as the SMTP password
        set_credential(SMTP_SYSTEM_ID, f'{prefix}_webhook_url', url)


# 2-4 / Kakao Method A: "나에게 보내기" (self-message) via Kakao Login OAuth --
# see alerts/kakao_channel.py for why this is the one Kakao integration that
# IS wired into _dispatch_alert below, unlike real 알림톡 (sending to other
# people). An admin's own Kakao account authorizes once (an OAuth code
# exchanged for an access_token + refresh_token below); every alert after
# that is this module refreshing the access_token when it's stale and
# POSTing to Kakao's own "나에게 보내기" API. Only the account that did the
# OAuth consent receives anything -- there is no concept of "recipients"
# here, which is exactly the Method A/B distinction flagged to the user
# before this was built.
def get_kakao_config():
    """Returns the Kakao config dict (including tokens) if enabled and an
    account has completed the OAuth consent, else None. Same "fully
    configured or not used" contract as get_smtp_config()."""
    if get_setting('kakao_enabled') != '1':
        return None
    rest_api_key = get_setting('kakao_rest_api_key')
    refresh_token = get_credential(SMTP_SYSTEM_ID, 'kakao_refresh_token')
    if not (rest_api_key and refresh_token):
        return None
    return {
        'rest_api_key': rest_api_key,
        'client_secret': get_credential(SMTP_SYSTEM_ID, 'kakao_client_secret'),
        'access_token': get_credential(SMTP_SYSTEM_ID, 'kakao_access_token'),
        'refresh_token': refresh_token,
        'expires_at': int(get_setting('kakao_token_expires_at') or 0),
        'min_severity': get_setting('kakao_min_severity', 'crit'),
    }


def get_kakao_config_public():
    return {
        'enabled': get_setting('kakao_enabled') == '1',
        'minSeverity': get_setting('kakao_min_severity', 'crit'),
        'restApiKeySet': bool(get_setting('kakao_rest_api_key')),
        'clientSecretSet': bool(get_credential(SMTP_SYSTEM_ID, 'kakao_client_secret')),
        'connected': bool(get_credential(SMTP_SYSTEM_ID, 'kakao_refresh_token')),
    }


def set_kakao_config(enabled, rest_api_key=None, client_secret=None, min_severity='crit'):
    set_setting('kakao_enabled', '1' if enabled else '0')
    set_setting('kakao_min_severity', min_severity)
    if rest_api_key:  # blank on an update means "keep the existing one", same as the SMTP password
        set_setting('kakao_rest_api_key', rest_api_key)
    if client_secret:
        set_credential(SMTP_SYSTEM_ID, 'kakao_client_secret', client_secret)


def set_kakao_tokens(access_token, refresh_token, expires_in):
    """Called after the OAuth callback exchanges a code, and again whenever
    alerts/kakao_channel.py refreshes a stale access_token. refresh_token is
    None on a plain refresh when Kakao doesn't reissue one (it only does
    that occasionally) -- kept as-is in that case rather than overwritten
    with None, since set_credential() already no-ops on None but this makes
    the intent explicit at the call site."""
    set_credential(SMTP_SYSTEM_ID, 'kakao_access_token', access_token)
    if refresh_token:
        set_credential(SMTP_SYSTEM_ID, 'kakao_refresh_token', refresh_token)
    # 5-minute safety margin so a near-expiry token gets refreshed proactively
    # instead of failing mid-send and needing the channel's own retry-after-
    # refresh fallback (see alerts/kakao_channel.py).
    set_setting('kakao_token_expires_at', str(int(time.time()) + int(expires_in) - 300))


def disconnect_kakao():
    delete_credential(SMTP_SYSTEM_ID, 'kakao_access_token')
    delete_credential(SMTP_SYSTEM_ID, 'kakao_refresh_token')
    set_setting('kakao_token_expires_at', '0')


def get_sms_config_public():
    return {
        'enabled': get_setting('sms_enabled') == '1',
        'provider': get_setting('sms_provider') or '',
        'senderNumber': get_setting('sms_sender_number') or '',
        'apiKeySet': bool(get_credential(SMTP_SYSTEM_ID, 'sms_api_key')),
    }


def set_sms_config(enabled, provider, sender_number, api_key=None):
    set_setting('sms_enabled', '1' if enabled else '0')
    set_setting('sms_provider', (provider or '').strip())
    set_setting('sms_sender_number', (sender_number or '').strip())
    if api_key:
        set_credential(SMTP_SYSTEM_ID, 'sms_api_key', api_key)


# Kakao Method B (비즈니스 알림톡) via Solapi's AlimTalk API -- see
# alerts/kakao_biz_channel.py for the actual HTTP/HMAC call and for exactly
# what template text needs to be submitted to Kakao for approval (the
# #{제목}/#{내용}/#{시각} variable names are hardcoded on both sides: the
# approved template and this channel's send() call have to agree on them).
# Unlike Method A, this sends to a list of other people (kakao_biz_recipients
# below), which is the whole reason it costs money per message.
def get_kakaobiz_config():
    """Returns the config dict (including the API secret) if enabled, fully
    configured, and at least one recipient is enabled, else None. Same
    "fully configured or not used" contract as get_smtp_config()."""
    if get_setting('kakaobiz_enabled') != '1':
        return None
    api_key = get_setting('kakaobiz_api_key')
    api_secret = get_credential(SMTP_SYSTEM_ID, 'kakaobiz_api_secret')
    pf_id = get_setting('kakaobiz_pf_id')
    template_id = get_setting('kakaobiz_template_id')
    sender_number = get_setting('kakaobiz_sender_number')
    if not (api_key and api_secret and pf_id and template_id and sender_number):
        return None
    recipients = [r['phone'] for r in load_kakaobiz_recipients() if r['enabled']]
    if not recipients:
        return None
    return {
        'api_key': api_key, 'api_secret': api_secret, 'pf_id': pf_id, 'template_id': template_id,
        'sender_number': sender_number, 'sms_fallback': get_setting('kakaobiz_sms_fallback') == '1',
        'recipients': recipients, 'min_severity': get_setting('kakaobiz_min_severity', 'crit'),
    }


def get_kakaobiz_config_public():
    return {
        'enabled': get_setting('kakaobiz_enabled') == '1',
        'minSeverity': get_setting('kakaobiz_min_severity', 'crit'),
        'apiKeySet': bool(get_setting('kakaobiz_api_key')),
        'apiSecretSet': bool(get_credential(SMTP_SYSTEM_ID, 'kakaobiz_api_secret')),
        'pfId': get_setting('kakaobiz_pf_id') or '',
        'templateId': get_setting('kakaobiz_template_id') or '',
        'senderNumber': get_setting('kakaobiz_sender_number') or '',
        'smsFallback': get_setting('kakaobiz_sms_fallback') == '1',
    }


def set_kakaobiz_config(enabled, api_key=None, api_secret=None, pf_id=None, template_id=None,
                         sender_number=None, sms_fallback=False, min_severity='crit'):
    set_setting('kakaobiz_enabled', '1' if enabled else '0')
    set_setting('kakaobiz_min_severity', min_severity)
    set_setting('kakaobiz_sms_fallback', '1' if sms_fallback else '0')
    if api_key:  # blank on an update means "keep the existing one", same as the SMTP password
        set_setting('kakaobiz_api_key', api_key)
    if api_secret:
        set_credential(SMTP_SYSTEM_ID, 'kakaobiz_api_secret', api_secret)
    if pf_id:
        set_setting('kakaobiz_pf_id', pf_id)
    if template_id:
        set_setting('kakaobiz_template_id', template_id)
    if sender_number:
        set_setting('kakaobiz_sender_number', sender_number)


def create_kakaobiz_recipient(name, phone):
    conn = get_db()
    now = int(time.time() * 1000)
    cur = conn.execute(
        'INSERT INTO kakao_biz_recipients(name,phone,enabled,created_at) VALUES (?,?,1,?)',
        (name, phone, now))
    recipient_id = cur.lastrowid
    conn.commit()
    conn.close()
    return recipient_id


def load_kakaobiz_recipients():
    conn = get_db()
    rows = conn.execute('SELECT * FROM kakao_biz_recipients ORDER BY created_at').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_kakaobiz_recipient(recipient_id, name=None, phone=None, enabled=None):
    conn = get_db()
    row = conn.execute('SELECT * FROM kakao_biz_recipients WHERE id=?', (recipient_id,)).fetchone()
    if not row:
        conn.close()
        return False
    d = dict(row)
    conn.execute(
        'UPDATE kakao_biz_recipients SET name=?, phone=?, enabled=? WHERE id=?',
        (name if name is not None else d['name'], phone if phone is not None else d['phone'],
         1 if enabled else 0 if enabled is not None else d['enabled'], recipient_id))
    conn.commit()
    conn.close()
    return True


def delete_kakaobiz_recipient(recipient_id):
    conn = get_db()
    conn.execute('DELETE FROM kakao_biz_recipients WHERE id=?', (recipient_id,))
    conn.commit()
    conn.close()


def _get_alert_channels():
    """Every currently-configured outbound alert channel. Each entry is
    (name, AlertChannel instance, destination, this channel's own min-severity
    floor). Adding a new one later is: write an alerts/<x>_channel.py
    implementing alerts.base.AlertChannel, add a get_<x>_config()/
    set_<x>_config() pair next to get_smtp_config() above for its settings,
    and append one line here -- _dispatch_alert itself never has to change.

    The web channel isn't listed here because it doesn't need dispatching:
    every incident is already a DB row the instant add_incident() writes it,
    and the dashboard's existing 2.2s poll (index.html's syncState) picks it
    up and raises a toast for anything new/escalated/recovered. This list is
    only for channels that need an explicit outbound push. SMS is
    intentionally absent -- see the comment above its settings functions.
    Kakao's destination is the whole config dict (not a single string like
    the others) because alerts/kakao_channel.py may need to refresh the
    access_token mid-send -- see _dispatch_one_channel's kakao branch for
    where the refreshed token gets persisted back."""
    channels = []
    for name in ('email', 'slack', 'kakao', 'kakao_biz'):
        resolved = resolve_alert_channel(name)
        if resolved:
            channel, destination, min_severity = resolved
            channels.append((name, channel, destination, min_severity))
    return channels


def resolve_alert_channel(name):
    """(channel instance, destination, min_severity) for one named channel,
    read fresh from current settings -- or None if it isn't configured. Split
    out of _get_alert_channels() so the retry queue (collector/alert_retry.py)
    can re-resolve a single channel by name at retry time instead of reusing
    whatever destination/credentials were current when the retry was first
    queued (see pending_alert_retries' own comment for why that matters for
    kakao specifically -- a stale access_token would just fail again)."""
    if name == 'email':
        smtp_cfg = get_smtp_config()
        if not smtp_cfg:
            return None
        from alerts.email_channel import EmailChannel
        channel = EmailChannel(smtp_cfg['host'], smtp_cfg['port'], smtp_cfg['username'], smtp_cfg['password'], smtp_cfg['use_tls'])
        return channel, smtp_cfg['alert_to'], smtp_cfg['min_severity']
    if name == 'slack':
        slack_cfg = get_webhook_config('slack')
        if not slack_cfg:
            return None
        from alerts.slack_channel import SlackChannel
        return SlackChannel(), slack_cfg['url'], slack_cfg['min_severity']
    if name == 'kakao':
        kakao_cfg = get_kakao_config()
        if not kakao_cfg:
            return None
        from alerts.kakao_channel import KakaoChannel
        return KakaoChannel(), kakao_cfg, kakao_cfg['min_severity']
    if name == 'kakao_biz':
        kakaobiz_cfg = get_kakaobiz_config()
        if not kakaobiz_cfg:
            return None
        from alerts.kakao_biz_channel import KakaoBizChannel
        return KakaoBizChannel(), kakaobiz_cfg, kakaobiz_cfg['min_severity']
    return None


def send_via_channel(name, channel, destination, severity, source, message):
    """The actual network attempt for one channel, no retry/logging/incident
    logic -- just (ok, err). Used by both _dispatch_one_channel (the first,
    immediate attempt) and collector/alert_retry.py's tick() (every later
    attempt), so the kakao token-refresh side effect only has to be written
    once."""
    subject = f"[InfraSight] {severity.upper()} - {source}"
    if name == 'kakao':
        ok, err, new_tokens = channel.send(destination, subject, message)
        if new_tokens:
            set_kakao_tokens(new_tokens['access_token'], new_tokens.get('refresh_token'), new_tokens['expires_in'])
        return ok, err
    return channel.send(destination, subject, message)


def _dispatch_one_channel(name, channel, destination, severity, source, message):
    # Bug fixed 2026-10-16: email used to retry 3x immediately, back-to-back,
    # in this same short-lived daemon thread (no delay between attempts --
    # not useful against anything but an instant blip), while slack/kakao/
    # kakao_biz had no retry at all and just gave up after one failure.
    # Every channel now gets exactly this one immediate attempt here; a
    # failure enqueues it into pending_alert_retries instead of either
    # looping in place or dropping it, and collector/alert_retry.py's tick()
    # retries it later with real backoff (ALERT_RETRY_BACKOFF_MIN) -- still
    # running even if this process restarts in the meantime, which a
    # daemon-thread retry loop never could.
    ok, err = send_via_channel(name, channel, destination, severity, source, message)
    if name == 'email':
        record_email_alert(int(time.time() * 1000), severity, source, message, destination,
                            'success' if ok else 'failed', None if ok else err, 1)
    if not ok:
        enqueue_alert_retry(name, severity, source, message, err)


def _dispatch_alert(severity, source, message, force=False):
    # Channels used to go out one at a time, in sequence -- email first (up
    # to 3 attempts, each a real SMTP connect+TLS+auth round trip over the
    # network), then other channels only once email's attempt(s) finished. A
    # slow or timing-out mail server didn't just delay the email itself, it
    # delayed every other channel behind it (and blocked the collector's
    # poll loop the whole time, since add_incident() calls this inline).
    # Firing each channel from its own thread means they all start at once,
    # so e.g. Slack lands as soon as its own webhook POST completes instead
    # of waiting on email's.
    #
    # force=True is what add_incident() passes for a recovery ('info')
    # message that actually closed an open incident -- recovery is always
    # rank 0 (_SEVERITY_RANK), so without this it would never clear any
    # channel's min_severity floor (confirmed live: a device that had
    # alerted at crit went back to 'good' and nothing fired). The intent a
    # user asked for -- "tell me when it's back to normal too" -- isn't
    # "recovery is itself a crit-worthy event", so this bypasses the
    # severity floor specifically for recoveries rather than reclassifying
    # 'info' as something higher ranked (which would also start firing for
    # unrelated info-only calls like device registration).
    for name, channel, destination, min_severity in _get_alert_channels():
        if not force and _SEVERITY_RANK.get(severity, 0) < _SEVERITY_RANK.get(min_severity, 2):
            continue
        threading.Thread(target=_dispatch_one_channel, args=(name, channel, destination, severity, source, message),
                          daemon=True).start()
