"""Unit-level regression tests for internal logic that has no HTTP surface
to drive it through functional_tests.py/security_tests.py -- vendor OID
correlation, environment-sensor state mapping, topology/MAC table storage,
incident state-transition rules, and the agent's token-handling fix.

Unlike the other two test files, this one does NOT need a running server:
it imports storage.py/collector/*.py/agent.py directly and exercises them
in-process. Run it from the install directory (same place storage.py lives):

    python unit_tests.py

Why this file exists: the 2026-10 "다른 환경에서 PC에 프로그램 삭제하고..."
session fixed a long list of real bugs (H3C/Aruba-CX/classic-HP SNMP vendor
profiles, the entity_module_filter table-averaging-dilution fix, 3 env-
sensor state converters, LLDP multi-port/stale-link handling, the ack-vs-
recovery incident bug, agent-mode escalation, maintenance-vs-escalation
suppression, the alert retry queue, the agent.py token-in-argv exposure)
by verifying each one with a throwaway scratch script that was never
committed -- so none of it would be caught if someone broke it again later.
This file is those scripts, cleaned up and kept.

Safety contract (same spirit as functional_tests.py):
  - Every device/incident/escalation-tier row this creates is named/IDed
    with a "unittest_" prefix and deleted again at the end of its own test,
    even if that test's assertions fail (try/finally).
  - storage._dispatch_alert and alerts.email_channel.EmailChannel.send are
    monkeypatched for the duration of this run so nothing here can ever
    trigger a real email/Slack/Kakao send on whatever channels happen to be
    configured on this instance.
  - Never writes to a singleton setting your real environment depends on
    (escalation on/off, min severity) without saving and restoring it.
"""
import asyncio
import concurrent.futures
import datetime as datetime_mod
import json
import os
import re
import shutil
import socket
import sqlite3
import sys
import tempfile
import time

import storage
storage.init_db()

from collector import snmp_collector as sc
from collector import snmp_profiles as sp
from collector import agent_collector as ac
from collector import escalation
from collector import sla
from collector.state import LAST_REPORT
from collector import sflow_parser, netflow_parser
import agent
import struct
import validation
import network_bulk_import
import server

results = []


def check(name, condition, detail=''):
    results.append((name, 'PASS' if condition else 'FAIL', detail))
    print(f"[{'PASS' if condition else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not condition else ''))
    return condition


# Safety net for the whole run: no real outbound send, ever.
_dispatch_calls = []
storage._dispatch_alert = lambda *a, **kw: _dispatch_calls.append(a)
from alerts.email_channel import EmailChannel
EmailChannel.send = lambda self, *a, **kw: (True, None)


def run_async(coro):
    return asyncio.get_event_loop().run_until_complete(coro) if asyncio.get_event_loop().is_running() else asyncio.run(coro)


# ======================================================================
# A. MAC/VLAN collection (collector/snmp_collector.py)
# ======================================================================

def test_mac_from_oid_suffix():
    check('A1 _mac_from_oid_suffix decodes a normal index',
          sc._mac_from_oid_suffix('0.1.2.3.4.5') == '00:01:02:03:04:05')
    check('A2 _mac_from_oid_suffix handles max byte values',
          sc._mac_from_oid_suffix('255.255.255.255.255.255') == 'ff:ff:ff:ff:ff:ff')
    check('A3 _mac_from_oid_suffix rejects wrong length', sc._mac_from_oid_suffix('1.2.3') is None)
    check('A4 _mac_from_oid_suffix rejects out-of-range octet', sc._mac_from_oid_suffix('1.2.3.4.5.300') is None)


def test_collect_mac_vlan_table():
    fdb_port = {'0.1.2.3.4.5': 1, '0.1.2.3.4.6': 1, '0.1.2.3.4.7': 2, '0.1.2.3.4.8': 1, '0.1.2.3.4.9': 99}
    fdb_status = {'0.1.2.3.4.5': '3', '0.1.2.3.4.6': '3', '0.1.2.3.4.7': '3', '0.1.2.3.4.8': '4', '0.1.2.3.4.9': '3'}
    base_port_ifindex = {'1': 10001, '2': 10002}
    pvid = {'1': 10, '2': 20}
    if_descr = {'10001': 'GigabitEthernet0/1', '10002': 'GigabitEthernet0/2'}

    async def fake_walk(engine, ip, auth_data, port, oid, timeout):
        # OID_DOT1Q_TP_FDB_PORT는 일부러 빈 dict -- 이 합성 장비는 실측으로
        # 확인한 Cisco 2960S처럼 Q-BRIDGE-MIB 테이블에 응답 안 하는 경우를
        # 흉내내서, 기존 dot1dTpFdbTable+PVID 폴백 경로를 그대로 검증한다.
        return {sc.OID_DOT1D_TP_FDB_PORT: fdb_port, sc.OID_DOT1D_TP_FDB_STATUS: fdb_status,
                sc.OID_DOT1D_BASE_PORT_IFINDEX: base_port_ifindex, sc.OID_DOT1Q_PVID: pvid,
                sc.OID_DOT1Q_TP_FDB_PORT: {}}[oid]

    orig = sc._snmp_walk
    sc._snmp_walk = fake_walk
    try:
        entries = asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', None, 161, if_descr, timeout=1.0))
    finally:
        sc._snmp_walk = orig
    by_mac = {e['mac']: e for e in entries}
    check('A5 learned MACs correlated to ifName/VLAN (dot1d+PVID fallback path)', len(entries) == 4 and
          by_mac['00:01:02:03:04:05'] == {'mac': '00:01:02:03:04:05', 'ifIndex': '10001', 'ifName': 'GigabitEthernet0/1', 'vlanId': 10},
          str(entries))
    check('A6 self-status row excluded', '00:01:02:03:04:08' not in by_mac)
    orphan = by_mac.get('00:01:02:03:04:09')
    check('A7 bridge port with no ifIndex mapping handled safely (no crash)',
          orphan is not None and orphan['ifIndex'] is None and orphan['ifName'] == '' and orphan['vlanId'] is None)


def test_mac_vlan_from_dot1q_oid_suffix():
    vlan_id, mac = sc._mac_vlan_from_dot1q_oid_suffix('10.0.1.2.3.4.5')
    check('A8 dot1q suffix decodes vlan + mac correctly', vlan_id == 10 and mac == '00:01:02:03:04:05', (vlan_id, mac))
    vlan_id, mac = sc._mac_vlan_from_dot1q_oid_suffix('1.2.3')
    check('A9 dot1q suffix rejects wrong length', mac is None, (vlan_id, mac))
    vlan_id, mac = sc._mac_vlan_from_dot1q_oid_suffix('0.1.2.3.4.5.6')
    check('A10 dot1q suffix rejects vlan id 0 (not a valid VLAN)', mac is None, (vlan_id, mac))


def test_collect_mac_vlan_table_prefers_dot1q_when_available():
    # 신규 기능(2026-10-16, "MAC/VLAN 정보 확장") -- HPE/Aruba(classic)
    # 실장비에 직접 걸어서 확인한 대로, dot1qTpFdbTable이 응답하면(Cisco와
    # 달리 커뮤니티 컨텍스트 없이도 바로 보임) 그게 우선이고 PVID 근사치는
    # 전혀 안 쓰인다 -- 트렁크 포트에서도 정확한 VLAN을 돌려줘야 함.
    base_port_ifindex = {'1': 10001, '2': 10002}
    if_descr = {'10001': 'GigabitEthernet0/1', '10002': 'GigabitEthernet0/2'}
    # VLAN 999는 포트1의 PVID(가정상 10)와 다름 -- dot1q 경로를 썼다는 걸
    # 확실히 구분하기 위해 일부러 PVID와 다른 값으로 둠.
    dot1q_port = {'999.0.1.2.3.4.5': 1, '20.0.1.2.3.4.6': 2}
    dot1q_status = {'999.0.1.2.3.4.5': '3', '20.0.1.2.3.4.6': '3'}

    async def fake_walk(engine, ip, auth_data, port, oid, timeout):
        return {
            sc.OID_DOT1D_BASE_PORT_IFINDEX: base_port_ifindex,
            sc.OID_DOT1Q_TP_FDB_PORT: dot1q_port,
            sc.OID_DOT1Q_TP_FDB_STATUS: dot1q_status,
        }[oid]

    orig = sc._snmp_walk
    sc._snmp_walk = fake_walk
    try:
        entries = asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', None, 161, if_descr, timeout=1.0))
    finally:
        sc._snmp_walk = orig
    by_mac = {e['mac']: e for e in entries}
    check('A11 dot1q path used when it answers -- exact per-MAC VLAN, not a PVID guess',
          by_mac.get('00:01:02:03:04:05', {}).get('vlanId') == 999, by_mac)
    check('A12 second entry correlated to its own port/VLAN correctly',
          by_mac.get('00:01:02:03:04:06') == {'mac': '00:01:02:03:04:06', 'ifIndex': '10002', 'ifName': 'GigabitEthernet0/2', 'vlanId': 20},
          by_mac)


def test_collect_mac_cisco_per_vlan():
    # 2026-12-23: Cisco는 기본 커뮤니티로 VLAN 1의 MAC만 보여서 "<커뮤니티>@<VLAN>"으로
    # VLAN마다 다시 묻는다. 합성 장비: VLAN 1(기본)=MAC 1개, VLAN 20=MAC 2개(하나는 VLAN 1과
    # 중복), VLAN 30=포트 없음, VLAN 1002(예약)는 묻지 않아야 함.
    if_descr = {'10001': 'Gi1/0/1', '10002': 'Gi1/0/2', '10003': 'Gi1/0/3'}
    asked = []
    per_comm = {
        'pub': {sc.OID_DOT1D_BASE_PORT_IFINDEX: {'1': 10001, '2': 10002, '3': 10003},
                sc.OID_DOT1D_TP_FDB_PORT: {'0.1.2.3.4.5': 1}, sc.OID_DOT1D_TP_FDB_STATUS: {'0.1.2.3.4.5': '3'},
                sc.OID_DOT1Q_TP_FDB_PORT: {},
                sc.OID_CISCO_VTP_VLAN_STATE: {'1.1': 1, '1.20': 1, '1.30': 1, '1.40': 2, '1.1002': 1}},
        'pub@20': {sc.OID_DOT1D_BASE_PORT_IFINDEX: {'2': 10002, '3': 10003},
                   sc.OID_DOT1D_TP_FDB_PORT: {'0.1.2.3.4.5': 2, '0.1.2.3.4.6': 3, '0.1.2.3.4.7': 3},
                   sc.OID_DOT1D_TP_FDB_STATUS: {'0.1.2.3.4.5': '3', '0.1.2.3.4.6': '3', '0.1.2.3.4.7': '4'}},
        'pub@30': {sc.OID_DOT1D_BASE_PORT_IFINDEX: {}},
    }

    async def fake_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, **_kw):
        asked.append(auth_data.communityName)
        r = per_comm.get(auth_data.communityName, {}).get(oid, {})
        return (r, True) if return_status else r

    orig = sc._snmp_walk
    sc._snmp_walk = fake_walk
    try:
        auth = sc.CommunityData('pub', mpModel=1)
        entries = asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', auth, 161, if_descr, timeout=1.0))
    finally:
        sc._snmp_walk = orig
    by_mac = {e['mac']: e for e in entries}
    check('A13 Cisco: VLAN 1 (default community) + VLAN 20 (pub@20) MACs both collected, duplicates kept once',
          len(entries) == 2 and by_mac['00:01:02:03:04:05']['vlanId'] == 1
          and by_mac.get('00:01:02:03:04:06') == {'mac': '00:01:02:03:04:06', 'ifIndex': '10003', 'ifName': 'Gi1/0/3', 'vlanId': 20},
          entries)
    check('A14 Cisco: non-operational(40) and reserved(1002) VLANs not asked',
          'pub@40' not in asked and 'pub@1002' not in asked and 'pub@1' not in asked and 'pub@30' in asked, sorted(set(asked)))

    # "@VLAN"을 안 받는 장비(무응답)면 첫 VLAN에서 멈추고 기본 결과만 돌려준다.
    asked.clear()

    async def silent_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, **_kw):
        asked.append(auth_data.communityName)
        if '@' in auth_data.communityName:
            return ({}, False) if return_status else {}
        r = per_comm['pub'].get(oid, {})
        return (r, True) if return_status else r
    sc._snmp_walk = silent_walk
    try:
        entries = asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, if_descr, timeout=1.0))
    finally:
        sc._snmp_walk = orig
    check('A15 Cisco: device ignoring community@vlan -> stops after 2 silent VLANs in a row, default VLAN 1 MACs kept',
          len(entries) == 1 and sorted({c for c in asked if '@' in c}) == ['pub@20', 'pub@30'], (entries, asked))

    # 2026-12-24: VLAN 하나만 무응답(현장 Nexus의 101/200처럼)이면 다음 VLAN은 계속 묻는다.
    asked.clear()

    async def one_silent_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, **_kw):
        asked.append(auth_data.communityName)
        if auth_data.communityName == 'pub@20':
            return ({}, False) if return_status else {}
        if auth_data.communityName == 'pub@30':
            r = {sc.OID_DOT1D_BASE_PORT_IFINDEX: {'2': 10002}, sc.OID_DOT1D_TP_FDB_PORT: {'0.1.2.3.4.8': 2},
                 sc.OID_DOT1D_TP_FDB_STATUS: {'0.1.2.3.4.8': '3'}}.get(oid, {})
        else:
            r = per_comm['pub'].get(oid, {})
        return (r, True) if return_status else r
    sc._snmp_walk = one_silent_walk
    try:
        entries = asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, if_descr, timeout=1.0))
    finally:
        sc._snmp_walk = orig
    check('A15b Cisco: one silent VLAN does not stop the rest -- next VLAN MACs still collected',
          {e['mac']: e['vlanId'] for e in entries} == {'00:01:02:03:04:05': 1, '00:01:02:03:04:08': 30}, (entries, asked))

    # "@VLAN"을 받긴 하지만 VLAN과 상관없이 기본과 똑같은 표를 돌려주는 장비 -> 첫 VLAN에서 멈춤
    # (그대로 두면 큰 MAC 표를 VLAN 수만큼 반복해서 받게 됨).
    asked.clear()

    async def same_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, **_kw):
        asked.append(auth_data.communityName)
        r = per_comm['pub'].get(oid, {}) if oid != sc.OID_CISCO_VTP_VLAN_STATE or '@' not in auth_data.communityName else {}
        return (r, True) if return_status else r
    sc._snmp_walk = same_walk
    try:
        entries = asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, if_descr, timeout=1.0))
    finally:
        sc._snmp_walk = orig
    check('A16 Cisco: device returning the default table for every @vlan -> stops after first VLAN',
          len(entries) == 1 and sorted({c for c in asked if '@' in c}) == ['pub@20'], (entries, sorted(set(asked))))

    # 2026-12-24 2차(현장 Nexus): VTP 표에 VLAN 9가 없어도 SVI 이름(Vlan9)·포트 access VLAN·Q-BRIDGE
    # 정적 VLAN에서 찾아 "pub@9"로 묻는다.
    asked.clear()
    if_descr2 = dict(if_descr, **{'20001': 'Vlan9', '20002': 'Vlan5000', '20003': 'Vlan1'})
    extra = {
        'pub': dict(per_comm['pub'], **{sc.OID_CISCO_VTP_VLAN_STATE: {'1.2': 1},
                                         sc.OID_CISCO_VM_VLAN: {'10001': 11, '10002': 1},
                                         sc.OID_DOT1Q_VLAN_STATIC_ROW_STATUS: {'12': 1, '1003': 1}}),
        'pub@9': {sc.OID_DOT1D_BASE_PORT_IFINDEX: {'3': 10003}, sc.OID_DOT1D_TP_FDB_PORT: {'0.1.2.3.4.9': 3},
                  sc.OID_DOT1D_TP_FDB_STATUS: {'0.1.2.3.4.9': '3'}},
    }

    async def extra_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, **_kw):
        asked.append(auth_data.communityName)
        r = extra.get(auth_data.communityName, {}).get(oid, {})
        return (r, True) if return_status else r
    sc._snmp_walk = extra_walk
    try:
        ids = asyncio.run(sc._cisco_vlan_ids(None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, 1.0, if_descr2))
        entries = asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, if_descr2, timeout=1.0))
    finally:
        sc._snmp_walk = orig
    check('A17 Cisco: VTP 표에 없는 VLAN도 SVI 이름/포트 access VLAN/Q-BRIDGE에서 찾아 묻는다(1·예약 VLAN·범위 밖 제외)',
          ids == [2, 9, 11, 12] and any(e['mac'] == '00:01:02:03:04:09' and e['vlanId'] == 9 and e['ifName'] == 'Gi1/0/3' for e in entries),
          (ids, entries))

    # VLAN이 많아 한 주기 시간 상한을 넘으면: 다음 주기엔 멈춘 곳부터, 못 간 VLAN은 직전 결과 유지
    import types as _types
    clock = [0.0]
    many = {'pub': dict(per_comm['pub'], **{sc.OID_CISCO_VTP_VLAN_STATE: {f'1.{v}': 1 for v in (10, 20, 30, 40)}})}
    for v in (10, 20, 30, 40):
        many[f'pub@{v}'] = {sc.OID_DOT1D_BASE_PORT_IFINDEX: {'1': 10001},
                            sc.OID_DOT1D_TP_FDB_PORT: {f'0.9.9.9.9.{v}': 1}, sc.OID_DOT1D_TP_FDB_STATUS: {f'0.9.9.9.9.{v}': '3'}}

    async def slow_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, **_kw):
        if '@' in auth_data.communityName and oid == sc.OID_DOT1D_BASE_PORT_IFINDEX:
            clock[0] += 8.0   # VLAN 하나에 8초 -> 15초 상한이면 한 주기에 2개
        r = many.get(auth_data.communityName, {}).get(oid, {})
        return (r, True) if return_status else r
    real_time, real_slow = sc.time, sc.CISCO_SLOW_REQ_SEC
    sc.time = _types.SimpleNamespace(monotonic=lambda: clock[0], time=real_time.time, thread_time=real_time.thread_time)
    sc.CISCO_SLOW_REQ_SEC = 100   # 여기선 시간 상한만 본다(느림 판단은 A20)
    sc._snmp_walk = slow_walk
    st = {}
    try:
        run = lambda: {e['vlanId'] for e in asyncio.run(sc._collect_mac_vlan_table(
            None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, if_descr, timeout=1.0, vlan_state=st)) if e['vlanId'] != 1}
        first = run()
        nxt = st.get('next')
        second = run()
        sc.CISCO_SLOW_REQ_SEC = real_slow   # A20: 요청당 응답이 느리면 VLAN 하나만 읽고 멈춘다
        clock[0] = 0.0
        st2 = {}
        slow_first = {e['vlanId'] for e in asyncio.run(sc._collect_mac_vlan_table(
            None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, if_descr, timeout=1.0, vlan_state=st2)) if e['vlanId'] != 1}
    finally:
        sc._snmp_walk = orig
        sc.time = real_time
        sc.CISCO_SLOW_REQ_SEC = real_slow
    check('A18 Cisco: 시간 상한에 걸리면 다음 주기는 멈춘 VLAN부터 묻고, 못 간 VLAN은 직전 결과로 채운다',
          first == {10, 20} and nxt == 2 and second == {10, 20, 30, 40}, (first, nxt, second))
    check('A20 Cisco: 장비 응답이 느려지면(요청당 평균 상한 초과) 그 주기는 바로 멈추고 다음 주기는 그다음 VLAN부터',
          slow_first == {10} and st2.get('next') == 1 and st2.get('slowStops') == 1, (slow_first, st2.get('next'), st2.get('slowStops')))

    # A19: GETBULK(한꺼번에)로 읽으면 한 줄 건너 하나씩만 주는 장비(현장 Nexus 9504) -- VLAN 표를 한 줄씩으로도
    # 읽어 비교해서 건너뛰기를 알아채고, 그 장비의 MAC 표는 한 줄씩 읽어 빠짐없이 모은다.
    full = {
        'pub': {sc.OID_DOT1D_BASE_PORT_IFINDEX: {'1': 10001, '2': 10002, '3': 10003},
                sc.OID_CISCO_VTP_VLAN_STATE: {f'1.{v}': 1 for v in (1, 2, 3, 4, 5, 6)}},
    }
    for v in (2, 3, 4, 5, 6):
        macs = {f'0.8.8.8.{v}.{n}': 1 + n % 3 for n in range(6)}
        full[f'pub@{v}'] = {sc.OID_DOT1D_BASE_PORT_IFINDEX: {'1': 10001, '2': 10002, '3': 10003},
                            sc.OID_DOT1D_TP_FDB_PORT: macs, sc.OID_DOT1D_TP_FDB_STATUS: {k: '3' for k in macs}}
    modes = []

    async def skip_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, bulk=True, **_kw):
        modes.append((auth_data.communityName, oid, bulk))
        r = full.get(auth_data.communityName, {}).get(oid, {})
        if bulk:   # 한 줄 건너 하나씩
            r = {k: r[k] for i, k in enumerate(sorted(r, key=lambda s: [int(x) for x in s.split('.')])) if i % 2 == 1}
        return (r, True) if return_status else r
    sc._snmp_walk = skip_walk
    st3 = {}
    try:
        got = asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, if_descr,
                                                     timeout=1.0, vlan_state=st3))
        modes_skip = list(modes)
        modes.clear()
        full_ok = {k: v for k, v in full.items()}
        # 건너뛰지 않는 정상 장비는 한 줄씩 읽기를 쓰지 않는다(VLAN 표 비교 한 번만)
        async def normal_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, bulk=True, **_kw):
            modes.append((auth_data.communityName, oid, bulk))
            r = full_ok.get(auth_data.communityName, {}).get(oid, {})
            return (r, True) if return_status else r
        sc._snmp_walk = normal_walk
        st4 = {}
        asyncio.run(sc._collect_mac_vlan_table(None, '0.0.0.0', sc.CommunityData('pub', mpModel=1), 161, if_descr,
                                               timeout=1.0, vlan_state=st4))
    finally:
        sc._snmp_walk = orig
    per_vlan = {}
    for e in got:
        per_vlan[e['vlanId']] = per_vlan.get(e['vlanId'], 0) + 1
    nonbulk_ctx = {c for c, o, b in modes_skip if not b and '@' in c}
    check('A19 Cisco: GETBULK에서 줄을 건너뛰는 장비를 알아채고 VLAN·MAC 표를 한 줄씩 읽어 빠짐없이 모은다',
          st3.get('bulkSkips') is True and per_vlan == {2: 6, 3: 6, 4: 6, 5: 6, 6: 6}
          and nonbulk_ctx == {'pub@2', 'pub@3', 'pub@4', 'pub@5', 'pub@6'}, (st3.get('bulkSkips'), per_vlan, sorted(nonbulk_ctx)))
    nonbulk_normal = [(c, o) for c, o, b in modes if not b]
    check('A19b 정상 장비는 VLAN 표 비교 한 번 말고는 한 줄씩 읽기를 쓰지 않는다',
          st4.get('bulkSkips') is False and nonbulk_normal == [('pub', sc.OID_CISCO_VTP_VLAN_STATE)], nonbulk_normal)


def test_lag_members():
    # 2026-12-24: 묶음 포트(포트채널)에 속한 실제 포트 -> 묶음 인터페이스. 1순위 IEEE8023-LAG-MIB,
    # 없으면 ifStackTable에서 상위가 묶음 이름인 것만(서브인터페이스·VLAN 등은 제외).
    if_descr = {'1': 'Ethernet1/1', '2': 'Ethernet1/2', '3': 'Ethernet1/3', '4': 'Ethernet1/4',
                '100': 'port-channel10', '200': 'Vlan20', '300': 'Ethernet1/3.10'}
    tables = {}

    async def fake_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, **_kw):
        r = tables.get(oid, {})
        return (r, True) if return_status else r
    orig = sc._snmp_walk
    sc._snmp_walk = fake_walk
    try:
        tables[sc.OID_LAG_ATTACHED_AGG_ID] = {'1': 100, '2': 100, '3': 0, '4': 999}
        lag = asyncio.run(sc._collect_lag_members(None, '0.0.0.0', None, 161, if_descr, 1.0))
        check('LG1 LAG-MIB: 묶음에 붙은 포트만(0, 모르는 ifIndex는 제외)', lag == {'1': '100', '2': '100'}, lag)
        tables.clear()
        tables[sc.OID_IF_STACK_STATUS] = {'100.1': 1, '100.2': 1, '100.4': 2, '200.3': 1, '300.3': 1, '0.100': 1, '100.0': 1}
        lag = asyncio.run(sc._collect_lag_members(None, '0.0.0.0', None, 161, if_descr, 1.0))
        check('LG2 ifStack 대체: 상위가 묶음 이름이고 활성(1)인 것만 -- VLAN/서브인터페이스/비활성 제외', lag == {'1': '100', '2': '100'}, lag)
        tables.clear()
        check('LG3 응답 없으면 빈 결과', asyncio.run(sc._collect_lag_members(None, '0.0.0.0', None, 161, if_descr, 1.0)) == {})
    finally:
        sc._snmp_walk = orig
    names_ok = [bool(sc._LAG_NAME_RE.match(n)) for n in ('port-channel10', 'Port-channel1', 'Po3', 'Bridge-Aggregation1', 'ae0', 'Trk1', 'Eth-Trunk2')]
    names_no = [bool(sc._LAG_NAME_RE.match(n)) for n in ('Ethernet1/1', 'Vlan10', 'GigabitEthernet1/0/1', 'mgmt0', 'Loopback0')]
    check('LG4 묶음 인터페이스 이름 판정', all(names_ok) and not any(names_no), (names_ok, names_no))


def test_mac_search():
    # 2026-12-24 "맥주소가 검색 가능하게": 모든 스위치 MAC 표에서 MAC 일부(구분자 아무거나)/IP 앞부분 검색
    undo = _ac_env()
    try:
        conn = storage.get_db()
        for did, name in (('sw1', 'CORE'), ('sw2', 'EDGE')):
            conn.execute('INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES (?,?,?,?,?,?,?,?)',
                         (did, 'net', name, 'snmp', '10.9.0.' + did[-1], None, '{}', 0))
        conn.commit()
        conn.close()
        up = [{'mac': f'aa:bb:cc:00:00:{i:02x}', 'ifIndex': '100', 'ifName': 'port-channel10', 'vlanId': 10} for i in range(8)]
        storage.replace_mac_table('sw1', up + [{'mac': '3c:52:82:a1:b2:c3', 'ifIndex': '100', 'ifName': 'port-channel10', 'vlanId': 20}])
        storage.replace_mac_table('sw2', [{'mac': '3c:52:82:a1:b2:c3', 'ifIndex': '5', 'ifName': 'Gi1/0/5', 'vlanId': 20}])
        storage.replace_arp_table('sw1', [{'ip': '192.168.21.77', 'mac': '3c:52:82:a1:b2:c3', 'ifIndex': None, 'ifName': None}])
        res = [storage.search_mac_table(q) for q in ('3c:52:82', '3C52.82A1', '3c-52-82-a1-b2-c3', 'a1b2c3')]
        check('MS1 구분자/대소문자와 상관없이 같은 MAC을 찾는다', all(r['total'] == 2 for r in res), [r['total'] for r in res])
        r = res[0]
        check('MS2 접속 포트(MAC 적은 포트)가 먼저, IP와 포트별 MAC 수가 붙는다',
              [x['device_name'] for x in r['rows']] == ['EDGE', 'CORE'] and r['rows'][0]['port_mac_count'] == 1
              and r['rows'][1]['port_mac_count'] == 9 and r['rows'][0]['ip'] == '192.168.21.77', r)
        r = storage.search_mac_table('192.168.21.7')
        check('MS3 IP 앞부분으로도 찾는다(IP 모양이면 MAC으로는 안 봄), Cisco식 MAC 표기는 MAC으로',
              r['kind'] == 'ip' and r['total'] == 2 and storage.search_mac_table('aabb.cc00')['kind'] == 'mac'
              and storage.search_mac_table('0011.2233')['kind'] == 'mac', r)
        check('MS4 MAC/IP가 아니거나 너무 짧으면 찾지 않는다',
              all(storage.search_mac_table(q)['kind'] is None for q in ('CORE', 'abc', '', 'zz:zz', "3c52' OR 1=1")))
        r = storage.search_mac_table('aabbcc', limit=3)
        check('MS5 결과 수 제한과 전체 건수', len(r['rows']) == 3 and r['total'] == 8, r['total'])
        storage.create_user('ms_view', 'Unittest-Pass-123!', 'VIEWER')
        view = _zt_client('ms_view', 'VIEWER', '10.5.0.1')
        anon = server.app.test_client()
        a = anon.get('/api/mac-search?q=3c52').status_code
        j = view.get('/api/mac-search?q=3c52').get_json()
        check('MS6 /api/mac-search: 로그인 필요, 조회 계정이면 결과', a == 401 and j['total'] == 2, (a, j))
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'index.html'), encoding='utf-8') as f:
            html = f.read()
        check('MS7 화면: 묶음 포트 MAC을 실제 포트에 보여주고, 포트맵 검색창과 네트워크 화면 MAC 검색이 있다',
              'viaLag: f.lagName' in html and 'id="portmap-mac-search"' in html and "apiFetch('/api/mac-search?q='" in html
              and 'function macQueryMatcher(q, minHex)' in html and 'id="net-mac-results"' in html)
    finally:
        undo()


def test_replace_mac_table():
    dev = 'unittest_mac_dev'
    conn = storage.get_db()
    conn.execute("DELETE FROM mac_table WHERE device_id=?", (dev,))
    conn.commit()
    conn.close()
    try:
        storage.replace_mac_table(dev, [
            {'mac': 'aa:bb:cc:dd:ee:01', 'ifIndex': '1', 'ifName': 'Gi0/1', 'vlanId': 10},
            {'mac': 'aa:bb:cc:dd:ee:02', 'ifIndex': '2', 'ifName': 'Gi0/2', 'vlanId': 20},
        ])
        check('A8 replace_mac_table initial write', len(storage.load_mac_table(dev)) == 2)
        storage.replace_mac_table(dev, [
            {'mac': 'aa:bb:cc:dd:ee:02', 'ifIndex': '2', 'ifName': 'Gi0/2', 'vlanId': 20},
            {'mac': 'aa:bb:cc:dd:ee:03', 'ifIndex': '3', 'ifName': 'Gi0/3', 'vlanId': 30},
        ])
        macs = {r['mac'] for r in storage.load_mac_table(dev)}
        check('A9 replace_mac_table drops aged-out MAC, keeps/adds the rest', macs == {'aa:bb:cc:dd:ee:02', 'aa:bb:cc:dd:ee:03'}, str(macs))
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM mac_table WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()


# ======================================================================
# B. Topology/LLDP (collector/lldp.py, storage.py device_links)
# ======================================================================

def test_top_level_module_indices():
    ent_class = {'74': 9, '75': 6, '77': 7, '78': 8, '79': 8}
    ent_contained = {'74': 11, '75': 12, '77': 14, '78': 15, '79': 16}
    top = sc._top_level_module_indices(ent_class, ent_contained)
    check('B1 top-level module found with no nesting', top == ['74'], str(top))

    # Real A5500 shape: 164 (SubCard0) nested inside 74 (Board) via a
    # container -- and values are ints, like real pysnmp objects, not str,
    # which is the exact type-mismatch bug this function had once already.
    ent_class2 = {'2': 3, '11': 5, '74': 9, '75': 6, '77': 7, '78': 8, '79': 8, '137': 5, '164': 9}
    ent_contained2 = {'11': 2, '74': 11, '75': 12, '77': 14, '78': 15, '79': 16, '137': 74, '164': 137}
    top2 = sc._top_level_module_indices(ent_class2, ent_contained2)
    check('B2 nested subcard correctly excluded (int-typed values)', top2 == ['74'], str(top2))


def test_replace_lldp_links():
    from_id = 'unittest_lldp_from'
    conn = storage.get_db()
    conn.execute("DELETE FROM device_links WHERE from_device_id=?", (from_id,))
    conn.commit()
    conn.close()
    try:
        storage.replace_lldp_links(from_id, [('neighbor_x', '1', 'Gi0/1'), ('neighbor_x', '2', 'Gi0/2')])
        conn = storage.get_db()
        rows = conn.execute("SELECT local_port FROM device_links WHERE from_device_id=? ORDER BY local_port", (from_id,)).fetchall()
        conn.close()
        check('B3 same neighbor on 2 local ports kept as 2 separate rows',
              [r['local_port'] for r in rows] == ['1', '2'], str(rows))

        storage.replace_lldp_links(from_id, [('neighbor_x', '2', 'Gi0/2'), ('neighbor_y', '3', 'Gi0/3')])
        conn = storage.get_db()
        rows2 = conn.execute("SELECT to_device_id, local_port FROM device_links WHERE from_device_id=?", (from_id,)).fetchall()
        conn.close()
        keys = {(r['to_device_id'], r['local_port']) for r in rows2}
        check('B4 disappeared neighbor (port 1) removed, survivor + new one correct',
              keys == {('neighbor_x', '2'), ('neighbor_y', '3')}, str(keys))
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM device_links WHERE from_device_id=?", (from_id,))
        conn.commit()
        conn.close()


def test_lldp_bidirectional_confirmation():
    # 신규 기능(2026-10-16, "LLDP 양방향 확인 여부"): A가 포트1에서 B를,
    # B가 포트2에서 A를 봤다고 서로 맞교대로(local/remote 포트가 정확히
    # 뒤집힘) 보고하면 confirmed=True. C는 D를 봤다고 보고했지만 D는
    # InfraSight에 등록 안 돼 있거나 LLDP가 꺼져 있어 반대 방향 보고가
    # 전혀 없는 상황 -- confirmed=False여야 한다.
    a, b, c = 'unittest_lldp_a', 'unittest_lldp_b', 'unittest_lldp_c'
    conn = storage.get_db()
    for x in (a, b, c):
        conn.execute("DELETE FROM device_links WHERE from_device_id=? OR to_device_id=?", (x, x))
    conn.commit()
    conn.close()
    try:
        storage.replace_lldp_links(a, [(b, '1', '2')])   # A: 포트1에서 B를 봤고, B의 포트가 2라고 보고
        storage.replace_lldp_links(b, [(a, '2', '1')])   # B: 포트2에서 A를 봤고, A의 포트가 1이라고 보고 (맞교대)
        storage.replace_lldp_links(c, [('unittest_lldp_unregistered_d', '1', '1')])  # C만 보고, 반대쪽 없음
        links = {(l['from_device_id'], l['to_device_id']): l['confirmed'] for l in storage.load_device_links()
                 if l['from_device_id'] in (a, b, c)}
        check('B5 A->B confirmed (B reported the exact reverse)', links.get((a, b)) is True, links)
        check('B6 B->A confirmed (symmetric)', links.get((b, a)) is True, links)
        check('B7 C->unregistered-D NOT confirmed (no reverse report exists)',
              links.get((c, 'unittest_lldp_unregistered_d')) is False, links)
    finally:
        conn = storage.get_db()
        for x in (a, b, c):
            conn.execute("DELETE FROM device_links WHERE from_device_id=? OR to_device_id=?", (x, x))
        conn.commit()
        conn.close()


def test_lldp_walk_distinguishes_failure_from_confirmed_empty():
    # 신규 기능(2026-10-16, "오래된 링크와 수집 실패를 실제 단절과 구별"):
    # _snmp_walk(return_status=True)가 "끝까지 확인했는데 0개"와 "도중에
    # 에러로 끊김"을 구분하는지, 그리고 walk_lldp_neighbors가 그 신호를
    # 그대로 confirmed로 전달하는지 확인. 실제 장비의 LLDP를 그 자리에서
    # 끄거나 SNMP를 끊어서 재현할 방법이 없어 합성 데이터로만 검증.
    async def fake_walk_confirmed_empty(engine, ip, auth_data, port, oid, timeout, return_status=False):
        return ({}, True) if return_status else {}

    async def fake_walk_failed(engine, ip, auth_data, port, oid, timeout, return_status=False):
        return ({}, False) if return_status else {}

    from collector import lldp as lldp_mod
    orig = sc._snmp_walk
    try:
        sc._snmp_walk = fake_walk_confirmed_empty
        result = asyncio.run(lldp_mod.walk_lldp_neighbors(None, '0.0.0.0', None, 161))
        check('B8 confirmed-empty walk -> neighbors=[] AND confirmed=True (real "no neighbors" signal)',
              (result['neighbors'], result['confirmed']) == ([], True), result)

        sc._snmp_walk = fake_walk_failed
        result = asyncio.run(lldp_mod.walk_lldp_neighbors(None, '0.0.0.0', None, 161))
        check('B9 failed walk -> neighbors=[] AND confirmed=False (collection failure, not a real disconnect)',
              (result['neighbors'], result['confirmed']) == ([], False), result)
    finally:
        sc._snmp_walk = orig


def test_snmp_cpu_budget_and_if_cache():
    # 2026-12-23 신규 현장(스위치 30대): 수집 CPU가 코어 하나를 넘어 웹이 먹통 -> 재시작 반복.
    # 1) 장비별 폴링 간격 = 전 장비 폴링 CPU 합 / 상한. 2) 인터페이스 이름은 확장 주기에만 다시 걷기.
    saved = dict(sc._POLL_CPU)
    sc._POLL_CPU.clear()
    try:
        now = 1000000.0
        for i in range(30):
            sc.record_poll_cpu(f'd{i}', 0.2, now)
        gap = sc.poll_gap_sec(now)
        check('A17 poll gap = total poll CPU / budget (30 x 0.2s / 0.4 = 15s)', abs(gap - 6.0 / sc.SNMP_CPU_BUDGET) < 1e-6, gap)
        e = {}
        first = sc.should_poll('d0', e, now)
        check('A18 many devices: first poll is spread within the gap (not all at server start)',
              first is False and now - gap <= e['_lastPollStart'] <= now, (first, e))
        e['_lastPollStart'] = now
        check('A19 tick before the gap is skipped', sc.should_poll('d0', e, now + gap - 1) is False)
        check('A20 tick after the gap polls', sc.should_poll('d0', e, now + gap + 0.1) is True)
        sc.should_poll('new-dev', {}, now)
        check('A20b unmeasured device is counted with an estimate right away',
              abs(sc.poll_gap_sec(now) - (6.0 + sc.FIRST_POLL_CPU_GUESS) / sc.SNMP_CPU_BUDGET) < 1e-6)
        check('A21 stale measurements (deleted devices) drop out of the total',
              sc.poll_gap_sec(now + sc.POLL_CPU_STALE_SEC + 1) == 0)
        sc._POLL_CPU.clear()
        sc.record_poll_cpu('few', 0.1, now)
        check('A22 few devices -> gap stays under the normal 2s tick', sc.poll_gap_sec(now) < 2.0, sc.poll_gap_sec(now))
        check('A22b few devices -> first tick polls immediately', sc.should_poll('few', {}, now) is True)
    finally:
        sc._POLL_CPU.clear()
        sc._POLL_CPU.update(saved)

    asked = []

    async def fake_walk(engine, ip, auth_data, port, oid, timeout=1.5, max_rows=256, retries=1, return_status=False, **_kw):
        asked.append(oid)
        return {sc.OID_IF_DESCR: {'1': 'Gi1'}, sc.OID_IF_IN_OCTETS: {'1': 5}, sc.OID_IF_OUT_OCTETS: {'1': 6}}.get(oid, {})

    async def fake_get(engine, ip, auth_data, port, oids, timeout=1.5):
        return ['sw', 'Cisco IOS Software', '100'], None

    og, ow = sc._snmp_get, sc._snmp_walk
    sc._snmp_get, sc._snmp_walk = fake_get, fake_walk
    try:
        cache = {'ifDescr': {'1': 'Gi1'}, 'ifAlias': {'1': 'uplink'}, 'counterBits': 32}
        r = asyncio.run(sc._snmp_poll('0.0.0.0', None, 161, 'net', 1.0, 'generic', False, False, engine=object(), if_cache=cache))
        check('A23 cached interface names reused between extended polls (no ifDescr/ifAlias/HC walk)',
              sc.OID_IF_DESCR not in asked and sc.OID_IF_ALIAS not in asked and sc.OID_IF_HC_IN_OCTETS not in asked
              and r['ifAlias'] == {'1': 'uplink'} and r['in_oct'] == {'1': 5} and r['ifCounterBits'] == 32, (asked, r.get('ifAlias')))
        asked.clear()
        asyncio.run(sc._snmp_poll('0.0.0.0', None, 161, 'net', 1.0, 'generic', False, True, engine=object(), if_cache=cache))
        check('A24 extended poll re-walks names and 64-bit counters', sc.OID_IF_DESCR in asked and sc.OID_IF_HC_IN_OCTETS in asked, asked)
    finally:
        sc._snmp_get, sc._snmp_walk = og, ow


def test_loadstats_summary():
    from collector import loadstats
    line, busy = loadstats.summarize({'수집': 24.0, '웹': 6.0, '기타': 0.1}, 60.0,
                                     {'/api/state': [50, 20.0, 4.0], '/api/system/health-public': [2, 0.02, 0.01]}, 12.5, 30)
    check('A25 load line shows CPU per thread group, poll gap and slowest requests',
          'CPU 50%' in line and '수집 40%' in line and '웹 10%' in line and '12.5초' in line and '30대' in line
          and '/api/state 50건 평균 0.4초 최대 4.0초' in line and busy, line)
    _, quiet = loadstats.summarize({'수집': 3.0}, 60.0, {'/api/state': [10, 1.0, 0.2]}, 1.0, 5)
    check('A26 quiet minute is not flagged busy (logged only every 10 min)', quiet is False)
    check('A27 request path bucketing', loadstats._bucket('/api/devices/abc/interfaces') == '/api/devices/abc'
          and loadstats._bucket('/') == '/' and loadstats._bucket('/assets/x.js') == '/assets')


def test_sample_snmp_lldp_gate_respects_confirmed_flag():
    # sample_snmp가 confirmed=False일 때 기존 링크를 절대 안 건드리고,
    # confirmed=True + neighbors=[]일 때는 진짜로 지우는지 끝까지 확인.
    from collector.state import hist as _hist
    dev_id = 'unittest_snmp_lldp_gate_dev'
    other_id = 'unittest_snmp_lldp_gate_other'
    conn = storage.get_db()
    conn.execute("DELETE FROM device_links WHERE from_device_id=?", (dev_id,))
    conn.commit()
    conn.close()
    storage.replace_lldp_links(dev_id, [(other_id, '1', 'Gi0/1')])  # 기존 링크 하나 심어둠

    device_row = {
        'id': dev_id, 'ip': '0.0.0.0', 'name': 'UnitTest LLDP Gate Device',
        'fields': {'snmpVersion': 'v2c', 'snmpPort': 161, 'community': 'public'},
        'category': 'net', 'mode': 'snmp', 'vendor_profile': 'generic',
        'timeout_sec': 1.0, 'consecutive_failures': 0,
    }
    entity = {'status': 'good', 'hist': {'latency': _hist(0)}}
    base_result = {
        'reachable': True, 'latencyMs': 1.0, 'sysName': 'dev', 'sysDescr': 'generic', 'sysUptimeTicks': '100',
        'oper': {}, 'ifDescr': {}, 'ifAlias': {}, 'in_oct': {}, 'out_oct': {}, 'ifCounterBits': 32,
    }

    async def fake_poll_failed(*a, **kw):
        return dict(base_result, lldp={'neighbors': [], 'confirmed': False})

    async def fake_poll_confirmed_empty(*a, **kw):
        return dict(base_result, lldp={'neighbors': [], 'confirmed': True})

    orig_poll = sc._snmp_poll
    try:
        sc._snmp_poll = fake_poll_failed
        sc.sample_snmp(entity, device_row)
        remaining = [l for l in storage.load_device_links() if l['from_device_id'] == dev_id]
        check('B10 collection-failure tick (confirmed=False) leaves the existing stale link untouched',
              len(remaining) == 1, remaining)

        sc._snmp_poll = fake_poll_confirmed_empty
        sc.sample_snmp(entity, device_row)
        remaining2 = [l for l in storage.load_device_links() if l['from_device_id'] == dev_id]
        check('B11 confirmed-empty tick (confirmed=True, 0 neighbors) actually clears the stale link',
              len(remaining2) == 0, remaining2)
    finally:
        sc._snmp_poll = orig_poll
        conn = storage.get_db()
        conn.execute("DELETE FROM device_links WHERE from_device_id=?", (dev_id,))
        conn.commit()
        conn.close()


def test_topology_layout_persistence():
    # 신규 기능(2026-10-16, "수동 토폴로지 배치 정보를 자동 갱신 중
    # 보존"): 위치가 이제 서버(settings 테이블)에도 저장되는지 -- 저장한
    # 그대로 읽히는지, 그리고 두 번째 저장이 첫 번째 것을 통째로 교체하는지
    # (saveTopoLayout이 매번 전체 레이아웃 dict를 보내는 것과 같은 방식).
    orig = storage.get_topology_layout()
    try:
        storage.set_topology_layout({'hub': {'x': 70, 'y': 280}, 'dev1': {'x': 120.5, 'y': 300}})
        loaded = storage.get_topology_layout()
        check('B12 topology layout round-trips through storage', loaded == {'hub': {'x': 70, 'y': 280}, 'dev1': {'x': 120.5, 'y': 300}}, loaded)

        storage.set_topology_layout({'dev2': {'x': 5, 'y': 6}})
        loaded2 = storage.get_topology_layout()
        check('B13 second save fully replaces the layout (not merged)', loaded2 == {'dev2': {'x': 5, 'y': 6}}, loaded2)
    finally:
        storage.set_topology_layout(orig)


def test_device_delete_cleans_links():
    a, b = 'unittest_del_a', 'unittest_del_b'
    conn = storage.get_db()
    conn.execute("DELETE FROM device_links WHERE from_device_id IN (?,?) OR to_device_id IN (?,?)", (a, b, a, b))
    conn.execute("DELETE FROM devices WHERE id IN (?,?)", (a, b))
    now_ms = int(time.time() * 1000)
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at) VALUES (?,'server','DelA','ping','127.0.0.50','{}',?)", (a, now_ms))
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at) VALUES (?,'server','DelB','ping','127.0.0.51','{}',?)", (b, now_ms))
    conn.execute("INSERT INTO device_links(from_device_id,to_device_id,link_type,local_port,remote_port,discovered_at) VALUES (?,?,?,?,?,?)",
                 (a, b, 'lldp', '1', 'Gi0/1', now_ms))
    conn.commit()
    conn.close()
    try:
        # exactly what api_delete_device does
        conn = storage.get_db()
        conn.execute('DELETE FROM devices WHERE id=?', (a,))
        conn.execute('DELETE FROM credentials WHERE device_id=?', (a,))
        conn.execute('DELETE FROM device_links WHERE from_device_id=? OR to_device_id=?', (a, a))
        conn.commit()
        conn.close()
        conn = storage.get_db()
        remaining = conn.execute("SELECT COUNT(*) c FROM device_links WHERE from_device_id=? OR to_device_id=?", (a, a)).fetchone()['c']
        conn.close()
        check('B5 device delete cleans up its device_links rows', remaining == 0)
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM device_links WHERE from_device_id IN (?,?) OR to_device_id IN (?,?)", (a, b, a, b))
        conn.execute("DELETE FROM devices WHERE id IN (?,?)", (a, b))
        conn.commit()
        conn.close()


# ======================================================================
# C. Environment-sensor state converters (collector/snmp_collector.py)
# ======================================================================

def test_hp_icfsensor_env():
    type_ref = {'1': '1.3.6.1.4.1.11.2.3.7.8.3.1', '2': '1.3.6.1.4.1.11.2.3.7.8.3.2'}
    status = {'1': 4, '2': 4}
    fan, supply = sc._hp_icfsensor_env(type_ref, status)
    check('C1 hp_icfsensor: good status maps to normal', fan == {'2': '1'} and supply == {'1': '1'}, str((fan, supply)))
    fan2, _ = sc._hp_icfsensor_env(type_ref, {'1': 4, '2': 2})
    check('C2 hp_icfsensor: unconfirmed status code never reads as normal', fan2 == {'2': '9'}, str(fan2))


def test_h3c_entity_env():
    ent_class = {'74': 9, '75': 6, '77': 7, '78': 8, '79': 8}
    temp_raw = {'74': 37, '75': 65535, '77': 65535, '78': 30, '79': 37}
    temp_threshold = {'74': 65535, '75': 65535, '77': 65535, '78': 67, '79': 77}
    oper_status = {'74': 3, '75': 3, '77': 3, '78': 1, '79': 1}
    phys_descr = {'74': 'MODULE LEVEL1', '75': 'PSU', '77': 'FAN', '78': 'Temp1', '79': 'Temp2'}
    t_descr, t_value, t_state, fan, supply = sc._h3c_entity_env(ent_class, temp_raw, temp_threshold, oper_status, phys_descr)
    check('C3 h3c: NA-sentinel (65535) rows excluded from temp', t_value == {'74': 37, '78': 30, '79': 37}, str(t_value))
    check('C4 h3c: no-threshold temp -> unknown, not a guess', t_state['74'] == '9')
    check('C5 h3c: under-threshold temp -> normal', t_state['78'] == '1' and t_state['79'] == '1')
    check('C6 h3c: fan/supply from oper status', fan == {'77': '1'} and supply == {'75': '1'}, str((fan, supply)))
    _, _, _, fan2, _ = sc._h3c_entity_env(ent_class, temp_raw, temp_threshold, dict(oper_status, **{'77': 4}), phys_descr)
    check('C7 h3c: dangerous(4) oper status -> critical, not normal', fan2 == {'77': '3'}, str(fan2))
    # 현장 HPE 10512: 임계값 0 -> 21~40°C가 전부 위험으로 오탐되던 것.
    _, _, t_state3, _, _ = sc._h3c_entity_env(ent_class, temp_raw, dict(temp_threshold, **{'78': 0}), oper_status, phys_descr)
    check('C8 h3c: threshold 0 (not configured) -> unknown, not critical', t_state3['78'] == '9', t_state3['78'])
    _, _, t_state4, _, _ = sc._h3c_entity_env(ent_class, dict(temp_raw, **{'79': 80}), temp_threshold, oper_status, phys_descr)
    check('C9 h3c: temp over a real threshold still critical', t_state4['79'] == '3', t_state4['79'])


def test_entity_sensor_env():
    sensor_type = {'7001': 8, '7101': 10, '7201': 6}
    sensor_scale = {'7001': 8, '7101': 9, '7201': 9}
    sensor_precision = {'7001': 0, '7101': 0, '7201': 0}
    sensor_value = {'7001': 25750, '7101': 0, '7201': 0}
    sensor_status = {'7001': 1, '7101': 1, '7201': 1}
    phys_name = {'7001': 'Temp', '7101': 'Fan', '7201': 'PSU'}
    t_descr, t_value, t_state, fan, supply = sc._entity_sensor_env(sensor_type, sensor_scale, sensor_precision, sensor_value, sensor_status, phys_name)
    check('C8 entity_sensor: milli-scale decode (25750 -> 25.8C)', t_value == {'7001': 25.8}, str(t_value))
    check('C9 entity_sensor: fan/supply from type, not class table', fan == {'7101': '1'} and supply == {'7201': '1'})
    _, _, _, _, supply2 = sc._entity_sensor_env(sensor_type, sensor_scale, sensor_precision, sensor_value, dict(sensor_status, **{'7201': 3}), phys_name)
    check('C10 entity_sensor: nonoperational(3) -> unknown, not normal', supply2 == {'7201': '9'}, str(supply2))


def test_cisco_fru_env():
    # 실제 Nexus 9504 실측값 그대로(2026-10-22, cefcFanTrayStatus/
    # cefcFRUPowerOperStatus 전부 up/on=2).
    fan_raw = {'534': '2', '535': '2', '536': '2'}
    power_raw = {'22': '2', '23': '2', '43': '2'}
    fan, supply = sc._cisco_fru_env(fan_raw, power_raw)
    check('C11 cisco_fru: up(2)/on(2) maps to normal', fan == {'534': '1', '535': '1', '536': '1'} and
          supply == {'22': '1', '23': '1', '43': '1'}, str((fan, supply)))
    fan2, supply2 = sc._cisco_fru_env(dict(fan_raw, **{'534': '3'}), dict(power_raw, **{'22': '8'}))
    check('C12 cisco_fru: unconfirmed status code (down/failed) never reads as normal',
          fan2['534'] == '9' and supply2['22'] == '9', str((fan2, supply2)))


def test_foundry_chassis_env():
    # 합성 데이터 (현장 ICX 실측 전, FOUNDRY-SN-AGENT-MIB 정의 기준)
    t_descr = {'1.1.1': 'System temperature', '1.1.2': 'CPU temperature', '2.1.1': ''}
    t_raw = {'1.1.1': 90, '1.1.2': 150, '2.1.1': 196}           # 45, 75, 98도
    d, v, st, fan, psu = sc._foundry_chassis_env(t_descr, t_raw, None, None,
                                                 {'1.1': 'Fan 1', '1.2': 'Fan 2'}, {'1.1': 2, '1.2': 3},
                                                 {'1.1': 'Power supply 1', '1.2': 'Power supply 2 not present'}, {'1.1': 2, '1.2': 3})
    check('R1 foundry: 0.5도 단위 -> 섭씨', v == {'1.1.1': 45, '1.1.2': 75, '2.1.1': 98}, str(v))
    check('R2 foundry: 장비 임계값 없으면 추정치(80/95)로 판정', st == {'1.1.1': '1', '1.1.2': '1', '2.1.1': '3'}, str(st))
    check('R3 foundry: 이름 없는 센서는 "센서 <idx>"', d['2.1.1'] == '센서 2.1.1', str(d))
    check('R4 foundry: 팬 normal(2)->정상, failure(3)->위험', fan == {'1.1': '1', '1.2': '3'}, str(fan))
    check('R5 foundry: "not present" 전원 슬롯은 미장착(5), 위험 아님', psu == {'1.1': '1', '1.2': '5'}, str(psu))
    _, _, st2, _, _ = sc._foundry_chassis_env(t_descr, t_raw, 140, 170, {}, {}, {}, {})   # 경고 70, 차단 85
    check('R6 foundry: 장비가 준 경고/차단 온도로 판정', st2 == {'1.1.1': '1', '1.1.2': '2', '2.1.1': '3'}, str(st2))
    _, _, _, fan3, _ = sc._foundry_chassis_env({}, {}, None, None, {}, {'1': 1, '2': 7}, {}, {})
    check('R7 foundry: other(1)/모르는 코드는 모름(9)', fan3 == {'1': '9', '2': '9'}, str(fan3))


# ======================================================================
# D. Vendor OID profile resolution (collector/snmp_profiles.py)
# ======================================================================

def test_vendor_profile_resolution():
    cx = sp.resolve_profile(None, 'Aruba JL675A 6100 48G CL4 4SFP+ Swch PL.10.10.1090')
    check('D1 ArubaOS-CX sysDescr resolves to aruba-cx', cx['name'] == 'aruba-cx', cx['name'])
    classic = sp.resolve_profile(None, 'HP J9776A 2530-24G Switch, revision YA.16.06.0006 (Formerly ProCurve)')
    check('D2 classic ProCurve sysDescr resolves to hp (not aruba-cx)', classic['name'] == 'hp', classic['name'])
    # 운영 중인 Aruba2(2930F) 실측 sysDescr -- "(Formerly ProCurve)"가 없어도
    # "revision WC.16..." 형식이면 클래식 ArubaOS-Switch(hp).
    a2930 = sp.resolve_profile(None, 'Aruba JL260A 2930F-48G-4SFP Switch, revision WC.16.10.0002, ROM WC.16.01.0008 (/ws/swbuildm/rel_ajanta_qaoff/code/build/lvm(swbuildm_rel_ajanta_qaoff_rel_ajanta))')
    check('D2b Aruba 2930F (classic firmware, no ProCurve text) resolves to hp', a2930['name'] == 'hp', a2930['name'])
    # 현장 진단 zip 실측(5412R zl2) -- aruba/procurve/hewlett-packard 어느 단어도 없음.
    a5412 = sp.resolve_profile(None, 'HP J9851A Switch 5412Rzl2, revision KB.16.09.0003, ROM KB.16.01.0009 (/ws/swbuildm/rel_zootopia_qaoff/code/build/bom(swbuildm_rel_zootopia_qaoff_rel_zootopia))')
    check('D2c HP 5412R zl2 (product no. + classic revision, no vendor words) resolves to hp', a5412['name'] == 'hp', a5412['name'])
    check('D2d a non-HP sysDescr with a "revision" word does not become hp',
          sp.resolve_profile(None, 'Some Vendor Switch, revision AB.1.2')['name'] == 'generic')
    comware = sp.resolve_profile(None, 'HP Comware Platform Software ... Hewlett-Packard Development Company, L.P.')
    check('D3 Comware sysDescr resolves to hp-comware (not hp)', comware['name'] == 'hp-comware', comware['name'])
    # 실제 운영 중인 Nexus 9504에서 받은 sysDescr 그대로(2026-10-22 실측,
    # nxos_oid_probe.py로 확인) -- "cisco"도 포함돼 있어 'nx-os' 분기가
    # 'cisco' 분기보다 먼저 체크되는지가 핵심.
    nxos = sp.resolve_profile(None, 'Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 7.0(3)I1(2), '
                                     'RELEASE SOFTWARE Copyright (c) 2002-2013 by Cisco Systems, Inc. '
                                     'Compiled 5/16/2015 10:00:00')
    check('D4 Nexus(NX-OS) sysDescr resolves to cisco-nxos (not plain cisco)', nxos['name'] == 'cisco-nxos', nxos['name'])
    plain_ios = sp.resolve_profile(None, 'Cisco IOS Software, C2960S Software, Version 15.2(2)E')
    check('D5 plain IOS sysDescr (no nx-os/nexus) still resolves to cisco', plain_ios['name'] == 'cisco', plain_ios['name'])
    for descr in ('Ruckus Wireless, Inc. ICX7150-24P Switch, IronWare Version 08.0.90dT211 Compiled on Aug 20 2020',
                  'Brocade Communications Systems, Inc. Stacking System ICX7250-48, IronWare Version 08.0.30',
                  'Ruckus ICX8200-24P Switch, Version 10.0.10T225',
                  'Foundry Networks, Inc. FastIron Edge Switch(FESX424) IronWare Version 07.2.02'):
        check('D5r Ruckus ICX/FastIron sysDescr resolves to ruckus-icx: ' + descr[:40],
              sp.resolve_profile(None, descr)['name'] == 'ruckus-icx')
    check('D5s Ruckus wireless AP (no ICX/IronWare) is not ruckus-icx',
          sp.resolve_profile(None, 'Ruckus Wireless R610 Multimedia Hotzone Wireless AP')['name'] == 'generic')


def test_mib_standard_vs_vendor_separation():
    mib, is_std = sp.mib_info(sp.OID_HR_PROCESSOR_LOAD)
    check('D6 HOST-RESOURCES-MIB OID classified as standard', is_std is True, (mib, is_std))
    mib, is_std = sp.mib_info(sp.OID_CISCO_CPU_5MIN)
    check('D7 CISCO-PROCESS-MIB OID classified as vendor (not standard)', is_std is False, (mib, is_std))
    mib, is_std = sp.mib_info('1.3.6.1.9.9.9999.1')
    check('D8 unknown OID honestly reports UNKNOWN/None, not a guess', mib == 'UNKNOWN' and is_std is None, (mib, is_std))

    cisco_summary = sp.profile_mib_summary('cisco')
    check('D9 cisco profile summary has no standard OIDs (its cpu/mem are both vendor-only)',
          len(cisco_summary['standard']) == 0, cisco_summary)
    check('D10 cisco profile summary lists its vendor OIDs', len(cisco_summary['vendor']) == 3, cisco_summary)

    hp_summary = sp.profile_mib_summary('hp')
    check('D11 hp profile summary includes its HOST-RESOURCES-MIB fallback as standard',
          any(e['oid'] == sp.OID_HR_PROCESSOR_LOAD for e in hp_summary['standard']), hp_summary)
    check('D12 hp profile summary includes its STATISTICS-MIB OIDs as vendor',
          any(e['mib'].startswith('STATISTICS-MIB') for e in hp_summary['vendor']), hp_summary)


# ======================================================================
# J. 64-bit interface counters + traffic-rate validation
# (collector/snmp_collector.py compute_counter_delta / _snmp_poll / sample_snmp)
# ======================================================================

def test_compute_counter_delta():
    # 합성 데이터: 실제 10Gbps+ 링크나 재부팅 타이밍 없이도 순수 함수라
    # 바로 검증 가능. 실측 검증은 불가(32비트 카운터가 실제로 한 바퀴
    # 돌 만큼의 트래픽을 이 환경에서 만들어낼 방법이 없음) -- 합성으로만
    # 다룬다는 걸 이름/주석에 명시.
    d, note = sc.compute_counter_delta(2000, 1000, 32, 2.0, 1000)
    check('J1 normal increase -> ok, plain subtraction', d == 1000 and note == 'ok', (d, note))

    # 10Gbps 인터페이스가 60초간 안 걸렸다가 다시 걸림 -- 32비트가 그 사이
    # 한 바퀴 도는 데 필요한 속도(~0.57Gbps)가 링크 속도 대비 충분히
    # 현실적이라 랩어라운드로 판단해야 함.
    prev, curr = (1 << 32) - 1000, 2000
    d, note = sc.compute_counter_delta(curr, prev, 32, 60.0, 10_000)
    check('J2 32-bit wraparound plausible on a 10Gbps link after a 60s gap -> wrapped',
          note == 'wrapped' and d == (curr - prev + (1 << 32)), (d, note))

    # 1Gbps 인터페이스에서 2초 사이 32비트가 한 바퀴 돌려면 17Gbps가
    # 필요함 -- 그 링크로는 물리적으로 불가능하니 인터페이스 재생성/
    # 카운터 리셋으로 판단해야 함.
    d, note = sc.compute_counter_delta(500, 3_000_000_000, 32, 2.0, 1000)
    check('J3 implausible wraparound on a 1Gbps link -> treated as reset (not wrapped)',
          note == 'reset' and d == 500, (d, note))

    # 64비트는 실질적으로 절대 안 돌기 때문에 감소는 항상 reset으로.
    d, note = sc.compute_counter_delta(100, 10_000_000_000, 64, 2.0, 1000)
    check('J4 64-bit counter decrease -> reset (2**64 wraparound is never physically plausible)',
          note == 'reset' and d == 100, (d, note))

    # ifHighSpeed 대비로도 물리적으로 불가능한 수준이면 0으로 깎임(터무니
    # 없는 순간 속도를 화면에 보여주는 대신).
    d, note = sc.compute_counter_delta(10_000_000_000, 0, 64, 1.0, 10)
    check('J5 delta far beyond ifHighSpeed -> implausible, clamped to 0', note == 'implausible' and d == 0, (d, note))


def test_hc_counter_fallback_full_coverage():
    ifdescr = {'1': 'Gi0/1', '2': 'Gi0/2'}
    oper = {'1': '1', '2': '1'}
    in_hc = {'1': '123456789012345', '2': '234567890123456'}
    out_hc = {'1': '111111111111111', '2': '222222222222222'}

    async def fake_walk(engine, ip, auth_data, port, oid, timeout):
        return {
            sc.OID_IF_DESCR: ifdescr, sc.OID_IF_ALIAS: {}, sc.OID_IF_OPER_STATUS: oper,
            sc.OID_IF_HC_IN_OCTETS: in_hc, sc.OID_IF_HC_OUT_OCTETS: out_hc,
            sp.OID_HR_PROCESSOR_LOAD: {},
        }.get(oid, {})

    async def fake_get(engine, ip, auth_data, port, oids, timeout):
        return ['dev', 'generic sysDescr', '1'], None

    orig_walk, orig_get = sc._snmp_walk, sc._snmp_get
    sc._snmp_walk, sc._snmp_get = fake_walk, fake_get
    try:
        result = asyncio.run(sc._snmp_poll('0.0.0.0', None, 161, 'net', timeout=1.0, vendor_profile='generic', lldp_due=False, extended_due=False))
    finally:
        sc._snmp_walk, sc._snmp_get = orig_walk, orig_get
    check('J6 full HC coverage (every interface answers) -> 64-bit counters used',
          result.get('ifCounterBits') == 64, result.get('ifCounterBits'))
    check('J7 in_oct is the HC table when coverage is full', result['in_oct'] == in_hc, result['in_oct'])


def test_hc_counter_fallback_partial_coverage():
    ifdescr = {'1': 'Gi0/1', '2': 'Gi0/2'}
    oper = {'1': '1', '2': '1'}
    in_hc = {'1': '123456789012345'}  # 2개 중 1개만 -- 불완전한 HC 커버리지
    out_hc = {'1': '111111111111111'}
    in_32 = {'1': '1000', '2': '2000'}
    out_32 = {'1': '500', '2': '600'}

    async def fake_walk(engine, ip, auth_data, port, oid, timeout):
        return {
            sc.OID_IF_DESCR: ifdescr, sc.OID_IF_ALIAS: {}, sc.OID_IF_OPER_STATUS: oper,
            sc.OID_IF_HC_IN_OCTETS: in_hc, sc.OID_IF_HC_OUT_OCTETS: out_hc,
            sc.OID_IF_IN_OCTETS: in_32, sc.OID_IF_OUT_OCTETS: out_32,
            sp.OID_HR_PROCESSOR_LOAD: {},
        }.get(oid, {})

    async def fake_get(engine, ip, auth_data, port, oids, timeout):
        return ['dev', 'generic sysDescr', '1'], None

    orig_walk, orig_get = sc._snmp_walk, sc._snmp_get
    sc._snmp_walk, sc._snmp_get = fake_walk, fake_get
    try:
        result = asyncio.run(sc._snmp_poll('0.0.0.0', None, 161, 'net', timeout=1.0, vendor_profile='generic', lldp_due=False, extended_due=False))
    finally:
        sc._snmp_walk, sc._snmp_get = orig_walk, orig_get
    check('J8 partial HC coverage -> falls back to 32-bit for the whole device (no per-interface mixing)',
          result.get('ifCounterBits') == 32, result.get('ifCounterBits'))
    check('J9 in_oct is the 32-bit table when HC coverage is incomplete', result['in_oct'] == in_32, result['in_oct'])


def test_sample_snmp_flags_low_confidence_traffic():
    from collector.state import hist as _hist
    dev_id = 'unittest_snmp_traffic_dev'
    device_row = {
        'id': dev_id, 'ip': '0.0.0.0', 'name': 'UnitTest Traffic Device',
        'fields': {'snmpVersion': 'v2c', 'snmpPort': 161, 'community': 'public'},
        'category': 'net', 'mode': 'snmp', 'vendor_profile': 'generic',
        'timeout_sec': 1.0, 'consecutive_failures': 0,
    }
    entity = {'status': 'good', 'hist': {'latency': _hist(0)}}

    canned = {
        'reachable': True, 'latencyMs': 1.0,
        'sysName': 'dev', 'sysDescr': 'generic', 'sysUptimeTicks': '100',
        'oper': {'1': '1'}, 'ifDescr': {'1': 'Gi0/1'}, 'ifAlias': {},
        'ifCounterBits': 32,
        # 1Gbps로 명시 -- compute_counter_delta가 속도를 모를 때 쓰는
        # 기본값(10Gbps 가정)보다 훨씬 낮게 잡아서, 3틱의 카운터 급감이
        # "랩어라운드로도 말이 안 되는" 수준이 되게 함(아래 J13).
        'ifHighSpeed': {'1': '1000'},
        'ifType': {'1': '6'},
        'pethDetect': {'1.1': '3'}, 'pethClass': {'1.1': '4'},
        'pethMainPower': {'1': '370'}, 'pethMainConsumption': {'1': '15'},
        # 부팅 이후 누적 에러/드랍이 이미 15개 있는 포트
        'inErrors': {'1': '10'}, 'outErrors': {'1': '0'}, 'inDiscards': {'1': '5'}, 'outDiscards': {'1': '0'},
    }

    async def fake_poll(*a, **kw):
        return dict(canned)

    orig_poll = sc._snmp_poll
    sc._snmp_poll = fake_poll
    try:
        # 1틱: 카운터 2,000,000바이트에서 시작 -- 아직 이전 샘플이 없어서
        # 속도 계산은 안 되고 _snmpIfacePrev만 쌓인다.
        canned['in_oct'] = {'1': '2000000'}
        canned['out_oct'] = {'1': '1000000'}
        sc.sample_snmp(entity, device_row)
        check('J10 first tick: no prior sample -> no trafficLowConfidence flag yet',
              'trafficLowConfidence' not in entity, entity.get('trafficLowConfidence'))
        check('E9 old cumulative errors (15) are not reported as recent errors',
              entity['interfaces'][0].get('errRecent') == 0, entity['interfaces'][0].get('errRecent'))

        # 2틱: 60초 넘게 지났는데(기본 2초 틱의 30배) 카운터는 정상적으로
        # 증가만 함 -- 카운터 자체는 'ok'지만 측정 간격이 너무 길어서
        # lowConfidence가 떠야 한다(비정상 카운터 변화 검증 항목). 정확히
        # 60.0이 아니라 60.5를 빼는 이유: 두 time.time() 호출 사이 실제
        # 경과 시간이 OS 클럭 해상도 때문에 0으로 반올림될 수 있어서,
        # 정확히 60.0으로 빼면 dt가 경계값(== 60, "신뢰 가능" 쪽)에
        # 걸려 테스트가 간헐적으로 실패했었음(실측으로 확인).
        entity['_snmpPrev']['t'] -= 60.5
        canned['in_oct'] = {'1': '2500000'}
        canned['out_oct'] = {'1': '1200000'}
        sc.sample_snmp(entity, device_row)
        check('J11 long measurement gap (60s) -> trafficLowConfidence true even though counters just increased normally',
              entity.get('trafficLowConfidence') is True, entity.get('trafficLowConfidence'))
        check('J12 per-interface lowConfidence flag also set for the same reason',
              entity['interfaces'][0]['trafficLowConfidence'] is True, entity['interfaces'][0])

        # 3틱: 정상 간격(2초)인데 카운터가 재생성급으로 뚝 떨어짐(32비트가
        # 2초 안에 다 돌 수 없는 1Gbps 링크) -- counterNote가 reset이라
        # lowConfidence가 떠야 한다.
        entity['_snmpPrev']['t'] -= 2.0  # 다음 호출에서 dt가 다시 (신뢰 가능한) 2초가 되게 보정
        canned['in_oct'] = {'1': '500'}
        canned['out_oct'] = {'1': '300'}
        sc.sample_snmp(entity, device_row)
        check('J13 counter reset detected -> trafficLowConfidence true, traffic not negative-clamped-to-zero silently',
              entity['interfaces'][0]['trafficLowConfidence'] is True, entity['interfaces'][0])
        check('P5 PoE status attached to interface and device-level power summary filled',
              entity['interfaces'][0].get('poe') == {'status': 'delivering', 'class': 3}
              and entity.get('poe') == {'powerW': 370, 'consumptionW': 15, 'portsDelivering': 1, 'portsMapped': 1},
              (entity['interfaces'][0].get('poe'), entity.get('poe')))
        check('F1 ethernet ifType interface flagged physical in sample_snmp output',
              entity['interfaces'][0].get('physical') is True, entity['interfaces'][0].get('physical'))
        canned['inErrors'] = {'1': '14'}
        sc.sample_snmp(entity, device_row)
        check('E10 errors growing now -> errRecent reports the increase (4)',
              entity['interfaces'][0].get('errRecent') == 4, entity['interfaces'][0].get('errRecent'))
    finally:
        sc._snmp_poll = orig_poll
        conn = storage.get_db()
        conn.execute("DELETE FROM devices WHERE id=?", (dev_id,))
        conn.execute("DELETE FROM incidents WHERE device_id=?", (dev_id,))
        conn.commit()
        conn.close()


def test_config_backup_diff():
    from collector import config_backup as cb
    old = "hostname SW1\n!\ninterface Gi1/0/1\n description PC\n!\ninterface Gi1/0/2\n shutdown\n!\nend"
    new = "hostname SW1\n!\ninterface Gi1/0/1\n description SERVER\n!\ninterface Gi1/0/2\n!\nvlan 20\nend"
    d = cb.diff_configs(old, new)
    check('D1 diff counts added/removed lines', (d['added'], d['removed']) == (2, 2), (d['added'], d['removed']))
    flat = [l for h in d['hunks'] for l in h]
    check('D2 removed line carries old line number, added line carries new line number',
          {'t': '-', 'o': 4, 'n': None, 's': ' description PC'} in flat
          and {'t': '+', 'o': None, 'n': 4, 's': ' description SERVER'} in flat, flat)
    check('D3 identical configs -> no hunks, zero counts',
          cb.diff_configs(old, old) == {'added': 0, 'removed': 0, 'hunks': []})
    full = cb.diff_configs(old, new, context=None)
    check('D4 full view includes every line of both versions once',
          len(full['hunks']) == 1 and sum(1 for l in full['hunks'][0] if l['t'] != '+') == len(old.splitlines())
          and sum(1 for l in full['hunks'][0] if l['t'] != '-') == len(new.splitlines()))
    # "!"가 수백 번 반복되는 긴 설정에서도(autojunk 함정) 실제 바뀐 한 줄만 잡혀야 함.
    big_old = '\n'.join(f'interface Gi1/0/{i}\n description port{i}\n!' for i in range(1, 120))
    big_new = big_old.replace(' description port77\n', ' description UPLINK\n')
    bd = cb.diff_configs(big_old, big_new)
    check('D5 long config with repeated "!" lines: only the one changed line reported',
          (bd['added'], bd['removed']) == (1, 1), (bd['added'], bd['removed']))

    dev = 'unittest_cfgbk_dev'
    storage.delete_config_backups_for_device(dev)
    try:
        storage.save_config_backup(dev, True, True, old, 'h1', None)
        time.sleep(0.01)
        storage.save_config_backup(dev, True, True, new, 'h2', None)
        rows = storage.load_config_backups(dev)
        newest = rows[0]
        prev = storage.get_previous_config_backup_content(dev, newest['captured_at'])
        check('D6 previous-version lookup returns the older content row',
              prev is not None and prev['content'] == old, prev and prev['id'])
        check('D7 first backup has no previous version',
              storage.get_previous_config_backup_content(dev, rows[-1]['captured_at']) is None)
    finally:
        storage.delete_config_backups_for_device(dev)


def test_config_backup_content_admin_only():
    """설정 원문(Community·비밀번호 해시 포함)은 관리자만, 백업 기록 목록은 조회자도 본다"""
    print('\n[test_config_backup_content_admin_only]')
    undo = _ac_env()
    try:
        conn = storage.get_db()
        conn.execute('INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES (?,?,?,?,?,?,?,?)',
                     ('cb1', 'net', 'SW-1', 'ping', '192.0.2.1', None, '{}', 0))
        conn.commit()
        conn.close()
        storage.save_config_backup('cb1', True, True, 'snmp-server community s3cret-old\n', 'h1', None)
        time.sleep(0.01)
        storage.save_config_backup('cb1', True, True, 'snmp-server community s3cret-new\n', 'h2', None)
        bid = storage.load_config_backups('cb1')[0]['id']
        base = '/api/devices/cb1/config-backups'
        urls = [f'{base}/{bid}', f'{base}/{bid}/raw', f'{base}/{bid}/raw?download=1', f'{base}/diff?to={bid}',
                '/api/config-backups/export.zip', '/api/config-backups/export.zip?device=cb1']
        hdr = {}
        for i, role in enumerate(('VIEWER', 'OPERATOR', 'ADMIN')):
            name = f'unittest_cb_{role.lower()}'
            storage.create_user(name, 'Unittest-Pass-123!', role)
            c = _zt_client(name, role, f'127.0.0.{i + 10}')
            res = [c.get(u) for u in urls]
            if role == 'ADMIN':
                check('CB1 관리자는 원문·비교·zip을 모두 받음', all(r.status_code == 200 for r in res), str([r.status_code for r in res]))
            else:
                check(f'CB2 {role}는 원문이 나가는 주소가 모두 403', all(r.status_code == 403 for r in res), str([r.status_code for r in res]))
                check(f'CB3 {role}의 거부 응답에 원문이 없음', not any(b's3cret' in r.data for r in res))
            lst = c.get(base)
            check(f'CB4 {role}는 백업 기록 목록을 보고, 목록에는 원문이 없음',
                  lst.status_code == 200 and len(lst.get_json()['backups']) == 2 and b's3cret' not in lst.data, str(lst.status_code))
            token = storage.create_api_token(storage.get_user_by_username(name)['id'], 'cb', role, int(time.time() * 1000) + 3600000)[1]
            hdr[role] = {'Authorization': f'Bearer {token}'}
        anon = server.app.test_client()
        check('CB5 조회자·운영자 API 토큰으로도 원문을 못 받음',
              all(anon.get(u, headers=hdr[r]).status_code == 403 for u in urls for r in ('VIEWER', 'OPERATOR')))
    finally:
        undo()


def test_config_backup_check_history():
    """H1~H3: "변경 없음/실패" 확인 기록을 기기당 CONFIG_BACKUP_CHECK_HISTORY개까지
    남기고(예전엔 1개만 남아 매시간 돈 게 안 보였음), 변경(내용) 행은 안 지운다."""
    print('\n[test_config_backup_check_history]')
    dev = 'unittest_cfg_check_hist'
    storage.delete_config_backups_for_device(dev)
    n = storage.CONFIG_BACKUP_CHECK_HISTORY
    try:
        storage.save_config_backup(dev, True, True, 'hostname A\n', 'h1', None)
        for i in range(n + 5):
            storage.save_config_backup(dev, i % 7 != 3, False, None, 'h1' if i % 7 != 3 else None,
                                       None if i % 7 != 3 else 'timeout')
        rows = storage.load_config_backups(dev, limit=500)
        unchanged = [r for r in rows if not r['changed']]
        check('H1 keeps exactly CONFIG_BACKUP_CHECK_HISTORY unchanged/failed rows', len(unchanged) == n, len(unchanged))
        check('H2 the changed (content) row is never pruned', sum(1 for r in rows if r['changed'] and r['content']) == 1)
        ids = [r['id'] for r in unchanged]
        check('H3 the newest unchanged rows are the ones kept', min(ids) > max(ids) - n - 1, (min(ids), max(ids)))
    finally:
        storage.delete_config_backups_for_device(dev)


def test_pc_locator():
    """L1~L14: PC 찾기 1단계 -- 입력 판별/MAC 정규화, ARP 파싱, 실제 접속 포트 고르기,
    판정 규칙, 그리고 storage/LIVE를 가짜로 바꿔 locate() 전체 흐름."""
    print('\n[test_pc_locator]')
    from collector import pc_locator as pl
    from collector import state as st
    check('L1 MAC forms normalize', {pl.normalize_mac(x) for x in ('AA-BB-CC-DD-EE-FF', 'aabb.ccdd.eeff', 'aa:bb:cc:dd:ee:ff', 'AABBCCDDEEFF')} == {'aa:bb:cc:dd:ee:ff'})
    check('L2 query kinds', (pl.classify_query('192.168.30.45')[0], pl.classify_query('aa-bb-cc-dd-ee-ff')[0], pl.classify_query('PC-SALES-01')[0], pl.classify_query(' ')[0]) == ('ip', 'mac', 'name', 'empty'))
    media = {'5.192.168.30.45': bytes.fromhex('aabbccddeeff'), '5.192.168.30.46': bytes.fromhex('000000000000'), '5.192.168.30.47': bytes.fromhex('112233445566'), '5.10.0.0.9.9': b'x'}
    ents = sc._arp_entries_from_media(media, {'5.192.168.30.47': 2}, {'5': 'Vlan1'})
    check('L3 ipNetToMedia: valid row parsed, all-zero MAC / invalid(2) / bad index skipped',
          ents == [{'ip': '192.168.30.45', 'mac': 'aa:bb:cc:dd:ee:ff', 'ifIndex': '5', 'ifName': 'Vlan1'}], ents)
    phys = {'7.1.4.10.1.2.3': bytes.fromhex('a1b2c3d4e5f6'), '7.2.16.254.128.0.0': bytes.fromhex('a1b2c3d4e5f6')}
    check('L4 ipNetToPhysical: only IPv4 rows', sc._arp_entries_from_physical(phys, {}) == [{'ip': '10.1.2.3', 'mac': 'a1:b2:c3:d4:e5:f6', 'ifIndex': '7', 'ifName': ''}])
    up = {'device_id': 'core', 'if_index': '49', 'port_mac_count': 380, 'last_seen': 2}
    acc = {'device_id': 'sw2', 'if_index': '12', 'port_mac_count': 1, 'last_seen': 1}
    best, behind = pl.choose_access_location([up, acc], lambda l: l['device_id'] == 'core')
    check('L5 access port = non-uplink with fewest MACs', best is acc and behind is False)
    best2, behind2 = pl.choose_access_location([dict(up), dict(acc, port_mac_count=9)], lambda l: True)
    check('L6 all candidates are uplinks -> fewest MACs, flagged behind unmanaged device', best2['port_mac_count'] == 9 and behind2 is True)
    good = {'known': True, 'status': 'up', 'adminStatus': 'up', 'speedMbps': 1000, 'errRecent': 0, 'utilInPct': 3, 'utilOutPct': 2}
    f_ok = pl.assess(good, {'name': 'sw2', 'reachable': True, 'status': 'ok', 'cpu': 10}, [], False, True, True)
    check('L7 healthy path -> single ok finding pointing at the PC side', [x['level'] for x in f_ok] == ['ok'])
    f_bad = pl.assess(dict(good, speedMbps=100, errRecent=37), {'name': 'sw2', 'reachable': True}, [], False, True, True)
    check('L8 100Mbps link + recent errors -> two warnings', [x['level'] for x in f_bad] == ['warn', 'warn'] and '100Mbps' in f_bad[0]['title'], f_bad)
    f_down = pl.assess(dict(good, adminStatus='down'), {'name': 'sw2'}, [], False, True, True)
    check('L9 admin-down port -> crit first', f_down[0]['level'] == 'crit' and 'shutdown' in f_down[0]['title'])
    f_up = pl.assess(good, {'name': 'sw2'}, [{'neighborName': 'core', 'port': dict(good, ifName='Gi1/0/49', utilInPct=93)}], False, True, True)
    check('L10 congested uplink -> warning about upstream', any('상위 연결' in x['title'] and x['level'] == 'warn' for x in f_up), f_up)
    check('L11 MAC not found -> warning, nothing else', [x['level'] for x in pl.assess(None, None, [], False, False, False)] == ['warn'])
    f_stale = pl.assess(good, {'name': 'sw2'}, [], False, True, True, location_age_sec=3 * 86400)
    check('L11b location seen 3 days ago -> stale warning, no "ok"', [x['level'] for x in f_stale] == ['warn'] and '3일' in f_stale[0]['title'], f_stale)
    f_unknown = pl.assess({'known': False}, {'name': 'sw2'}, [], False, True, True)
    check('L11c port status unknown -> info "cannot judge", not "ok"', [x['level'] for x in f_unknown] == ['info'], f_unknown)

    # locate() 전체 흐름 -- storage/LIVE/ping/DNS를 가짜로
    saved = {n: getattr(storage, n) for n in ('find_arp_by_ip', 'find_mac_locations', 'list_macs_on_port', 'load_device_links')}
    saved_pl = {n: getattr(pl, n) for n in ('ping', 'reverse_name')}
    saved_live = dict(st.LIVE)
    try:
        storage.find_arp_by_ip = lambda ip: [{'device_name': 'core', 'mac': 'aa:bb:cc:dd:ee:ff', 'if_name': 'Vlan1', 'last_seen': 5}] if ip == '192.168.30.45' else []
        storage.find_mac_locations = lambda mac: [
            {'device_id': 'core', 'device_name': 'core', 'if_index': '49', 'if_name': 'Gi1/0/49', 'vlan_id': 1, 'port_mac_count': 300, 'last_seen': 9},
            {'device_id': 'sw2', 'device_name': 'sw2', 'if_index': '12', 'if_name': 'Gi1/0/12', 'vlan_id': 1, 'port_mac_count': 1, 'last_seen': 8}]
        storage.list_macs_on_port = lambda d, i, limit=20: [{'mac': 'aa:bb:cc:dd:ee:ff', 'vlan_id': 1, 'last_seen': 8}]
        # sw2 -> core LLDP: sw2가 본 로컬 포트 번호 50, core가 본 sw2 쪽 포트 이름 'Gi1/0/50'
        storage.load_device_links = lambda: [{'link_type': 'lldp', 'from_device_id': 'sw2', 'to_device_id': 'core', 'local_port': '50', 'remote_port': 'Gi1/0/49'},
                                             {'link_type': 'lldp', 'from_device_id': 'core', 'to_device_id': 'sw2', 'local_port': '49', 'remote_port': 'Gi1/0/50'}]
        pl.ping = lambda ip, timeout_ms=800: (True, 2)
        pl.reverse_name = lambda ip: 'PC-SALES-01'
        st.LIVE['sw2'] = {'name': 'sw2', 'ip': '192.168.30.240', 'reachable': True, 'status': 'ok', 'cpu': 12, 'interfaces': [
            {'idx': '12', 'name': 'Gi1/0/12', 'status': 'up', 'adminStatus': 'up', 'speedMbps': 100, 'errRecent': 0, 'utilInPct': 1, 'utilOutPct': 1, 'inMbps': 1, 'outMbps': 1},
            {'idx': '50', 'name': 'Gi1/0/50', 'status': 'up', 'adminStatus': 'up', 'speedMbps': 1000, 'errRecent': 0, 'utilInPct': 91, 'utilOutPct': 20, 'inMbps': 910, 'outMbps': 200}]}
        st.LIVE['core'] = {'name': 'core', 'interfaces': [{'idx': '49', 'name': 'Gi1/0/49', 'status': 'up', 'adminStatus': 'up', 'speedMbps': 1000}]}
        r = pl.locate('192.168.30.45')
        check('L12 locate: IP -> MAC via core ARP, access port = sw2 Gi1/0/12 (not core uplink)',
              r['mac'] == 'aa:bb:cc:dd:ee:ff' and r['switch']['id'] == 'sw2' and r['access']['ifName'] == 'Gi1/0/12' and r['hostname'] == 'PC-SALES-01', r.get('access'))
        check('L13 locate: uplink to core found via LLDP local port number', r['uplinks'] and r['uplinks'][0]['port']['ifName'] == 'Gi1/0/50', r['uplinks'])
        titles = ' / '.join(x['title'] for x in r['findings'])
        check('L14 locate: findings flag 100Mbps link and congested uplink', '100Mbps' in titles and '상위 연결' in titles, titles)
    finally:
        for n, f in saved.items():
            setattr(storage, n, f)
        for n, f in saved_pl.items():
            setattr(pl, n, f)
        st.LIVE.clear(); st.LIVE.update(saved_live)


def test_pc_agents():
    """Q1~Q12: PC 에이전트(2단계) -- 등록 키/등록/재등록, 1분 보고와 5분 이력, 느려진
    순간 이벤트, "지금 점검" 요청->실행->해제, PC 판정 규칙, PC 찾기 결론(verdict)."""
    print('\n[test_pc_agents]')
    from collector import pc_agents as pa
    from collector import pc_locator as pl
    conn = storage.get_db()
    old_key = conn.execute("SELECT value FROM settings WHERE key='pc_enroll_key'").fetchone()
    conn.close()
    client = server.app.test_client()
    pc_id = None
    try:
        key = storage.get_pc_enroll_key()
        r = client.post('/api/pc-agent/enroll', json={'key': 'wrong', 'hostname': 'UT-PC'})
        check('Q1 enroll with a wrong key is refused (403)', r.status_code == 403)
        r = client.post('/api/pc-agent/enroll', json={'key': key, 'hostname': 'UT-PC', 'mac': 'AA-BB-CC-00-11-22', 'machineId': 'ut-machine-1', 'os': 'Windows 11'})
        j = r.get_json(); pc_id, tok = j.get('pcId'), j.get('token')
        check('Q2 enroll with the right key returns a token and pc id', r.status_code == 200 and tok and pc_id)
        r2 = client.post('/api/pc-agent/enroll', json={'key': key, 'hostname': 'UT-PC', 'mac': 'aa:bb:cc:00:11:22', 'machineId': 'ut-machine-1'}).get_json()
        check('Q3 re-install on the same machine keeps the same pc id with a new token', r2['pcId'] == pc_id and r2['token'] != tok)
        tok = r2['token']
        check('Q4 old token no longer works', client.post('/api/pc-agent/report', json={'token': j['token']}).status_code == 404)
        rep = {'token': tok, 'ts': int(time.time() * 1000), 'hostname': 'UT-PC', 'user': 'kim', 'os': 'Windows 11', 'agentVersion': '1.3.1',
               'cpu': {'avg': 96, 'max': 100}, 'mem': {'pct': 50}, 'disk': {'busyAvg': 5, 'sysFreePct': 40},
               'net': {'ip': '10.77.0.5', 'mac': 'aa:bb:cc:00:11:22', 'linkMbps': 1000, 'wifi': None},
               'lat': {'gwMs': 1, 'gwLoss': 0, 'inetOk': True},
               'events': [{'type': 'cpu', 'ts': int(time.time() * 1000), 'summary': 'CPU 90% 이상 30초', 'detail': {'topCpu': [{'name': 'MsMpEng.exe', 'cpu': 71}]}}]}
        resp = client.post('/api/pc-agent/report', json=rep).get_json()
        check('Q5 report accepted, no check requested yet', resp.get('ok') and resp.get('runCheck') is False)
        s = next(x for x in pa.list_summaries() if x['id'] == pc_id)
        check('Q6 list shows the PC online with its reported IP/CPU', s['online'] and s['ip'] == '10.77.0.5' and s['cpu'] == 96 and s['events24h'] == 1, s)
        check('Q7 first report writes a history row', len(storage.load_pc_history(pc_id, 0)) == 1)
        pa.request_check(pc_id)
        rep['ts'] = int(time.time() * 1000); rep.pop('events')
        check('Q8 after "지금 점검" the next report response asks for a check', client.post('/api/pc-agent/report', json=rep).get_json()['runCheck'] is True)
        rep['check'] = {'dns': {'ok': True, 'ms': 650, 'servers': ['10.0.0.1']}, 'proxy': {'enabled': False}}
        client.post('/api/pc-agent/report', json=rep)
        d = pa.pc_detail(storage.load_pc_agent(pc_id))
        titles = ' / '.join(f['title'] for f in d['findings'])
        check('Q9 check result stored and pending flag cleared', d['lastCheck'] and d['checkPending'] is False)
        check('Q10 findings: high CPU names the top process from the slow-moment event, slow DNS from the check',
              'CPU 사용률이 96%' in titles and 'DNS 이름 조회가 650ms' in titles and 'MsMpEng.exe' in ' '.join(f['detail'] for f in d['findings']), titles)
        stale = pa.assess_pc({'cpu': {'avg': 5}, 'net': {'wifi': {'signalPct': 25, 'ssid': 'Office'}}}, int(time.time() * 1000) - 3600 * 1000)
        check('Q11 stale report + weak Wi-Fi flagged', [f['level'] for f in stale][:2] == ['warn', 'warn'] and any('무선 신호' in f['title'] for f in stale), stale)
        v = pl.overall_verdict([{'level': 'ok', 'title': 'n'}], [{'level': 'warn', 'title': 'PC CPU 사용률이 96%로 높습니다'}], True)
        check('Q12 verdict points at the PC when only the PC side has problems', v['area'] == 'pc' and 'CPU' in v['text'])
        v2 = pl.overall_verdict([{'level': 'warn', 'title': '연결 위치가 14일 전 기록입니다', 'dataIssue': True}], [{'level': 'ok', 'title': 'PC 상태는 정상입니다'}], True)
        check('Q13 stale switch data alone is "cannot judge", not blamed on the network', v2['area'] == 'unknown' and '판정하지 못했습니다' in v2['text'], v2)
        storage.delete_pc_agent(pc_id); pa.forget(pc_id)
        gone = all(x['id'] != pc_id for x in pa.list_summaries()) and not storage.load_pc_history(pc_id, 0) and not storage.load_pc_events(pc_id, 0)
        rep['ts'] = int(time.time() * 1000); rep.pop('check', None)
        check('Q14 deleted PC: gone from list with its history/events, and its later reports are rejected (404)',
              gone and client.post('/api/pc-agent/report', json=rep).status_code == 404)
        pc_id = None
    finally:
        if pc_id:
            storage.delete_pc_agent(pc_id)
        conn = storage.get_db()
        if old_key:
            conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES ('pc_enroll_key',?)", (old_key['value'],))
        else:
            conn.execute("DELETE FROM settings WHERE key='pc_enroll_key'")
        conn.commit(); conn.close()


def test_report_clock():
    """C1~C12: 에이전트 보고 시각 검사 -- 시계가 5분 넘게 틀린 PC도 "마지막으로 받은 보고보다
    새 시각"이면 받고(몇 달 꺼져 있다 켜진 PC), 재전송(같거나 과거 시각)은 거부. 재시작 뒤에도 기준 유지."""
    print('\n[test_report_clock]')
    from collector import report_clock as rc
    from collector import pc_agents as pa
    key = 'ut:clock-test'
    now = int(time.time() * 1000)
    M = 60000
    try:
        storage.delete_report_clock(key); rc.forget(key)
        check('C1 normal report (clock within 5 min) accepted', rc.check(key, now - 2 * M, now)[0])
        check('C2 a report 30 min older than one already accepted (replay-like) is rejected', rc.check(key, now - 32 * M, now)[0] is False)
        storage.delete_report_clock(key); rc.forget(key)
        ok, skew = rc.check(key, now - 30 * M, now)
        check('C3 first report from a PC whose clock is 30 min slow is accepted, skew measured', ok and skew == 30 * M)
        check('C4 next report (clock still slow, time moved on) accepted', rc.check(key, now - 30 * M + M, now + M)[0])
        check('C5 replay of the exact same report is rejected', rc.check(key, now - 30 * M + M, now + 2 * M)[0] is False)
        check('C6 replay of an older captured report is rejected', rc.check(key, now - 30 * M, now + 2 * M)[0] is False)
        st = rc.status(key, now + 2 * M)
        check('C7 status shows the recent rejection', st and st['rejected'] and st['off'], st)
        rc.forget(key)   # 서버 재시작 흉내: 메모리 비움 -> DB에서 기준 복원
        check('C8 after restart the stored last time still blocks a replay', rc.check(key, now - 30 * M + M, now + 3 * M)[0] is False)
        check('C9 after restart a genuinely newer report is accepted', rc.check(key, now - 30 * M + 3 * M, now + 3 * M)[0])
        st = rc.status(key, now + 3 * M)
        check('C10 status: clock off, not rejected, ~30 min slow', st and st['off'] and not st['rejected'] and st['skewSec'] == 1800, st)
        storage.delete_report_clock(key); rc.forget(key)
        check('C11 clock 2h fast accepted, then corrected clock (within 5 min) still accepted',
              rc.check(key, now + 120 * M, now)[0] and rc.check(key, now + M, now + M)[0])
        check('C12 skew text', rc.skew_text(1800) == '30분 느림' and rc.skew_text(-7260) == '2시간 1분 빠름' and rc.skew_text(-7200) == '2시간 빠름',
              (rc.skew_text(1800), rc.skew_text(-7260), rc.skew_text(-7200)))
    finally:
        storage.delete_report_clock(key); rc.forget(key)
    # 끝에서 끝까지: PC 에이전트 보고 API
    client = server.app.test_client()
    pc_id = None
    try:
        ek = storage.get_pc_enroll_key()
        j = client.post('/api/pc-agent/enroll', json={'key': ek, 'hostname': 'UT-CLOCK-PC', 'machineId': 'ut-clock-machine'}).get_json()
        pc_id, tok = j['pcId'], j['token']
        pc_ts = int(time.time() * 1000) - 40 * M   # PC 시계 40분 느림
        rep = {'token': tok, 'ts': pc_ts, 'hostname': 'UT-CLOCK-PC', 'cpu': {'avg': 10}, 'mem': {'pct': 30}, 'net': {'ip': '10.77.0.77'}, 'lat': {'gwMs': 1},
               'events': [{'type': 'cpu', 'ts': pc_ts - M, 'summary': 'UT 이벤트', 'detail': {}}]}
        r = client.post('/api/pc-agent/report', json=rep)
        check('C13 PC with a 40-min-slow clock: report accepted (used to be 400 stale_report)', r.status_code == 200, r.get_json())
        ev = storage.load_pc_events(pc_id, 0, limit=5)
        srv_now = int(time.time() * 1000)
        check('C14 event time shifted to server time (about 1 min ago, not 41 min ago)',
              ev and abs((srv_now - ev[0]['ts']) - M) < 15000, [(srv_now - e['ts']) // 1000 for e in ev])
        r = client.post('/api/pc-agent/report', json=dict(rep, events=[]))
        check('C15 the same report sent again (replay) is rejected', r.status_code == 400 and r.get_json().get('error') == 'stale_report')
        time.sleep(0.05)
        r = client.post('/api/pc-agent/report', json=dict(rep, ts=int(time.time() * 1000) - 40 * M, events=[]))
        check('C16 the next real report (clock still 40 min slow, time moved on) is accepted', r.status_code == 200)
        d = pa.pc_detail(storage.load_pc_agent(pc_id))
        f = next((x for x in d['findings'] if '시계' in x['title']), None)
        check('C17 PC diagnosis shows a "PC 시계가 서버보다 40분 느림" note', f and f['level'] == 'info' and '40분 느림' in f['title'], f)
    finally:
        if pc_id:
            storage.delete_pc_agent(pc_id); pa.forget(pc_id)


def test_pc_stage3():
    """S1~S10: 3단계 -- 포트 이력(저장/시점 조회/차트/정리), 지나간 시점의 PC 판정,
    여러 PC 동시 이상 묶음(같은 스위치 / 여러 스위치) 판단."""
    print('\n[test_pc_stage3]')
    from collector import pc_locator as pl, pc_agents as pa, pc_correlate as pcc
    dev = 'unittest_port_hist'
    now = int(time.time() * 1000)
    pc_id = None
    try:
        for i, ts in enumerate((now - 3 * 3600000, now - 3600000, now - 600000)):
            storage.insert_port_history(dev, ts, [{'idx': '12', 'status': 'up', 'adminStatus': 'up', 'speedMbps': 1000, 'inMbps': 10 * i,
                                                   'outMbps': 1, 'utilInPct': 30 * i, 'utilOutPct': 1, 'errRecent': 5 if i == 1 else 0}])
        p = pl.port_at(dev, '12', now - 3600000 + 120000)
        check('S1 port_at picks the nearest 5-min row within 15 min', p['known'] and p['errRecent'] == 5 and p['utilInPct'] == 30, p)
        check('S2 port_at outside the window -> unknown', pl.port_at(dev, '12', now - 2 * 3600000)['known'] is False)
        w = pl.port_window(dev, '12', now - 3600000, hours=2)
        check('S3 chart window around the time point (util = larger of in/out)', [x['util'] for x in w] == [1, 30, 60], w)
        storage.prune_pc_data(now + 3 * 86400000 - 3600000)   # 3일 뒤 기준: 가장 오래된 행만 기간 초과
        check('S4 port history pruned after 3 days', len(storage.load_port_history(dev, '12', 0, now + 1)) == 2)

        key = storage.get_pc_enroll_key()
        pc_id = storage.enroll_pc_agent('ut-s3-machine', 'UT-S3-PC', 'aa:bb:cc:33:33:33', 'Windows 11', 'ut-s3-token')
        storage.insert_pc_history(pc_id, now - 7200000, {'cpu_avg': 97, 'mem_pct': 40, 'gw_ms': 1, 'gw_loss': 0})
        storage.insert_pc_history(pc_id, now - 600000, {'cpu_avg': 8, 'mem_pct': 40, 'gw_ms': 1, 'gw_loss': 0})
        storage.insert_pc_event(pc_id, now - 7200000 + 60000, 'cpu', 'CPU 95% 이상 30초', json.dumps({'topCpu': [{'name': 'MsMpEng.exe', 'cpu': 80}]}))
        d = pa.pc_detail_at(storage.load_pc_agent(pc_id), now - 7200000)
        check('S5 past moment: CPU 97% then -> warning naming the top process recorded at that time',
              d['atMode'] and any('CPU 사용률이 97%' in f['title'] for f in d['findings']) and 'MsMpEng.exe' in ' '.join(f['detail'] for f in d['findings']), d['findings'])
        check('S6 past moment judged with that time as "now" (no stale-report warning)', not any('멈췄습니다' in f['title'] for f in d['findings']))
        d2 = pa.pc_detail_at(storage.load_pc_agent(pc_id), now - 30 * 3600000)
        check('S7 no PC record near the chosen time -> info, not a guess', d2['findings'][0]['level'] == 'info' and '기록이 없습니다' in d2['findings'][0]['title'])

        def mk(i, sw, loss=0, cpu=5):
            pcc._LOC[f'p{i}'] = {'switchId': sw, 'switchName': sw.upper(), 'ifName': f'Gi1/0/{i}', 'at': now}
            return {'id': f'p{i}', 'hostname': f'PC{i}', 'online': True, 'gwLoss': loss, 'gwMs': 1, 'cpu': cpu}
        saved = dict(pcc._LOC); pcc._LOC.clear()
        try:
            sums = [mk(1, 'sw1', 20), mk(2, 'sw1', 15), mk(3, 'sw1', 30), mk(4, 'sw1'), mk(5, 'sw2', cpu=99)]
            r = pcc.analyze(now, sums, set())
            check('S8 3 of 4 PCs on one switch with gateway loss -> switch cluster', [c['type'] for c in r['clusters']] == ['switch'] and r['clusters'][0]['count'] == 3, r['clusters'])
            check('S9 a PC with only local symptoms is listed as slow but not clustered', any(x['hostname'] == 'PC5' and x['local'] and not x['network'] for x in r['slowNow']))
            sums2 = [mk(10, 'a', 10), mk(11, 'a', 10), mk(12, 'b', 10), mk(13, 'b', 10), mk(14, 'c', 10), mk(15, 'c'), mk(16, 'c'), mk(17, 'c'), mk(18, 'a'), mk(19, 'a'), mk(20, 'b'), mk(21, 'b'), mk(22, 'b')]
            r2 = pcc.analyze(now, sums2, set())
            check('S10 5 PCs across 3 switches at once -> common-segment cluster', any(c['type'] == 'common' for c in r2['clusters']), r2['clusters'])
        finally:
            pcc._LOC.clear(); pcc._LOC.update(saved)
    finally:
        conn = storage.get_db(); conn.execute('DELETE FROM port_history WHERE device_id=?', (dev,)); conn.commit(); conn.close()
        if pc_id:
            storage.delete_pc_agent(pc_id)


def test_arp_storage():
    """R1~R2: ARP 표 저장/교체와 MAC->IP 맵(포트맵 IP 표시용)."""
    print('\n[test_arp_storage]')
    dev = 'unittest_arp_dev'
    try:
        storage.replace_arp_table(dev, [{'ip': '10.9.9.1', 'mac': 'de:ad:be:ef:00:01', 'ifIndex': '1', 'ifName': 'Vlan9'},
                                        {'ip': '10.9.9.2', 'mac': 'de:ad:be:ef:00:02'}])
        check('R1 mac->ip map includes stored ARP rows', storage.load_mac_ip_map().get('de:ad:be:ef:00:02') == '10.9.9.2')
        storage.replace_arp_table(dev, [{'ip': '10.9.9.3', 'mac': 'de:ad:be:ef:00:03'}])
        m = storage.load_mac_ip_map()
        check('R2 whole-set replace drops rows not in the new walk', 'de:ad:be:ef:00:01' not in m and m.get('de:ad:be:ef:00:03') == '10.9.9.3')
    finally:
        conn = storage.get_db(); conn.execute('DELETE FROM arp_table WHERE device_id=?', (dev,)); conn.commit(); conn.close()


def test_prune_backups():
    """B1~B4: 백업 정리 -- 30일 지난 것 삭제, 최신부터 합산 용량 상한 초과분 삭제,
    최신 min_keep개는 용량/날짜와 무관하게 보존, 다른 파일은 건드리지 않음."""
    print('\n[test_prune_backups]')
    import tempfile
    d = tempfile.mkdtemp(prefix='isbk-')
    try:
        now = time.time()
        def mk(name, size, age_days):
            p = os.path.join(d, name)
            with open(p, 'wb') as f:
                f.write(b'x' * size)
            os.utime(p, (now - age_days * 86400, now - age_days * 86400))
        for i in range(6):  # 하루 간격, 각 100바이트
            mk(f'infrasight_2026-01-0{i + 1}_030000.db', 100, i)
        mk('infrasight_old_030000.db', 100, 40)   # 40일 전
        mk('notes.txt', 5000, 40)                  # 백업 아님
        removed = storage.prune_backups(d, keep_days=30, max_total_bytes=350, min_keep=3)
        left = sorted(os.listdir(d))
        check('B1 older than keep_days removed', 'infrasight_old_030000.db' in removed)
        check('B2 over the size cap: only newest that fit are kept (3 x 100 <= 350)',
              [f for f in left if f.endswith('.db')] == ['infrasight_2026-01-01_030000.db', 'infrasight_2026-01-02_030000.db', 'infrasight_2026-01-03_030000.db'], left)
        check('B3 non-backup files untouched', 'notes.txt' in left)
        removed2 = storage.prune_backups(d, keep_days=30, max_total_bytes=1, min_keep=3)
        check('B4 newest min_keep always kept even if over the cap', removed2 == [] and len([f for f in os.listdir(d) if f.endswith('.db')]) == 3, removed2)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_agent_startup_task_check():
    """A1~A3: 에이전트가 예약 작업이 '로그인 없이 실행(S4U)'인지 판단 -- schtasks /XML
    출력(UTF-16) 파싱. Windows 전용 코드라 subprocess.run만 바꿔 끼워 검사."""
    print('\n[test_agent_startup_task_check]')
    import agent as ag
    if not ag.IS_WINDOWS:
        return
    xml = ('<?xml version="1.0" encoding="UTF-16"?><Task><Principals><Principal><UserId>GUNHEE</UserId>'
           '<LogonType>{lt}</LogonType></Principal></Principals><Actions><Exec><Command>C:\\Users\\GUNHEE\\AppData\\Local\\InfraSightAgent\\InfraSightAgent.exe</Command></Exec></Actions></Task>')
    class R:
        def __init__(self, rc, out): self.returncode, self.stdout = rc, out
    orig = ag.subprocess.run
    exe = 'C:\\Users\\GUNHEE\\AppData\\Local\\InfraSightAgent\\InfraSightAgent.exe'
    try:
        ag.subprocess.run = lambda *a, **k: R(0, b'\xff\xfe' + xml.format(lt='S4U').encode('utf-16-le'))
        check('A1 S4U task pointing at the installed exe -> True', ag.startup_task_is_s4u(exe) is True)
        check('A2 S4U task but a different exe -> False', ag.startup_task_is_s4u('D:\\other\\InfraSightAgent.exe') is False)
        ag.subprocess.run = lambda *a, **k: R(0, b'\xff\xfe' + xml.format(lt='InteractiveToken').encode('utf-16-le'))
        check('A3 interactive-only task -> False', ag.startup_task_is_s4u(exe) is False)
        ag.subprocess.run = lambda *a, **k: R(1, b'')
        check('A4 no task -> False', ag.startup_task_is_s4u(exe) is False)
    finally:
        ag.subprocess.run = orig


def test_prevent_idle_sleep():
    """P1: server.prevent_idle_sleep()이 Windows에서 실제로 절전 방지 요청을
    걸고(True), 이 테스트 스레드에 건 요청은 ES_CONTINUOUS만 다시 걸어 해제."""
    print('\n[test_prevent_idle_sleep]')
    if os.name != 'nt':
        check('P1 non-Windows returns False', server.prevent_idle_sleep() is False)
        return
    import ctypes
    try:
        check('P1 SetThreadExecutionState accepted (returns True)', server.prevent_idle_sleep() is True)
    finally:
        ctypes.windll.kernel32.SetThreadExecutionState(ctypes.c_uint32(0x80000000))


def test_config_backup_files():
    from collector import config_backup as cb
    check('G1 Windows-forbidden characters replaced in folder/file name',
          cb.safe_file_part('SW:1/2*?"<>|') == 'SW_1_2______', cb.safe_file_part('SW:1/2*?"<>|'))
    check('G2 reserved device names (CON/NUL) and trailing dots/spaces made safe',
          cb.safe_file_part('CON') == '_CON' and cb.safe_file_part('nul.txt') == '_nul.txt' and cb.safe_file_part('core. ') == 'core'
          and cb.safe_file_part('..') == 'device' and cb.safe_file_part('') == 'device')
    check('G3 Korean device names kept as-is', cb.safe_file_part('3층 HPE 5500') == '3층 HPE 5500')
    tmp = tempfile.mkdtemp(prefix='unittest_cfgfiles_')
    orig_dir = cb.CONFIG_FILES_DIR
    cb.CONFIG_FILES_DIR = tmp
    try:
        ts = int(datetime_mod.datetime(2026, 11, 15, 21, 10, 19).timestamp() * 1000)
        p = cb.write_backup_file('Arbua', ts, 'hostname Arbua\r\nend\r\n')
        check('G4 file path is <dir>/<name>/<name>_YYYYMMDD-HHMMSS.cfg',
              p == os.path.join(tmp, 'Arbua', 'Arbua_20261115-211019.cfg'), p)
        with open(p, 'rb') as f:
            raw = f.read()
        check('G5 device line endings preserved byte-for-byte (no CRLF doubling)', raw == 'hostname Arbua\r\nend\r\n'.encode(), raw)
        cb.write_backup_file('Arbua', ts, 'DIFFERENT')
        with open(p, 'rb') as f:
            check('G6 existing file for the same backup is not overwritten', f.read() == raw)
        check('G7 no leftover .tmp file', not any(n.endswith('.tmp') for n in os.listdir(os.path.dirname(p))))
    finally:
        cb.CONFIG_FILES_DIR = orig_dir
        shutil.rmtree(tmp, ignore_errors=True)

    import io, zipfile
    dev = 'unittest_zip_dev'
    storage.delete_config_backups_for_device(dev)
    try:
        storage.save_config_backup(dev, True, True, 'v1\r\n', 'h1', None)
        time.sleep(1.05)  # 파일 이름이 초 단위라 두 버전이 다른 이름이 되게
        storage.save_config_backup(dev, True, True, 'v2\r\n', 'h2', None)
        storage.save_config_backup(dev, False, False, None, None, 'login failed')  # 내용 없는 실패 행은 빠져야 함
        data, count = cb.build_backups_zip(dev)
        zf = zipfile.ZipFile(io.BytesIO(data))
        names = sorted(zf.namelist())
        check('G8 zip has one .cfg per stored version, in a per-device folder (failed attempt excluded)',
              count == 2 and len(names) == 2 and all(n.startswith(dev + '/') and n.endswith('.cfg') for n in names), names)
        check('G9 zip contents are the exact backups (line endings preserved)',
              sorted(zf.read(n) for n in names) == [b'v1\r\n', b'v2\r\n'])
        check('G10 device filter: another device id yields an empty zip',
              cb.build_backups_zip('unittest_zip_none')[1] == 0)
    finally:
        storage.delete_config_backups_for_device(dev)


def test_error_recent_increase():
    from collector import snmp_collector as sc
    s = []
    check("E1 first sample has no baseline -> 0", sc.error_recent_increase(s, 1000, 50, 300) == 0)
    check("E2 counter grew within window -> increase", sc.error_recent_increase(s, 1020, 57, 300) == 7)
    # 그 뒤로 안 늘면 창(300초)이 지난 뒤 0으로 돌아가야 함 -- 누적값이 계속
    # 50이 넘어 있어도 경고가 영원히 남지 않는 게 이 함수의 목적.
    sc.error_recent_increase(s, 1200, 57, 300)
    check("E3 still within window of the jump -> 7", sc.error_recent_increase(s, 1300, 57, 300) == 7)
    check("E4 window passed with no new errors -> 0", sc.error_recent_increase(s, 1400, 57, 300) == 0)
    check("E5 older samples pruned, newest pre-window sample kept as baseline", [x[0] for x in s] == [1020, 1200, 1300, 1400], str(s))
    check("E6 counter reset (device reboot) -> restart, not negative", sc.error_recent_increase(s, 1420, 3, 300) == 0)
    check("E7 growth after reset counted from new baseline", sc.error_recent_increase(s, 1440, 5, 300) == 2)
    check("E8 unknown counter -> None, nothing recorded", sc.error_recent_increase(s, 1460, None, 300) is None and s[-1][1] == 5)


def test_poe_port_mapping():
    from collector import snmp_collector as sc
    # HP ProCurve/Aruba 형태: 그룹 1개, 포트번호 == ifIndex, 이름에 슬래시 없음
    hp_ifaces = [{'idx': '1', 'name': '1'}, {'idx': '2', 'name': '2'}, {'idx': '3', 'name': '3'}]
    m = sc.map_poe_ports(hp_ifaces, {'1.1': 3, '1.2': 2, '1.3': 4}, {'1.1': 3})
    check('P1 single-group port index == ifIndex maps directly',
          m.get('1') == {'status': 'delivering', 'class': 2} and m['2']['status'] == 'searching' and m['3']['status'] == 'fault', m)

    # Cisco 형태: ifIndex(10101..)는 포트번호와 무관, 이름으로 매칭. 업링크 Gi1/1/1은
    # 같은 (1,1)이지만 가운데 숫자가 0이 아니라 매칭되면 안 됨.
    cisco_ifaces = [{'idx': '10101', 'name': 'GigabitEthernet1/0/1'}, {'idx': '10102', 'name': 'GigabitEthernet1/0/2'},
                    {'idx': '10149', 'name': 'GigabitEthernet1/1/1'}, {'idx': '1', 'name': 'Vlan1'}]
    m = sc.map_poe_ports(cisco_ifaces, {'1.1': 3, '1.2': 1}, {})
    check('P2 slot/port name match (Cisco), uplink module and ifIndex-1 VLAN not wrongly matched',
          set(m) == {'10101', '10102'} and m['10101']['status'] == 'delivering' and m['10102']['status'] == 'disabled'
          and m['10101']['class'] is None, m)

    # 스택(그룹 2개)에서 이름이 안 맞으면 ifIndex 추측은 하지 않는다
    m = sc.map_poe_ports(hp_ifaces, {'1.1': 3, '2.1': 3}, {})
    check('P3 multi-group with no name match -> no guessing by ifIndex', m == {}, m)

    m = sc.map_poe_ports(hp_ifaces, {}, {})
    check('P4 non-PoE device -> empty mapping', m == {}, m)

    # 포트맵 물리 포트 필터: 이더넷 계열만 True, VLAN/Loopback/LAG/Null0은 False, 모르면 None
    got = {t: sc.is_physical_iface(t) for t in ('6', '117', '136', '53', '24', '161', '1', None, 'x')}
    check('F2 ifType physical filter (ethernet yes; vlan/loopback/lag/null no; unknown None)',
          got == {'6': True, '117': True, '136': False, '53': False, '24': False, '161': False, '1': False, None: None, 'x': None}, got)


def test_server_category_module_filter():
    cpu_table = {'1': 0, '2': 0, '74': 13, '164': 0}
    ent_class = {'2': 3, '11': 5, '74': 9, '75': 6, '77': 7, '78': 8, '79': 8, '137': 5, '164': 9}
    ent_contained = {'11': 2, '74': 11, '75': 12, '77': 14, '78': 15, '79': 16, '137': 74, '164': 137}

    async def fake_walk(engine, ip, auth_data, port, oid, timeout):
        return {sp.OID_H3C_CPU: cpu_table, sp.OID_ENT_PHYSICAL_CLASS: ent_class, sp.OID_ENT_PHYSICAL_CONTAINED_IN: ent_contained}.get(oid, {})

    async def fake_get(engine, ip, auth_data, port, oids, timeout):
        return ['h3c-server', 'HP Comware Platform Software ... Hewlett-Packard Development Company, L.P.', '1'], None

    orig_walk, orig_get = sc._snmp_walk, sc._snmp_get
    sc._snmp_walk, sc._snmp_get = fake_walk, fake_get
    try:
        result = asyncio.run(sc._snmp_poll('0.0.0.0', None, 161, 'server', timeout=1.0, vendor_profile='hp-comware', lldp_due=False, extended_due=False))
    finally:
        sc._snmp_walk, sc._snmp_get = orig_walk, orig_get
    check('D4 server category computes entModuleIdx via vendor profile', result.get('entModuleIdx') == ['74'], str(result.get('entModuleIdx')))
    module_idx = result.get('entModuleIdx') or []
    filtered = {k: v for k, v in result['loads'].items() if k in module_idx} or result['loads']
    vals = [int(v) for v in filtered.values() if str(v).lstrip('-').isdigit()]
    cpu = round(sum(vals) / len(vals), 1)
    check('D5 server category CPU average not diluted by zero rows', cpu == 13.0, str(cpu))


# ======================================================================
# E. Incident lifecycle (storage.py add_incident/ack_incident)
# ======================================================================

def test_related_network_failure_correlation():
    # 신규 기능(2026-10-17, "상위 네트워크 장비 장애와 하위 장비 장애의
    # 연관성을 분석할 수 있도록 한다"): 스위치(net)가 지금 연속 실패 중
    # 이고, 그 스위치와 device_links로 바로 연결된 서버가 REACHABILITY
    # 장애를 새로 발생시키면, 메시지에 그 스위치가 언급돼야 한다.
    # 연결 안 된(또는 연결됐지만 지금 멀쩡한) 스위치는 언급되면 안 된다.
    switch_down = 'unittest_corr_switch_down'
    switch_up = 'unittest_corr_switch_up'
    server = 'unittest_corr_server'
    conn = storage.get_db()
    for d in (switch_down, switch_up, server):
        conn.execute("DELETE FROM devices WHERE id=?", (d,))
    conn.execute("DELETE FROM device_links WHERE from_device_id=? OR to_device_id=?", (server, server))
    conn.execute("DELETE FROM incidents WHERE device_id=?", (server,))
    now_ms = int(time.time() * 1000)
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at,consecutive_failures) "
                 "VALUES (?,'net','DownSwitch','ping','127.0.0.60','{}',?,5)", (switch_down, now_ms))
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at,consecutive_failures) "
                 "VALUES (?,'net','UpSwitch','ping','127.0.0.61','{}',?,0)", (switch_up, now_ms))
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at,consecutive_failures) "
                 "VALUES (?,'server','TestServer','ping','127.0.0.62','{}',?,0)", (server, now_ms))
    conn.commit()
    storage.replace_lldp_links(server, [(switch_down, '1', 'Gi0/1'), (switch_up, '2', 'Gi0/2')])
    conn.close()
    try:
        storage.add_incident('crit', 'TestServer', 'TEST', '응답 없음', device_id=server, event_type='REACHABILITY', _no_alert=True)
        conn = storage.get_db()
        row = conn.execute("SELECT * FROM incidents WHERE device_id=? ORDER BY id DESC LIMIT 1", (server,)).fetchone()
        conn.close()
        check('M1 new REACHABILITY incident message mentions the directly-linked, currently-failing network device',
              'DownSwitch' in row['message'], row['message'])
        check('M2 message does NOT mention the linked-but-healthy switch', 'UpSwitch' not in row['message'], row['message'])
    finally:
        conn = storage.get_db()
        for d in (switch_down, switch_up, server):
            conn.execute("DELETE FROM devices WHERE id=?", (d,))
        conn.execute("DELETE FROM device_links WHERE from_device_id=? OR to_device_id=?", (server, server))
        conn.execute("DELETE FROM incidents WHERE device_id=?", (server,))
        conn.commit()
        conn.close()


def test_ack_then_recovery():
    dev, event = 'unittest_ack_dev', 'TEST_EVENT'
    conn = storage.get_db()
    conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
    conn.commit()
    conn.close()
    try:
        storage.add_incident('crit', 'TestDev', 'TEST', 'down', device_id=dev, event_type=event, _no_alert=True)
        conn = storage.get_db()
        row = conn.execute("SELECT * FROM incidents WHERE device_id=?", (dev,)).fetchone()
        conn.close()
        incident_id = row['id']
        storage.ack_incident(incident_id, acknowledged_by='tester')
        storage.add_incident('info', 'TestDev', 'TEST', 'recovered', device_id=dev, event_type=event, _no_alert=True)
        conn = storage.get_db()
        row2 = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        conn.close()
        check('E1 ack then real recovery -> resolved (not stuck at ack forever)',
              row2['status'] == 'resolved' and row2['resolved_at'] is not None, dict(row2))
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()


def test_ack_then_escalate_reopens():
    dev, event = 'unittest_ack_esc_dev', 'TEST_EVENT'
    conn = storage.get_db()
    conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
    conn.commit()
    conn.close()
    try:
        storage.add_incident('warn', 'TestDev', 'TEST', 'degraded', device_id=dev, event_type=event, _no_alert=True)
        conn = storage.get_db()
        incident_id = conn.execute("SELECT id FROM incidents WHERE device_id=?", (dev,)).fetchone()['id']
        conn.close()
        storage.ack_incident(incident_id, acknowledged_by='tester')
        storage.add_incident('crit', 'TestDev', 'TEST', 'now critical', device_id=dev, event_type=event, _no_alert=True)
        conn = storage.get_db()
        row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        conn.close()
        check('E2 ack then escalation re-opens the incident', row['status'] == 'open' and row['severity'] == 'crit', dict(row))
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()


def test_agent_mode_escalation():
    dev = 'unittest_agent_esc_dev'
    device_row = {'id': dev, 'name': 'TestAgent', 'category': 'server', 'consecutive_failures': 0}
    entity = {'status': 'good', 'online': True, 'reachable': True}
    conn = storage.get_db()
    conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
    conn.commit()
    conn.close()
    del _dispatch_calls[:]
    try:
        now0 = time.time()
        LAST_REPORT[dev] = now0 - 20  # past ONLINE_WINDOW_SEC(15), under WARN_WINDOW_SEC(60)
        ac.check_freshness(entity, device_row)
        check('E3 agent offline 20s -> warn', entity['status'] == 'warn', entity['status'])
        before = len(_dispatch_calls)

        ac.check_freshness(entity, device_row)  # repeated warn tick -- must not re-fire
        check('E4 repeated warn tick does not re-dispatch', len(_dispatch_calls) == before)

        LAST_REPORT[dev] = now0 - 70  # past WARN_WINDOW_SEC(60) -- the actual bug
        ac.check_freshness(entity, device_row)
        check('E5 agent offline 70s -> crit escalation actually dispatches (bug fixed)',
              entity['status'] == 'crit' and len(_dispatch_calls) == before + 1)
    finally:
        LAST_REPORT.pop(dev, None)
        conn = storage.get_db()
        conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()


# ======================================================================
# F. Maintenance window vs. escalation (collector/escalation.py, storage.py)
# ======================================================================

def test_maintenance_suppresses_and_renotifies():
    dev, event = 'unittest_mnt_dev', 'TEST_EVENT'
    conn = storage.get_db()
    conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
    conn.execute("DELETE FROM devices WHERE id=?", (dev,))
    now_ms = int(time.time() * 1000)
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at,maintenance_enabled,monitoring_enabled) "
                 "VALUES (?,'server','MaintTestDev','ping','127.0.0.52','{}',?,1,1)", (dev, now_ms))
    conn.commit()
    conn.close()
    del _dispatch_calls[:]
    orig_settings = storage.get_escalation_settings_public()
    tier_id = None
    try:
        storage.add_incident('crit', 'MaintTestDev', 'TEST', 'down during maintenance', device_id=dev, event_type=event, maintenance=True)
        check('F1 incident during maintenance: alert suppressed', len(_dispatch_calls) == 0, str(_dispatch_calls))
        conn = storage.get_db()
        row = conn.execute("SELECT * FROM incidents WHERE device_id=?", (dev,)).fetchone()
        conn.close()
        check('F2 incident during maintenance: tagged during_maintenance=1', row['during_maintenance'] == 1)

        storage.set_escalation_settings(True, 'warn')
        tier_id = storage.create_escalation_tier('1차', 'tier1@example.com', 1)
        escalation.tick()
        state = storage.get_escalation_state(row['id'])
        check('F3 escalation skips incident while device still in maintenance', state is None, str(state))

        storage.set_maintenance(dev, False, window_id=None, started_by='tester')
        check('F4 maintenance end re-dispatches the suppressed alert', len(_dispatch_calls) == 1, str(_dispatch_calls))
        conn = storage.get_db()
        row2 = conn.execute("SELECT during_maintenance FROM incidents WHERE id=?", (row['id'],)).fetchone()
        conn.close()
        check('F5 maintenance end clears during_maintenance flag', row2['during_maintenance'] == 0)

        escalation.tick()
        state2 = storage.get_escalation_state(row['id'])
        check('F6 escalation proceeds normally once maintenance is off', state2 is not None and state2['current_tier'] == 1, str(state2))
    finally:
        if tier_id is not None:
            storage.delete_escalation_tier(tier_id)
        storage.set_escalation_settings(orig_settings['enabled'], orig_settings['minSeverity'])
        conn = storage.get_db()
        conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
        conn.execute("DELETE FROM devices WHERE id=?", (dev,))
        conn.commit()
        conn.close()


def test_escalation_tier_order_stable_across_enable_disable():
    # 버그 수정(2026-10-17, "에스컬레이션 중복 발송 및 담당자 변경 상황을
    # 검증한다"): escalation_state.current_tier가 "몇 번째로 알렸는지"
    # 순번 카운트였을 때는, 2차를 알린 뒤 비활성화하고 다시 활성화하면(담당자
    # 교체/이탈 후 복귀의 흔한 형태) 카운트와 활성 목록의 "위치"가 어긋나서
    # 3차를 또 알리는(중복 발송) 결과가 재현됐음. tier_order 값 자체를
    # 저장하도록 고친 뒤에는 어떤 순서로 켜고 꺼도 각 티어가 정확히 한 번만
    # 알림을 받아야 한다.
    dev = 'unittest_esc_order_dev'
    event = 'TEST_ESC_ORDER_EVENT'
    conn = storage.get_db()
    conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
    conn.execute("DELETE FROM devices WHERE id=?", (dev,))
    now_ms = int(time.time() * 1000)
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at,maintenance_enabled,monitoring_enabled) "
                 "VALUES (?,'server','EscOrderDev','ping','127.0.0.53','{}',?,0,1)", (dev, now_ms))
    conn.commit()
    conn.close()

    orig_settings = storage.get_escalation_settings_public()
    tier_ids = []
    incident_id = None
    try:
        storage.add_incident('crit', 'EscOrderDev', 'TEST', 'down', device_id=dev, event_type=event, _no_alert=True)
        conn = storage.get_db()
        row = conn.execute("SELECT id FROM incidents WHERE device_id=?", (dev,)).fetchone()
        conn.close()
        incident_id = row['id']

        storage.set_escalation_settings(True, 'warn')
        tier_ids.append(storage.create_escalation_tier('1차', 't1@example.com', 0))
        tier2_id = storage.create_escalation_tier('2차', 't2@example.com', 0)
        tier_ids.append(tier2_id)
        tier_ids.append(storage.create_escalation_tier('3차', 't3@example.com', 0))

        escalation.tick()  # 1차 알림

        storage.update_escalation_tier(tier2_id, enabled=False)  # 2차 담당자 이탈 흉내 -- 차례가 오기 전에 미리 꺼둠
        escalation.tick()  # 1차 timeout 지남, 2차는 지금 비활성 -> 3차로 바로 넘어가야 함

        storage.update_escalation_tier(tier2_id, enabled=True)  # 2차 복귀/재배치
        escalation.tick()  # 3차가 마지막이라 이미 완료 -> 아무도 또 알리면 안 됨

        conn = storage.get_db()
        counts = {r['tier_order']: r['c'] for r in conn.execute(
            "SELECT tier_order, COUNT(*) c FROM escalation_log WHERE incident_id=? GROUP BY tier_order", (incident_id,)).fetchall()}
        conn.close()
        check('L1 tier 1 notified exactly once', counts.get(1) == 1, counts)
        check('L2 tier 2 notified zero times (was disabled exactly when its turn came, never retroactively notified)',
              counts.get(2, 0) == 0, counts)
        check('L3 tier 3 notified exactly once -- NOT duplicated by tier 2 later being re-enabled', counts.get(3) == 1, counts)
        state = storage.get_escalation_state(incident_id)
        check('L4 escalation state correctly marks completed once the highest tier_order has been notified',
              state is not None and state['completed'] == 1, state)
    finally:
        for tid in tier_ids:
            storage.delete_escalation_tier(tid)
        storage.set_escalation_settings(orig_settings['enabled'], orig_settings['minSeverity'])
        conn = storage.get_db()
        if incident_id:
            conn.execute("DELETE FROM escalation_log WHERE incident_id=?", (incident_id,))
            conn.execute("DELETE FROM escalation_state WHERE incident_id=?", (incident_id,))
        conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
        conn.execute("DELETE FROM devices WHERE id=?", (dev,))
        conn.commit()
        conn.close()


# ======================================================================
# G. Alert retry queue (storage.py pending_alert_retries, collector/alert_retry.py)
# ======================================================================

def test_alert_retry_queue():
    from collector import alert_retry
    source = 'UnittestRetrySrc'
    conn = storage.get_db()
    conn.execute("DELETE FROM pending_alert_retries WHERE source=?", (source,))
    conn.commit()
    conn.close()
    try:
        storage.enqueue_alert_retry('slack', 'crit', source, 'test message', 'simulated failure')
        conn = storage.get_db()
        row = conn.execute("SELECT * FROM pending_alert_retries WHERE source=?", (source,)).fetchone()
        conn.close()
        check('G1 enqueue_alert_retry writes a row not yet due', row is not None and row['attempts'] == 0)
        check('G2 not due before its backoff window elapses', row['id'] not in [r['id'] for r in storage.load_due_alert_retries()])

        # force it due, and make resolve_alert_channel report "not configured"
        # for this made-up channel name -- tick() should just drop the row
        conn = storage.get_db()
        conn.execute("UPDATE pending_alert_retries SET next_attempt_at=? WHERE id=?", (int(time.time() * 1000) - 1000, row['id']))
        conn.commit()
        conn.close()
        orig_resolve = storage.resolve_alert_channel
        storage.resolve_alert_channel = lambda name: None
        try:
            alert_retry.tick()
        finally:
            storage.resolve_alert_channel = orig_resolve
        conn = storage.get_db()
        gone = conn.execute("SELECT * FROM pending_alert_retries WHERE id=?", (row['id'],)).fetchone()
        conn.close()
        check('G3 unconfigured channel -> retry row dropped (nothing to retry against)', gone is None)
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM pending_alert_retries WHERE source=?", (source,))
        conn.commit()
        conn.close()


# ======================================================================
# H. Agent token exposure fix (agent.py)
# ======================================================================

def test_agent_token_not_in_argv():
    test_appdata = tempfile.mkdtemp(prefix='infrasight_unittest_agent_')
    orig_appdata = os.environ.get('LOCALAPPDATA')
    orig_frozen = getattr(sys, 'frozen', None)
    orig_executable = sys.executable
    orig_popen = agent.subprocess.Popen
    orig_stop = agent._stop_other_running_instances
    popen_calls = []
    try:
        os.environ['LOCALAPPDATA'] = test_appdata
        sys.frozen = True
        sys.executable = os.path.join(test_appdata, 'Downloads', 'InfraSightAgent.exe')
        os.makedirs(os.path.dirname(sys.executable), exist_ok=True)
        with open(sys.executable, 'wb') as f:
            f.write(b'fake')
        agent.subprocess.Popen = lambda args, **kw: popen_calls.append(args)
        agent._stop_other_running_instances = lambda: None

        result = agent.relocate_and_relaunch_if_needed('http://192.168.1.50:5057', 'SECRET_TOKEN_ABC123')
        check('H1 relocate_and_relaunch_if_needed succeeds', result is True)
        check('H2 subprocess.Popen was called exactly once', len(popen_calls) == 1)
        joined = ' '.join(str(a) for a in (popen_calls[0] if popen_calls else []))
        check('H3 token never appears in the spawned process argv (exposure fixed)', 'SECRET_TOKEN_ABC123' not in joined, joined)
        check('H4 --token/--server flags no longer used at all', '--token' not in joined and '--server' not in joined, joined)
        saved = agent.load_config()
        check('H5 server/token instead written to the stable config file the child reads on its own',
              saved.get('server') == 'http://192.168.1.50:5057' and saved.get('token') == 'SECRET_TOKEN_ABC123', str(saved))
    finally:
        agent.subprocess.Popen = orig_popen
        agent._stop_other_running_instances = orig_stop
        sys.executable = orig_executable
        if orig_frozen is None:
            try:
                del sys.frozen
            except AttributeError:
                pass
        else:
            sys.frozen = orig_frozen
        if orig_appdata is None:
            os.environ.pop('LOCALAPPDATA', None)
        else:
            os.environ['LOCALAPPDATA'] = orig_appdata
        import shutil
        shutil.rmtree(test_appdata, ignore_errors=True)


# ======================================================================
# I. SNMP error classification (collector/snmp_collector.py classify_snmp_error)
# ======================================================================

def test_classify_snmp_error():
    # 합성 데이터 테스트: 실제 장비 없이도 pysnmp.proto.errind의 진짜 클래스
    # 인스턴스를 직접 만들어서(실측으로 이미 확인된 "문자열이 아니라 클래스
    # 인스턴스" 사실에 기반) classify_snmp_error가 제대로 분류하는지 검증.
    # 실측 검증(실제 타임아웃/인증실패 장비 대상)은 별도 -- 이 테스트는
    # 그 둘을 섞지 않는다.
    from pysnmp.proto import errind

    kind, _ = sc.classify_snmp_error(errind.RequestTimedOut('no response'))
    check('I1 RequestTimedOut classified as timeout', kind == 'timeout', kind)

    kind, _ = sc.classify_snmp_error(errind.UnknownCommunityName('bad community'))
    check('I2 UnknownCommunityName classified as auth', kind == 'auth', kind)

    kind, _ = sc.classify_snmp_error(errind.AuthenticationFailure('bad auth'))
    check('I3 AuthenticationFailure (SNMPv3) classified as auth', kind == 'auth', kind)

    kind, _ = sc.classify_snmp_error(errind.LoopTerminated('loop'))
    check('I4 unrecognized errind class falls back to transport_error (safe default)', kind == 'transport_error', kind)

    kind, _ = sc.classify_snmp_error(None, error_status=1)
    check('I5 errorStatus without errorIndication classified as protocol_error', kind == 'protocol_error', kind)

    kind, _ = sc.classify_snmp_error(None, error_status=None)
    check('I6 no error at all -> kind is None', kind is None, kind)

    check('I7 reason mapping: timeout -> SNMP_TIMEOUT (existing devices.last_failure_reason enum)',
          sc.SNMP_ERROR_KIND_TO_REASON.get('timeout') == 'SNMP_TIMEOUT')
    check('I8 reason mapping: auth -> SNMP_AUTH_ERROR (previously never produced)',
          sc.SNMP_ERROR_KIND_TO_REASON.get('auth') == 'SNMP_AUTH_ERROR')
    check('I9 unmapped kind falls back to SNMP_TIMEOUT via .get default',
          sc.SNMP_ERROR_KIND_TO_REASON.get('transport_error', 'SNMP_TIMEOUT') == 'SNMP_TIMEOUT')


def test_snmp_get_returns_tuple_on_unreachable():
    # 합성 데이터: 실제 네트워크 접근 없이 get_cmd 자체를 가짜로 바꿔서
    # _snmp_get이 (None, 'timeout') 형태의 튜플을 돌려주는지 확인.
    from pysnmp.proto import errind

    async def fake_get_cmd(*a, **kw):
        return errind.RequestTimedOut('no response'), 0, 0, []

    orig_get_cmd = sc.get_cmd
    sc.get_cmd = fake_get_cmd
    try:
        values, kind = asyncio.run(sc._snmp_get(None, '0.0.0.0', None, 161, ['1.3.6.1.2.1.1.5.0'], timeout=0.1, retries=0))
        check('I10 _snmp_get returns (None, "timeout") when get_cmd times out', values is None and kind == 'timeout', (values, kind))
    finally:
        sc.get_cmd = orig_get_cmd


# ======================================================================
# K. NetFlow/sFlow version/direction/parse-error clarity
# (collector/netflow_parser.py / collector/sflow_parser.py / collector/flow_listener.py)
# ======================================================================

def _ip_bytes(s):
    return bytes(int(x) for x in s.split('.'))


def _build_sflow_v5_packet(expanded, in_if, out_if, sampling_rate=20):
    """실측 장비가 없어 합성 패킷으로만 검증(이 환경의 실제 네트워크 장비는
    NetFlow/sFlow 둘 다 미지원, flow_test_sender.py의 기존 주석과 같은
    제약). expanded=True면 sFlow v5 flow_sample_expanded(sample_type=3)
    포맷 -- input/output 각각 8바이트(format 4 + value 4)짜리 구조라서
    기존 코드가 건너뛰던 바이트 수(8)가 실제로는 16이어야 했던 자리."""
    eth = b'\x11\x22\x33\x44\x55\x66\xaa\xbb\xcc\xdd\xee\xff' + struct.pack('!H', 0x0800)
    ip_hdr = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0]) + _ip_bytes('10.1.1.1') + _ip_bytes('10.1.1.2')
    udp_hdr = struct.pack('!HH', 53124, 53) + b'\x00' * 16
    header = eth + ip_hdr + udp_hdr

    flow_record_data = struct.pack('!IIII', 1, 512, 0, len(header)) + header
    flow_record = struct.pack('!II', 1, len(flow_record_data)) + flow_record_data
    flow_record += b'\x00' * ((-len(flow_record_data)) % 4)

    if expanded:
        sample_type = 3
        sample_data = struct.pack('!III', 1, 1, 1)  # sequence_number, source_id_type, source_id_index
        sample_data += struct.pack('!III', sampling_rate, 0, 0)  # sampling_rate, sample_pool, drops
        sample_data += struct.pack('!II', 0, in_if)   # input: format(0=single ifIndex) + value
        sample_data += struct.pack('!II', 0, out_if)  # output: format + value
    else:
        sample_type = 1
        sample_data = struct.pack('!IIIIIII', 1, (1 << 24) | 1, sampling_rate, 0, 0, in_if, out_if)
    sample_data += struct.pack('!I', 1) + flow_record  # num_flow_records=1
    sample = struct.pack('!II', sample_type, len(sample_data)) + sample_data

    datagram = struct.pack('!II', 5, 1) + _ip_bytes('192.168.1.1') + struct.pack('!IIII', 0, 100, 999, 1)
    return datagram + sample


def test_sflow_classic_sample_captures_version_and_direction():
    data = _build_sflow_v5_packet(expanded=False, in_if=7, out_if=9)
    flows = sflow_parser.parse(data, '192.168.1.1', 123456)
    check('K1 classic sFlow sample parses to exactly one flow', len(flows) == 1, flows)
    f = flows[0]
    check('K2 version field present and correct', f.get('version') == 5, f)
    check('K3 input ifIndex captured (not discarded)', f.get('in_if') == 7, f)
    check('K4 output ifIndex captured (not discarded)', f.get('out_if') == 9, f)


def test_sflow_expanded_sample_offset_fixed():
    # 버그 수정(2026-10-16, "NetFlow/sFlow ... 인터페이스 방향을 명확히
    # 표시" 작업 중 발견): expanded 포맷(sample_type=3)의 input/output은
    # 각각 8바이트(format+value)인데, 기존 코드는 총 8바이트만 건너뛰어서
    # (16바이트가 맞음) 그다음 num_flow_records부터 전부 틀린 자리를
    # 읽었음 -- 이 환경의 실제 장비는 expanded 포맷을 안 써서(ifIndex가
    # 2^24를 안 넘음) 지금까지 아무도 못 봤던 경로. 합성 패킷으로 오프셋이
    # 맞는지 확인: 맞게 읽히면 flow 1개가 정상적으로 나오고 in/out ifIndex도
    # (format 필드가 아니라) 진짜 값과 일치해야 한다.
    data = _build_sflow_v5_packet(expanded=True, in_if=11, out_if=22)
    flows = sflow_parser.parse(data, '192.168.1.1', 123456)
    check('K5 expanded-format sample parses to exactly one flow (offset not corrupted)', len(flows) == 1, flows)
    f = flows[0] if flows else {}
    check('K6 expanded-format input ifIndex is the actual value, not the format discriminator', f.get('in_if') == 11, f)
    check('K7 expanded-format output ifIndex is the actual value, not the format discriminator', f.get('out_if') == 22, f)
    check('K8 expanded-format flow data itself still parses correctly past the fixed offset',
          f.get('src_ip') == '10.1.1.1' and f.get('dst_ip') == '10.1.1.2', f)


def test_netflow_v5_captures_version_and_direction():
    header = struct.pack('!HHIIIIBBH', 5, 1, 12345, int(time.time()), 0, 1, 0, 0, 0)
    record = struct.pack(
        '!IIIHHIIIIHHBBBBHHBBH',
        0x0A630005, 0xCB007109, 0, 3, 4,
        7, 4200, 0, 0, 51000, 443, 0, 0, 6, 0, 0, 0, 0, 0, 0,
    )
    flows = netflow_parser.parse(header + record, '192.168.1.1', 123456)
    check('K9 NetFlow v5 record parses to exactly one flow', len(flows) == 1, flows)
    f = flows[0]
    check('K10 version field present and correct', f.get('version') == 5, f)
    check('K11 input/output ifIndex captured (not discarded)', f.get('in_if') == 3 and f.get('out_if') == 4, f)


def test_flow_parse_error_tracking_and_status_merge():
    # 신규 기능(2026-10-16, "파싱 오류를 명확히 표시"): flow_listener.py가
    # 실패한 패킷을 로그에만 남기던 걸 집계까지 하는지, 그리고
    # storage.load_flow_status()가 "한 번도 성공 못 한" exporter도
    # (flow_exporters에 행이 없어도) parse-error 쪽만으로 보여주는지.
    from collector import flow_listener
    ip = '203.0.113.250'
    orig = flow_listener._parse_errors
    flow_listener._parse_errors = {}
    conn = storage.get_db()
    conn.execute("DELETE FROM flow_parse_errors WHERE exporter_ip=?", (ip,))
    conn.execute("DELETE FROM flow_exporters WHERE exporter_ip=?", (ip,))
    conn.commit()
    conn.close()
    try:
        flow_listener._record_parse_error(ip, 'netflow', 1000, 'not NetFlow v5 (version=9)')
        flow_listener._record_parse_error(ip, 'netflow', 1001, 'not NetFlow v5 (version=9)')
        check('K12 in-memory parse-error counter accumulates per (ip, protocol)',
              flow_listener._parse_errors[(ip, 'netflow')][1] == 2, flow_listener._parse_errors)

        storage.record_flow_parse_errors([(ip, proto, ts, cnt, msg) for (ip2, proto), (ts, cnt, msg) in flow_listener._parse_errors.items() if ip2 == ip])
        statuses = {(s['exporterIp'], s['protocol']): s for s in storage.load_flow_status()}
        row = statuses.get((ip, 'netflow'))
        check('K13 an exporter that only ever failed to parse still shows up in /api/flow/status',
              row is not None and row['recordCount'] == 0 and row['parseErrorCount'] == 2, row)
        check('K14 lastParseError carries the actual message, not just a count',
              row is not None and 'version=9' in (row['lastParseError'] or ''), row)
    finally:
        flow_listener._parse_errors = orig
        conn = storage.get_db()
        conn.execute("DELETE FROM flow_parse_errors WHERE exporter_ip=?", (ip,))
        conn.execute("DELETE FROM flow_exporters WHERE exporter_ip=?", (ip,))
        conn.commit()
        conn.close()


# ======================================================================
# N. Cisco syslog 접속 이력 (사용자 요청: "PuTTY로 직접 접속했는데
# 접속이력이 보이질 않아") -- collector/cisco_syslog_parser.py /
# storage.device_access_log / load_device_history()의 UNION.
# 주의: cisco_syslog_parser.py 모듈 docstring 참고 -- 아래 정규식은 실제
# 장비의 live syslog로 검증하지 못했다(로그인 시점에만 나오는 메시지라
# 이 세션에서 재현할 방법이 없었음). 여기서는 Cisco가 문서화한 표준
# 메시지 형식이 그 형식 그대로 들어왔을 때 정확히 파싱되는지만 확인한다.
# ======================================================================

def test_cisco_syslog_login_success():
    from collector import cisco_syslog_parser as csp
    line = ('<189>46: *Mar  1 00:04:22.123: %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success '
            '[user: admin] [Source: 192.168.1.50] [localport: 22] at 00:04:22 UTC Mon Mar 1 2026')
    events = csp.parse(line.encode('utf-8'), '192.168.30.250', 1700000000000)
    check('N1 LOGIN_SUCCESS is parsed with username/source/port',
          len(events) == 1 and events[0]['event_type'] == 'LOGIN_SUCCESS' and events[0]['username'] == 'admin'
          and '192.168.1.50' in events[0]['details'] and '22' in events[0]['details'], events)
    check('N1b LOGIN_SUCCESS also exposes source_ip as its own field (not just embedded in details)',
          events[0]['source_ip'] == '192.168.1.50', events)


def test_cisco_syslog_login_failed():
    from collector import cisco_syslog_parser as csp
    line = ('<188>47: *Mar  1 00:05:10.456: %SEC_LOGIN-4-LOGIN_FAILED: Login failed '
            '[user: admin] [Source: 192.168.1.50] [localport: 22] [Reason: Invalid login] '
            'at 00:05:10 UTC Mon Mar 1 2026')
    events = csp.parse(line.encode('utf-8'), '192.168.30.250', 1700000000000)
    check('N2 LOGIN_FAILED is parsed with the failure reason',
          len(events) == 1 and events[0]['event_type'] == 'LOGIN_FAILED' and events[0]['username'] == 'admin'
          and 'Invalid login' in events[0]['details'], events)


def test_cisco_syslog_logout():
    from collector import cisco_syslog_parser as csp
    line = ('<189>48: *Mar  1 00:10:00.789: %SEC_LOGIN-5-LOGOUT: Exec session is terminated '
            'for user admin, reason is user requests , on line vty0 ( 192.168.1.50 )')
    events = csp.parse(line.encode('utf-8'), '192.168.30.250', 1700000000000)
    check('N3 LOGOUT is parsed with username/line/source',
          len(events) == 1 and events[0]['event_type'] == 'LOGOUT' and events[0]['username'] == 'admin'
          and 'vty0' in events[0]['details'] and '192.168.1.50' in events[0]['details'], events)


def test_cisco_syslog_ignores_unrelated_messages():
    from collector import cisco_syslog_parser as csp
    line = '<189>49: *Mar  1 00:15:00.000: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down'
    events = csp.parse(line.encode('utf-8'), '192.168.30.250', 1700000000000)
    check('N4 a non-login syslog message is ignored (empty list, not an error)', events == [], events)


def test_device_access_log_merges_with_audit_log_history():
    # audit_log(InfraSight 사이트를 거친 작업)와 device_access_log(syslog
    # 기반, PuTTY 등 직접 접속)가 storage.load_device_history()의 UNION에서
    # 한 타임라인으로 올바르게 섞이는지 확인.
    dev = 'unittest_syslog_merge_dev'
    now_ms = int(time.time() * 1000)
    conn = storage.get_db()
    conn.execute("DELETE FROM devices WHERE id=?", (dev,))
    conn.execute("DELETE FROM audit_log WHERE target=?", (dev,))
    conn.execute("DELETE FROM device_access_log WHERE device_id=?", (dev,))
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at) "
                 "VALUES (?,'net','UnitTestSyslogMergeDev','ping','203.0.113.99','{}',?)", (dev, now_ms))
    conn.commit()
    conn.close()
    try:
        storage.write_audit('unittest_tester', 'REGISTER_DEVICE', target=dev, details='unittest',
                             source_ip='203.0.113.36')
        storage.record_device_access(device_id=dev, device_ip='203.0.113.99', ts=now_ms + 1000,
                                      event_type='LOGIN_SUCCESS', username='admin',
                                      details='203.0.113.50에서 접속 (포트 22)',
                                      raw_message='%SEC_LOGIN-5-LOGIN_SUCCESS: ...',
                                      source_ip='203.0.113.50')
        entries = storage.load_device_history(limit=50, actions=('REGISTER_DEVICE',), q='UnitTestSyslogMergeDev')
        srcs = {e['src'] for e in entries}
        check('N5 UNION returns both audit and syslog rows for the same device', srcs == {'audit', 'syslog'}, entries)
        check('N6 results are ordered newest-first across both sources (syslog row is newer)',
              len(entries) >= 2 and entries[0]['src'] == 'syslog', entries)
        syslog_row = next(e for e in entries if e['src'] == 'syslog')
        check('N7 syslog row resolves device_name via LEFT JOIN to devices.name',
              syslog_row['device_name'] == 'UnitTestSyslogMergeDev', syslog_row)
        check('N8 syslog row carries its own username (device-local account, not an InfraSight account)',
              syslog_row['username'] == 'admin', syslog_row)
        check('N8b syslog row exposes source_ip as its own column (사용자 요청: "메뉴에 IP라고 따로 만들어서 표시")',
              syslog_row['source_ip'] == '203.0.113.50', syslog_row)
        audit_row = next(e for e in entries if e['src'] == 'audit')
        check('N8c audit row also exposes source_ip (InfraSight 쪽 접속 IP, audit_log.source_ip 그대로 노출)',
              audit_row['source_ip'] == '203.0.113.36', audit_row)
        # 사용자 요청("접속/설정이력 ... 1/2/3/4 이런식으로 표시할 수 있게
        # 해줘")으로 추가된 offset 페이지네이션 + 전체 건수 집계.
        total = storage.count_device_history(actions=('REGISTER_DEVICE',), q='UnitTestSyslogMergeDev')
        check('N8d count_device_history() returns the total matching row count (ignores limit/offset)',
              total == 2, total)
        page1 = storage.load_device_history(limit=1, offset=0, actions=('REGISTER_DEVICE',),
                                             q='UnitTestSyslogMergeDev')
        page2 = storage.load_device_history(limit=1, offset=1, actions=('REGISTER_DEVICE',),
                                             q='UnitTestSyslogMergeDev')
        check('N8e offset=0,limit=1 returns just the newest (syslog) row',
              len(page1) == 1 and page1[0]['src'] == 'syslog', page1)
        check('N8f offset=1,limit=1 returns the next row (audit) with no overlap/gap vs page1',
              len(page2) == 1 and page2[0]['src'] == 'audit' and page2[0]['src_id'] != page1[0]['src_id'], (page1, page2))
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM devices WHERE id=?", (dev,))
        conn.execute("DELETE FROM audit_log WHERE target=?", (dev,))
        conn.execute("DELETE FROM device_access_log WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()


def test_device_access_log_unmatched_ip_falls_back_to_ip():
    # 등록되지 않은(또는 IP가 다른) 장비에서 와도 device_ip는 항상
    # 남아야 한다 -- device_name 컬럼은 COALESCE(devices.name, device_ip)라
    # 매칭 안 되면 raw IP가 그대로 "장비명" 자리에 보인다.
    ip = '203.0.113.123'
    now_ms = int(time.time() * 1000)
    conn = storage.get_db()
    conn.execute("DELETE FROM device_access_log WHERE device_ip=?", (ip,))
    conn.commit()
    conn.close()
    try:
        storage.record_device_access(device_id=None, device_ip=ip, ts=now_ms,
                                      event_type='LOGIN_FAILED', username='root',
                                      details='test', raw_message='raw')
        entries = storage.load_device_history(limit=50, actions=('REGISTER_DEVICE',), q=ip)
        check('N9 an access-log row with no matching registered device still shows up, using its raw IP as the device name',
              len(entries) == 1 and entries[0]['device_name'] == ip and entries[0]['device_id'] is None, entries)
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM device_access_log WHERE device_ip=?", (ip,))
        conn.commit()
        conn.close()


def test_junos_syslog_login_success():
    # 사용자 요청("cisco 장비 말고 다른 장비들도 접속 했을 때 접속 이력
    # 보이게 해줘")으로 추가된 collector/junos_syslog_parser.py -- Junos의
    # sshd는 OpenSSH 표준 문구 그대로라 Cisco의 %SEC_LOGIN과는 완전히
    # 다른 포맷. 이 표준 OpenSSH 문구 자체는 신뢰도가 높지만(모듈
    # docstring 참고), 실제 Junos 장비의 live syslog로는 검증하지 못했다.
    from collector import junos_syslog_parser as jsp
    line = 'mgd[12345]: sshd[54321]: Accepted password for root from 192.168.30.36 port 54321 ssh2'
    events = jsp.parse(line.encode('utf-8'), '192.168.30.253', 1700000000000)
    check('N10 Junos SSH LOGIN_SUCCESS is parsed with username/source/port',
          len(events) == 1 and events[0]['event_type'] == 'LOGIN_SUCCESS' and events[0]['username'] == 'root'
          and '192.168.30.36' in events[0]['details'] and '54321' in events[0]['details'], events)
    check('N10b Junos LOGIN_SUCCESS also exposes source_ip as its own field',
          events[0]['source_ip'] == '192.168.30.36', events)


def test_junos_syslog_login_failed():
    from collector import junos_syslog_parser as jsp
    line = 'mgd[12345]: sshd[54321]: Failed password for root from 192.168.30.36 port 54322 ssh2'
    events = jsp.parse(line.encode('utf-8'), '192.168.30.253', 1700000000000)
    check('N11 Junos SSH LOGIN_FAILED is parsed with username/source/port',
          len(events) == 1 and events[0]['event_type'] == 'LOGIN_FAILED' and events[0]['username'] == 'root'
          and '192.168.30.36' in events[0]['details'], events)


def test_junos_syslog_ignores_unrelated_messages():
    from collector import junos_syslog_parser as jsp
    line = 'mgd[12345]: UI_CMD_LINE: User root is executing "show interfaces terse"'
    events = jsp.parse(line.encode('utf-8'), '192.168.30.253', 1700000000000)
    check('N12 a non-login Junos syslog message is ignored (empty list, not an error)', events == [], events)


def test_syslog_listener_tries_multiple_vendor_parsers():
    # syslog_listener._PARSERS가 벤더별 파서를 순서대로 시도해서, 같은
    # UDP/514 포트로 들어온 서로 다른 벤더 메시지가 각자 올바르게(서로
    # 엉뚱한 파서에 걸리지 않고) 매치되는지 확인. Cisco/Comware/
    # ArubaOS-Switch 줄은 실제 등록된 장비가 보낸 진짜 원문(이 세션에서
    # syslog_listener.py의 진단 로그로 캡처), Junos 줄만 아직 live로
    # 검증 못 한 합성 샘플.
    from collector import syslog_listener as sl
    samples = {
        'cisco': '%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 1.2.3.4] [localport: 23] at 00:00:00 UTC Mon Mar 1 2026',
        'junos': 'sshd[1]: Accepted password for root from 5.6.7.8 port 1234 ssh2',
        'comware': '<188>Apr 28 02:35:23 2000 Main_Switch_1 %%10SHELL/4/LOGINAUTHFAIL(t):   Trap 1.3.6.1.4.1.25506.2.2.1.1.3.0.3: failed to login from VTY, reason is 3',
        'arubaswitch': '<14>Jan  2 14:36:04 192.168.30.252 00179 mgr:  SME TELNET from 192.168.30.36 - MANAGER Mode',
        'nxos': '<190>2026 Dec 24 10:00:00 N9K %AUTHPRIV-6-SYSTEM_MSG: pam_aaa:Authentication success for user admin from 10.0.0.5 - login[4321]',
        'nxos_cfg': '<189>2026 Dec 24 10:01:00 N9K %VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by admin on 10.0.0.5@pts/0',
    }
    found = {name: [] for name in samples}
    for name, line in samples.items():
        for parser_module in sl._PARSERS:
            found[name].extend(parser_module.parse(line.encode('utf-8'), '0.0.0.0', 1700000000000))
    check('N13 every vendor sample is matched by exactly one parser, none crossed into another vendor\'s parser',
          all(len(v) == 1 for v in found.values()), found)


def test_nxos_syslog():
    # Nexus(NX-OS) 형식 -- 문서 기준 합성 샘플(현장 원문 검증 전, nxos_syslog_parser.py 참고)
    from collector import nxos_syslog_parser as nxp

    def p(line):
        return nxp.parse(line.encode('utf-8'), '10.0.0.1', 1700000000000)
    ok_t = p('<190>2026 Dec 24 10:00:00 N9K %AUTHPRIV-6-SYSTEM_MSG: pam_aaa:Authentication success for user admin from 10.0.0.5 - login[4321]')
    ok_s = p('<190>N9K: 2026 Dec 24 10:00:00 KST: %AUTHPRIV-6-SYSTEM_MSG: pam_aaa:Authentication success for user netops from 10.0.0.6 - dcos_sshd[99]')
    bad = p('<187>2026 Dec 24 10:00:02 N9K %AUTHPRIV-3-SYSTEM_MSG: pam_aaa:Authentication failed for user root from 10.0.0.7 - login[4322]')
    out = p('<190>2026 Dec 24 10:09:00 N9K %AUTHPRIV-6-SYSTEM_MSG: pam_unix(dcos_sshd:session): session closed for user netops - dcos_sshd[99]')
    cfg = p('<189>2026 Dec 24 10:01:00 N9K %VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by admin on 10.0.0.5@pts/0')
    con = p('<189>2026 Dec 24 10:02:00 N9K %VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from console by admin on console0')
    other = p('<189>2026 Dec 24 10:03:00 N9K %ETHPORT-5-IF_UP: Interface Ethernet1/13 is up in mode access')
    check('NX1 Nexus Telnet/SSH 로그인 성공: 사용자·접속 IP·방식',
          ok_t and ok_t[0]['event_type'] == 'LOGIN_SUCCESS' and ok_t[0]['username'] == 'admin'
          and ok_t[0]['source_ip'] == '10.0.0.5' and 'Telnet' in ok_t[0]['details']
          and ok_s and ok_s[0]['username'] == 'netops' and 'SSH' in ok_s[0]['details'], (ok_t, ok_s))
    check('NX2 Nexus 로그인 실패/로그아웃',
          bad and bad[0]['event_type'] == 'LOGIN_FAILED' and bad[0]['source_ip'] == '10.0.0.7'
          and out and out[0]['event_type'] == 'LOGOUT' and out[0]['username'] == 'netops', (bad, out))
    check('NX3 Nexus 설정 변경: 사용자·IP·라인, 콘솔은 IP 없음, 관계없는 메시지는 무시',
          cfg and cfg[0]['event_type'] == 'CONFIG_CHANGED' and cfg[0]['username'] == 'admin'
          and cfg[0]['source_ip'] == '10.0.0.5' and 'pts/0' in cfg[0]['details']
          and con and con[0]['source_ip'] is None and other == [], (cfg, con, other))


def test_cisco_syslog_config_changed_with_username():
    # 실측(2026-11-07, 실제 등록된 Cisco 장비 192.168.30.250): login local
    # 전환 후 캡처된 실제 원문 그대로.
    from collector import cisco_syslog_parser as csp
    line = '<189>44: *Mar  2 14:25:25: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.168.30.36)'
    events = csp.parse(line.encode('utf-8'), '192.168.30.250', 1700000000000)
    check('N14 CONFIG_CHANGED with a username ("by X on LINE") captures both',
          len(events) == 1 and events[0]['event_type'] == 'CONFIG_CHANGED' and events[0]['username'] == 'admin'
          and 'vty0' in events[0]['details'] and '192.168.30.36' in events[0]['details'], events)


def test_cisco_syslog_config_changed_without_username():
    # 실측: login local 전환 "전"(사용자 계정이 없던 시절)에 캡처된 실제
    # 원문 -- "by X"만 있고 "on 라인"이 없는 변형. 이때 X는 사용자명이
    # 아니라 라인 자체다(모듈 docstring 참고).
    from collector import cisco_syslog_parser as csp
    line = '<189>40: *Mar  2 14:18:25: %SYS-5-CONFIG_I: Configured from console by vty0 (192.168.30.36)'
    events = csp.parse(line.encode('utf-8'), '192.168.30.250', 1700000000000)
    check('N15 CONFIG_CHANGED without a username ("by LINE" only) does not fabricate a username',
          len(events) == 1 and events[0]['event_type'] == 'CONFIG_CHANGED' and events[0]['username'] is None
          and 'vty0' in events[0]['details'], events)


def test_cisco_syslog_config_logged_command():
    # 실측(2026-11-08, 실제 등록된 Cisco 장비 192.168.30.250): 사용자가
    # "설정한 내용이 이력에서 보이질 않아"라고 보고해서 archive log
    # config 기능을 켜게 한 뒤 캡처된 실제 원문 그대로("User:admin  logged
    # command:..."처럼 User: 뒤에 공백이 두 칸, 명령어 뒤에도 trailing
    # space -- 전부 실측 그대로이고 strip()으로 처리).
    from collector import cisco_syslog_parser as csp
    line = ('<189>66: *Mar  3 01:42:41: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged '
            'command:interface range GigabitEthernet1/0/1 - 10 ')
    events = csp.parse(line.encode('utf-8'), '192.168.30.250', 1700000000000)
    check('N22 Cisco CONFIG_CHANGED via archive-log-config captures the actual typed command',
          len(events) == 1 and events[0]['event_type'] == 'CONFIG_CHANGED' and events[0]['username'] == 'admin'
          and events[0]['details'] == 'interface range GigabitEthernet1/0/1 - 10', events)
    check('N22b this trap carries no source IP at all -- source_ip must not be fabricated',
          events[0].get('source_ip') is None, events)


def test_infer_session_source_ip():
    # 사용자 보고("접속/이력 ... cisco 접속해서 설정 변경했는데 IP가
    # 보이질 않는게 잇어"): CFGLOG_LOGGEDCMD 트랩 자체엔 IP가 없어서
    # (N22b) 상세에 IP가 안 보였다. 그 설정 변경을 가능하게 한 세션을 연
    # LOGIN_SUCCESS의 source_ip를 storage.infer_session_source_ip()로
    # 재사용하는지 확인.
    dev = 'unittest_infer_sip_dev'
    now_ms = int(time.time() * 1000)
    conn = storage.get_db()
    conn.execute("DELETE FROM device_access_log WHERE device_id=?", (dev,))
    conn.commit()
    conn.close()
    try:
        storage.record_device_access(device_id=dev, device_ip='203.0.113.200', ts=now_ms,
                                      event_type='LOGIN_SUCCESS', username='admin',
                                      details='203.0.113.77에서 접속', raw_message='login',
                                      source_ip='203.0.113.77')
        result = storage.infer_session_source_ip(dev, 'admin', now_ms + 5000)
        check('N22c infer_session_source_ip reuses the session-opening LOGIN_SUCCESS source_ip',
              result == '203.0.113.77', result)
        check('N22d infer_session_source_ip does not match a different username (no cross-session leak)',
              storage.infer_session_source_ip(dev, 'someone_else', now_ms + 5000) is None, None)
        storage.record_device_access(device_id=dev, device_ip='203.0.113.200', ts=now_ms + 2000,
                                      event_type='LOGOUT', username='admin',
                                      details='203.0.113.77에서 로그아웃', raw_message='logout')
        check('N22e after a LOGOUT, the session is considered closed -- no longer inferred',
              storage.infer_session_source_ip(dev, 'admin', now_ms + 5000) is None, None)
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM device_access_log WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()


def test_comware_syslog_login_failed():
    # 실측(2026-11-07, 실제 등록된 HPE 5500 192.168.30.251)에서 캡처된
    # 실제 원문 그대로.
    from collector import comware_syslog_parser as hsp
    line = ('<188>Apr 28 02:35:23 2000 Main_Switch_1 %%10SHELL/4/LOGINAUTHFAIL(t):   '
            'Trap 1.3.6.1.4.1.25506.2.2.1.1.3.0.3: failed to login from VTY, reason is 3')
    events = hsp.parse(line.encode('utf-8'), '192.168.30.251', 1700000000000)
    check('N16 Comware LOGIN_FAILED is parsed (no username/source in this trap -- confirmed absent in the real message)',
          len(events) == 1 and events[0]['event_type'] == 'LOGIN_FAILED' and events[0]['username'] is None
          and 'VTY' in events[0]['details'] and '3' in events[0]['details'], events)
    check('N16b this trap carries no source IP at all -- source_ip must not be fabricated',
          events[0].get('source_ip') is None, events)


def test_comware_syslog_logout():
    from collector import comware_syslog_parser as hsp
    line = ('<188>Apr 28 02:35:23 2000 Main_Switch_1 %%10SHELL/4/LOGOUT(t):   '
            'Trap 1.3.6.1.4.1.25506.2.2.1.1.3.0.2: logout from VTY')
    events = hsp.parse(line.encode('utf-8'), '192.168.30.251', 1700000000000)
    check('N17 Comware LOGOUT is parsed', len(events) == 1 and events[0]['event_type'] == 'LOGOUT', events)


def test_comware_syslog_config_changed():
    from collector import comware_syslog_parser as hsp
    line = ('<190>Apr 28 02:35:14 2000 Main_Switch_1 %%10SHELL/6/SHELL_CMD(l): '
            '-Task=vt0-IPAddr=192.168.30.36-User=admin; Command is info-center loghost 192.168.30.36')
    events = hsp.parse(line.encode('utf-8'), '192.168.30.251', 1700000000000)
    check('N18 Comware CONFIG_CHANGED captures user/source IP/command from the real trap format',
          len(events) == 1 and events[0]['event_type'] == 'CONFIG_CHANGED' and events[0]['username'] == 'admin'
          and '192.168.30.36' in events[0]['details'] and 'info-center loghost' in events[0]['details'], events)
    check('N18b Comware CONFIG_CHANGED also exposes source_ip as its own field',
          events[0]['source_ip'] == '192.168.30.36', events)


def test_comware_syslog_login_success():
    # 실측(2026-11-08, 실제 등록된 HPE 5500 192.168.30.251)에서 캡처된
    # 실제 원문 그대로. 같은 성공 이벤트에 /4/LOGIN(사용자명만)과 /5/
    # SHELL_LOGIN(사용자명+IP) 두 트랩이 같이 오는데, 정보가 더 많은 /5/
    # 쪽만 매치해서 한 번만 기록해야 한다(comware_syslog_parser.py 참고).
    from collector import comware_syslog_parser as hsp
    line = ('<189>Apr 28 12:35:54 2000 Main_Switch_1 %%10SHELL/5/SHELL_LOGIN(l): '
            'admin logged in from 192.168.30.36.')
    events = hsp.parse(line.encode('utf-8'), '192.168.30.251', 1700000000000)
    check('N20 Comware LOGIN_SUCCESS captures username and source IP from the real trap format',
          len(events) == 1 and events[0]['event_type'] == 'LOGIN_SUCCESS' and events[0]['username'] == 'admin'
          and events[0]['details'] == '192.168.30.36에서 접속', events)
    check('N20c Comware LOGIN_SUCCESS also exposes source_ip as its own field',
          events[0]['source_ip'] == '192.168.30.36', events)
    # 같은 이벤트의 짝인 /4/LOGIN(사용자명만, IP 없음) 쪽은 중복 기록을
    # 막기 위해 의도적으로 매치시키지 않는다.
    line2 = ('<188>Apr 28 12:35:54 2000 Main_Switch_1 %%10SHELL/4/LOGIN(t):   '
             'Trap 1.3.6.1.4.1.25506.2.2.1.1.3.0.1:admin login from VTY')
    events2 = hsp.parse(line2.encode('utf-8'), '192.168.30.251', 1700000000000)
    check('N20b the paired /4/LOGIN username-only variant is intentionally left unmatched (no duplicate event)',
          events2 == [], events2)


def test_comware_syslog_logout_with_username():
    # 실측(2026-11-08): 정상 로그아웃 시 /5/SHELL_LOGOUT에 사용자명+IP가
    # 둘 다 담겨 온다(실패 로그인 뒤 자동 끊김으로 오는 사용자명 없는
    # 기존 /4/LOGOUT 변형과는 별개 -- test_comware_syslog_logout()이 그걸
    # 이미 검증함).
    from collector import comware_syslog_parser as hsp
    line = ('<189>Apr 28 12:36:20 2000 Main_Switch_1 %%10SHELL/5/SHELL_LOGOUT(l): '
            'admin logged out from 192.168.30.36.')
    events = hsp.parse(line.encode('utf-8'), '192.168.30.251', 1700000000000)
    check('N21 Comware LOGOUT with username/source IP (SHELL_LOGOUT variant) is parsed',
          len(events) == 1 and events[0]['event_type'] == 'LOGOUT' and events[0]['username'] == 'admin'
          and events[0]['details'] == '192.168.30.36에서 로그아웃', events)
    check('N21b Comware LOGOUT(rich) also exposes source_ip as its own field',
          events[0]['source_ip'] == '192.168.30.36', events)


def test_arubaswitch_syslog_login_success():
    # 실측(2026-11-07, 실제 등록된 Arbua/ArubaOS-Switch 192.168.30.252)에서
    # 캡처된 실제 원문 그대로.
    from collector import arubaswitch_syslog_parser as asp
    line = '<14>Jan  2 14:36:04 192.168.30.252 00179 mgr:  SME TELNET from 192.168.30.36 - MANAGER Mode'
    events = asp.parse(line.encode('utf-8'), '192.168.30.252', 1700000000000)
    check('N19 ArubaOS-Switch LOGIN_SUCCESS is parsed (no username -- shared manager password, confirmed absent in the real message)',
          len(events) == 1 and events[0]['event_type'] == 'LOGIN_SUCCESS' and events[0]['username'] is None
          and 'TELNET' in events[0]['details'] and 'MANAGER' in events[0]['details'], events)
    check('N19b ArubaOS-Switch LOGIN_SUCCESS also exposes source_ip as its own field (even though username is None)',
          events[0]['source_ip'] == '192.168.30.36', events)


# ======================================================================
# Q. DB 동시접근/디스크실패/백업/SLA 신뢰성 (운영 DB 검토 7개)
# 안전 규칙: 이 섹션의 테스트는 절대 운영 DB(storage.DB_PATH가 가리키는
# 실제 파일)를 건드리지 않는다 -- 복사본을 만들어 storage.DB_PATH를
# 임시로 그 복사본으로 바꿔 돌리고, 끝나면 반드시 원래 경로로 복원한다.
# ======================================================================

def test_db_concurrent_writes_no_lock_errors():
    # 점검(2026-10-17, "DB 동시 접근과 트랜잭션 경합을 점검한다"): WAL
    # 모드 + 15초 busy timeout(storage.get_db())이 실제로 동시 쓰기
    # 경합을 버텨내는지, 운영 DB의 복사본에 대해 직접 부하를 걸어 확인.
    # 운영 DB는 절대 안 건드림(복사본만 사용).
    test_dir = tempfile.mkdtemp(prefix='infrasight_unittest_dbcopy_')
    test_db = os.path.join(test_dir, 'test.db')
    shutil.copy(storage.DB_PATH, test_db)
    orig_path = storage.DB_PATH
    storage.DB_PATH = test_db
    try:
        storage.init_db()  # WAL 모드가 이 복사본 파일에도 적용되도록
        errors = []

        def writer(i):
            try:
                storage.add_incident('info', f'ConcurrencyTest{i}', 'TEST', 'concurrent write test', _no_alert=True)
            except Exception as e:
                errors.append(e)

        with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
            list(ex.map(writer, range(80)))
        check('Q1 80 concurrent add_incident calls against WAL-mode DB produce zero "database is locked" errors',
              len(errors) == 0, errors[:3])
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_metrics_aggregation_idempotent_on_rerun():
    # 점검(2026-10-17, "메트릭 집계 작업의 재실행 및 중복 집계 방지를
    # 확인한다"): storage.run_metrics_retention()이 같은 raw 데이터에
    # 대해 여러 번 돌아도 5분/1시간 집계 값이 바뀌지 않는지(평균을 또
    # 더해서 2배가 되는 식의 중복이 없는지) 확인. 운영 DB 복사본 사용.
    test_dir = tempfile.mkdtemp(prefix='infrasight_unittest_dbcopy_')
    test_db = os.path.join(test_dir, 'test.db')
    shutil.copy(storage.DB_PATH, test_db)
    orig_path = storage.DB_PATH
    storage.DB_PATH = test_db
    try:
        storage.init_db()
        dev = 'unittest_agg_dev'
        conn = storage.get_db()
        conn.execute("DELETE FROM metrics_raw WHERE device_id=?", (dev,))
        conn.execute("DELETE FROM metrics_5m WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()
        bucket_start = (int(time.time() * 1000) // storage.FIVE_MIN_MS) * storage.FIVE_MIN_MS
        storage.record_metrics([(dev, 'cpu', bucket_start + 1000, 10.0), (dev, 'cpu', bucket_start + 2000, 20.0)])

        storage.run_metrics_retention()
        conn = storage.get_db()
        row1 = dict(conn.execute("SELECT avg_value, sample_count FROM metrics_5m WHERE device_id=? AND metric='cpu'", (dev,)).fetchone())
        conn.close()

        storage.run_metrics_retention()  # 재실행
        storage.run_metrics_retention()  # 한 번 더
        conn = storage.get_db()
        row2 = dict(conn.execute("SELECT avg_value, sample_count FROM metrics_5m WHERE device_id=? AND metric='cpu'", (dev,)).fetchone())
        conn.close()

        check('Q2 re-running aggregation 3x does not change avg_value (no double-counting)',
              row1['avg_value'] == row2['avg_value'] == 15.0, (row1, row2))
        check('Q3 re-running aggregation 3x does not inflate sample_count', row2['sample_count'] == 2, row2)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_scheduler_job_survives_disk_full_write_failure():
    # 점검(2026-10-17, "디스크 용량 부족과 DB 쓰기 실패 시 동작을
    # 확인한다"): 샘플러 자체가 디스크풀급 에러로 실패하고, 그 에러를
    # 기록하려는 bookkeeping(update_failure_state/add_incident)까지
    # 똑같이 실패하는 최악의 경우에도 scheduler._run_job이 예외를 밖으로
    # 던지지 않고(스케줄러 자체가 안 죽음) health에 기록되는지 확인.
    from collector import scheduler, health, ping_collector
    dev = 'unittest_diskfull_dev'
    conn = storage.get_db()
    conn.execute("DELETE FROM devices WHERE id=?", (dev,))
    now_ms = int(time.time() * 1000)
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at,monitoring_enabled) "
                 "VALUES (?,'server','DiskFullDev','ping','127.0.0.70','{}',?,1)", (dev, now_ms))
    conn.commit()
    conn.close()

    orig_sample_ping = ping_collector.sample_ping
    orig_update_failure_state = storage.update_failure_state

    def fake_sample_ping(entity, device_row):
        raise sqlite3.OperationalError('database or disk image is full')

    def fake_update_failure_state(*a, **kw):
        raise sqlite3.OperationalError('database or disk image is full')

    ping_collector.sample_ping = fake_sample_ping
    storage.update_failure_state = fake_update_failure_state
    try:
        raised = False
        try:
            scheduler._run_job(dev)
        except Exception:
            raised = True
        check('Q4 scheduler job does not propagate an exception even when the error AND its own bookkeeping both fail',
              not raised, raised)
        health_now = health.get_health()
        check('Q5 the failure is still visible via health.get_health() (file+in-memory log survives even if DB writes fail)',
              health_now.get('collectorLastError') is not None and 'disk image is full' in health_now['collectorLastError']['message'],
              health_now.get('collectorLastError'))
    finally:
        ping_collector.sample_ping = orig_sample_ping
        storage.update_failure_state = orig_update_failure_state
        conn = storage.get_db()
        conn.execute("DELETE FROM devices WHERE id=?", (dev,))
        conn.commit()
        conn.close()


def test_backup_integrity_check_rejects_corrupt_file():
    # 점검(2026-10-17, "백업 파일의 무결성 확인... 검증한다"): 손상된
    # .db 파일을 "백업"으로 복원 시도하면 거부되는지(라이브 DB를 건드리기
    # 전에) 확인. 운영 DB는 안 건드림 -- 가짜 손상 파일만 사용.
    test_dir = tempfile.mkdtemp(prefix='infrasight_unittest_backup_')
    try:
        corrupt_path = os.path.join(test_dir, 'infrasight_corrupt.db')
        with open(corrupt_path, 'wb') as f:
            f.write(b'not a real sqlite database file' * 100)
        raised = False
        try:
            storage.restore_database(test_dir, 'infrasight_corrupt.db')
        except Exception:
            raised = True
        check('Q6 restoring a corrupt file is rejected before ever touching the live DB', raised, raised)
    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


def test_backup_failure_triggers_incident_and_health_log():
    # 점검(2026-10-17, "백업 실패 여부를 감지하고 알림을 제공한다"):
    # collector/scheduler.py의 _run_backup_job이 백업 실패를 health
    # 로그 + incident(알림 경로)로 둘 다 남기는지 확인.
    from collector import scheduler, health
    orig_backup = storage.backup_database

    def fake_backup_database(*a, **kw):
        raise OSError('disk full (simulated)')

    storage.backup_database = fake_backup_database
    conn = storage.get_db()
    conn.execute("DELETE FROM incidents WHERE source='InfraSight' AND message LIKE 'DB 백업 실패%'")
    conn.commit()
    conn.close()
    try:
        scheduler._run_backup_job()
        health_now = health.get_health()
        # 2026-10-17 health.py 서브시스템 분리 이후: 백업은 'scheduler'
        # 서브시스템이라 schedulerLastError에 남는다(collectorLastError가
        # 아님 -- 그쪽은 장비별 polling 전용).
        check('Q7 backup failure is logged via health.get_health() (scheduler subsystem)',
              health_now.get('schedulerLastError') is not None and 'disk full' in health_now['schedulerLastError']['message'],
              health_now.get('schedulerLastError'))
        conn = storage.get_db()
        row = conn.execute("SELECT * FROM incidents WHERE source='InfraSight' AND message LIKE 'DB 백업 실패%' ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        check('Q8 backup failure also creates an incident (goes through the normal alert-dispatch path)',
              row is not None and row['status'] == 'open', dict(row) if row else None)
    finally:
        storage.backup_database = orig_backup
        conn = storage.get_db()
        conn.execute("DELETE FROM incidents WHERE source='InfraSight' AND message LIKE 'DB 백업 실패%'")
        conn.commit()
        conn.close()


def test_restore_verifies_separate_copy_before_touching_live_db():
    # 점검+버그 수정(2026-10-17, "백업 파일의 무결성 확인 및 별도 경로
    # 복원 절차를 검증한다"): restore_database가 운영 DB_PATH에 바로
    # 쓰기 전에 별도의 임시 경로로 먼저 복원해보고 그 결과까지
    # integrity_check하는지 확인. 이 테스트는 storage.DB_PATH를 테스트
    # 복사본으로 바꿔서 실행 -- "운영 DB"라는 게 이 테스트 안에서는 그
    # 복사본이므로, 실제 운영 파일은 여전히 안 건드림.
    test_dir = tempfile.mkdtemp(prefix='infrasight_unittest_restore_')
    test_db = os.path.join(test_dir, 'live.db')
    backup_dir = os.path.join(test_dir, 'backups')
    os.makedirs(backup_dir, exist_ok=True)
    shutil.copy(storage.DB_PATH, test_db)
    orig_path = storage.DB_PATH
    storage.DB_PATH = test_db
    try:
        storage.init_db()
        backup_path = storage.backup_database(backup_dir)
        backup_filename = os.path.basename(backup_path)

        safety_backup_path, warning = storage.restore_database(backup_dir, backup_filename)
        check('Q9 restore_database succeeds for a genuinely valid backup', os.path.isfile(test_db), test_db)
        check('Q10 restore_database still produces its pre-restore safety backup', os.path.isfile(safety_backup_path), safety_backup_path)
        tmp_leftover = test_db + '.restore_verify.tmp'
        check('Q11 the temporary separate-path verification copy is cleaned up afterward (not left behind)',
              not os.path.exists(tmp_leftover), tmp_leftover)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_sla_insufficient_data_distinguished_from_healthy():
    # 버그 수정(2026-10-17, "SLA 집계에서 데이터 누락과 정상 상태를
    # 구분한다"): 측정 시간이 전혀 없는 기간(전부 유지보수로 빠짐)이
    # "정상 100%"와 다르게 insufficientData=True로 구분되는지, 그리고
    # 실제로 측정된 시간이 있고 장애가 없는 기간은 insufficientData가
    # False인 진짜 100%로 나오는지 확인.
    dev = 'unittest_sla_gap_dev'
    conn = storage.get_db()
    conn.execute("DELETE FROM devices WHERE id=?", (dev,))
    conn.execute("DELETE FROM maintenance_log WHERE device_id=?", (dev,))
    conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
    now_ms = int(time.time() * 1000)
    period_start = now_ms - 2 * 3600 * 1000
    period_end = now_ms
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at) "
                 "VALUES (?,'server','SlaGapDev','ping','127.0.0.71','{}',?)", (dev, now_ms))
    conn.execute("INSERT INTO maintenance_log(device_id,started_at,ended_at,started_by,reason) VALUES (?,?,?,?,?)",
                 (dev, period_start, period_end, 'tester', 'unittest full-period maintenance'))
    conn.commit()
    conn.close()
    try:
        device_row = storage.load_device(dev)
        report = sla.device_uptime_report(device_row, period_start, period_end)
        check('Q12 a period that is entirely maintenance (zero measured time) is flagged insufficientData=True',
              report['insufficientData'] is True, report)
        check('Q13 insufficientData periods still report uptimePct=100.0 for backward compatibility (consumers must check the flag)',
              report['uptimePct'] == 100.0, report)

        conn = storage.get_db()
        conn.execute("DELETE FROM maintenance_log WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()
        report2 = sla.device_uptime_report(device_row, period_start, period_end)
        check('Q14 a period with real measured time and no incidents is a genuine 100% (insufficientData=False)',
              report2['insufficientData'] is False and report2['uptimePct'] == 100.0, report2)
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM devices WHERE id=?", (dev,))
        conn.execute("DELETE FROM maintenance_log WHERE device_id=?", (dev,))
        conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
        conn.commit()
        conn.close()


# ======================================================================
# R. 보안 심화 검토 (API 역할검증/공개API/비밀정보/토큰/감사로그/인증서/업로드)
# ======================================================================

def _make_test_cert(path, days_valid, ip_sans=None, dns_sans=('localhost',)):
    """합성 인증서 생성(cryptography 라이브러리로 직접) -- 실제 만료를
    며칠 앞둔 인증서를 기다릴 방법이 없으므로 합성 데이터로만 검증."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'unittest')])
    now = datetime.datetime.now(datetime.timezone.utc)
    san_entries = [x509.DNSName(d) for d in dns_sans]
    if ip_sans:
        import ipaddress
        san_entries += [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_sans]
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=days_valid))
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .sign(key, hashes.SHA256()))
    with open(path, 'wb') as f:
        f.write(cert.public_bytes(encoding=serialization.Encoding.PEM))


def test_cert_check_detects_expiry_and_ip_mismatch():
    from collector import cert_check
    test_dir = tempfile.mkdtemp(prefix='infrasight_unittest_cert_')
    orig_path = cert_check._CERT_PATH
    orig_add_incident = storage.add_incident
    incidents = []
    storage.add_incident = lambda severity, source, category, message, **kw: incidents.append((severity, message))
    try:
        # 1) 거의 다 됨(5일 남음, CRIT 기준 7일 이하) + 현재 LAN IP도 SAN에 포함
        cert_check._CERT_PATH = os.path.join(test_dir, 'soon.crt')
        _make_test_cert(cert_check._CERT_PATH, days_valid=5, ip_sans=[storage.get_lan_ip()])
        incidents.clear()
        cert_check.check_certificate()
        check('R1 certificate expiring in 5 days raises a crit incident',
              any(sev == 'crit' and '만료' in msg for sev, msg in incidents), incidents)

        # 2) 한참 남음(400일) + 현재 LAN IP 없음(IP 불일치) -> warn만
        cert_check._CERT_PATH = os.path.join(test_dir, 'far.crt')
        _make_test_cert(cert_check._CERT_PATH, days_valid=400, ip_sans=['10.99.99.99'])
        incidents.clear()
        cert_check.check_certificate()
        check('R2 far-future expiry raises no expiry incident', not any('만료' in msg for _, msg in incidents), incidents)
        check('R3 LAN IP not in cert SAN raises a warn incident about IP mismatch',
              any(sev == 'warn' and 'LAN IP' in msg for sev, msg in incidents), incidents)

        # 3) 인증서 파일 자체가 없음 -> crit
        cert_check._CERT_PATH = os.path.join(test_dir, 'missing.crt')
        incidents.clear()
        cert_check.check_certificate()
        check('R4 missing certificate file raises a crit incident',
              any(sev == 'crit' and '없습니다' in msg for sev, msg in incidents), incidents)
    finally:
        cert_check._CERT_PATH = orig_path
        storage.add_incident = orig_add_incident
        shutil.rmtree(test_dir, ignore_errors=True)


def test_sanitize_excel_cell_blocks_formula_injection():
    check('R5 leading = gets a protective leading quote', validation.sanitize_excel_cell('=cmd|calc') == "'=cmd|calc")
    check('R6 leading + gets a protective leading quote', validation.sanitize_excel_cell('+1+1') == "'+1+1")
    check('R7 leading - gets a protective leading quote', validation.sanitize_excel_cell('-2+3') == "'-2+3")
    check('R8 leading @ gets a protective leading quote', validation.sanitize_excel_cell('@SUM(1)') == "'@SUM(1)")
    check('R9 a normal string passes through unchanged', validation.sanitize_excel_cell('정상 장비명') == '정상 장비명')
    check('R10 non-string values pass through unchanged (numbers/None)', validation.sanitize_excel_cell(161) == 161 and validation.sanitize_excel_cell(None) is None)


def test_escape_pdf_text_blocks_markup_injection():
    check('R11 ampersand escaped', validation.escape_pdf_text('A&B') == 'A&amp;B')
    check('R12 angle brackets escaped', validation.escape_pdf_text('<b>x</b>') == '&lt;b&gt;x&lt;/b&gt;')
    check('R13 plain text unchanged', validation.escape_pdf_text('정상 메시지') == '정상 메시지')


def test_agent_report_rejects_stale_replayed_requests():
    # 버그 수정(2026-10-17, "에이전트 토큰의... 재전송 방지 여부"): 가로챈
    # 토큰+페이로드를 나중에 그대로 다시 보내는 재전송 공격을, 요청에 실린
    # ts(생성 시각)가 서버 시계 대비 너무 오래됐으면 거부하는 식으로 막는지
    # 확인. Flask 테스트 클라이언트로 실제 라우트를 그대로 호출(서버 프로세스
    # 안 띄움). 구버전 에이전트(ts 필드 자체가 없음)와의 하위 호환도 같이 확인.
    dev = 'unittest_agent_replay_dev'
    token = 'unittest_replay_token_abc123'
    conn = storage.get_db()
    conn.execute("DELETE FROM devices WHERE id=?", (dev,))
    now_ms = int(time.time() * 1000)
    conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at,token_hash,monitoring_enabled) "
                 "VALUES (?,'server','ReplayTestDev','agent','','{}',?,?,1)", (dev, now_ms, storage.hash_token(token)))
    conn.commit()
    conn.close()
    client = server.app.test_client()
    try:
        fresh = client.post('/api/agent/report', json={'token': token, 'cpu': 1, 'mem': 1, 'disk': 1, 'ts': int(time.time() * 1000)})
        check('R15 a report with a fresh (current) ts is accepted', fresh.status_code == 200, (fresh.status_code, fresh.get_json()))

        stale_ts = int(time.time() * 1000) - 10 * 60 * 1000  # 10분 전 -- 5분 허용치 초과
        stale = client.post('/api/agent/report', json={'token': token, 'cpu': 1, 'mem': 1, 'disk': 1, 'ts': stale_ts})
        check('R16 a report with a 10-minute-old ts (replay-shaped) is rejected with 400',
              stale.status_code == 400 and stale.get_json().get('error') == 'stale_report', (stale.status_code, stale.get_json()))

        no_ts = client.post('/api/agent/report', json={'token': token, 'cpu': 1, 'mem': 1, 'disk': 1})
        check('R17 a report with no ts field at all (old pre-1.3.1 agent) is still accepted -- backward compatible',
              no_ts.status_code == 200, (no_ts.status_code, no_ts.get_json()))
    finally:
        conn = storage.get_db()
        conn.execute("DELETE FROM devices WHERE id=?", (dev,))
        conn.commit()
        conn.close()


def test_network_export_sanitizes_community_against_formula_injection():
    # 실제 내보내기 경로(network_bulk_import.build_export_xlsx)가 community
    # 필드(is_safe_name의 보호를 안 받는 유일한 자유 텍스트)까지 실제로
    # 안전하게 처리하는지 엑셀 파일을 직접 만들어서 확인.
    import io
    import openpyxl
    data, _ = network_bulk_import.build_export_xlsx([
        {'name': 'TestSwitch', 'ip': '10.0.0.1', 'type': '', 'group': '', 'mode': 'snmp',
         'community': '=1+1', 'snmpPort': 161, 'snmpVersion': 'v2c'},
    ])
    wb = openpyxl.load_workbook(io.BytesIO(data))
    ws = wb.worksheets[0]
    community_cell = ws.cell(row=2, column=6).value
    check('R14 a malicious community string is neutralized in the exported xlsx (not a live formula)',
          community_cell == "'=1+1", community_cell)


# ======================================================================
# S. 운영 신뢰성 2차 (health.py 서브시스템 분리, 디스크 확인)
# ======================================================================

def test_health_subsystems_do_not_cross_contaminate():
    # 버그 수정(2026-10-17, "Flask, 스케줄러, 수집기, 알림 엔진, DB, Caddy,
    # 디스크 상태를 구분한다"): 이전엔 record_tick_success()/error()가
    # 서브시스템 구분 없이 전역 슬롯 하나만 썼다 -- 그래서 'scheduler'가
    # 실패해도 'collector'가 바로 뒤이어 성공을 기록하면 둘 다 섞여서
    # "성공"으로 보였다. 이제 서로 완전히 독립적인지 확인.
    from collector import health
    orig = health._subsystems
    health._subsystems = {}
    try:
        health.record_tick_success('collector')
        health.record_tick_error('scheduler', 'scheduler boom')
        h = health.get_health()
        check('S1 collector success is not masked by a scheduler failure', h['collector'] == 'up', h)
        check('S2 scheduler failure is visible independently', h['scheduler'] == 'down' and 'boom' in h['schedulerLastError']['message'], h)
        check('S3 alerts subsystem (never ticked in this test) correctly shows down, not a stale "up"', h['alerts'] == 'down', h)

        health.record_tick_success('alerts')
        h2 = health.get_health()
        check('S4 alerts success does not retroactively fix the still-broken scheduler', h2['scheduler'] == 'down', h2)
        check('S5 alerts now shows up independently of the others', h2['alerts'] == 'up', h2)
    finally:
        health._subsystems = orig


def test_health_record_tick_error_backward_compatible_single_arg():
    # 기존 호출부(과거 코드, 혹시 남아있다면)가 record_tick_error(message)
    # 하나만 넘겨도 여전히 동작하는지(= 'collector'로 간주) 확인.
    from collector import health
    orig = health._subsystems
    health._subsystems = {}
    try:
        health.record_tick_error('legacy single-arg message')
        h = health.get_health()
        check('S6 single-arg record_tick_error() is treated as the collector subsystem (backward compatible)',
              h['collector'] == 'down' and 'legacy single-arg message' in h['collectorLastError']['message'], h)
    finally:
        health._subsystems = orig


def test_health_disk_check_reports_real_free_space():
    from collector import health
    status, free_gb = health._check_disk()
    check('S7 disk check returns a real, positive free-space figure for this machine',
          status in ('ok', 'warn', 'crit') and free_gb is not None and free_gb > 0, (status, free_gb))
    h = health.get_health()
    check('S8 disk status is surfaced through get_health()', h.get('disk') in ('ok', 'warn', 'crit'), h.get('disk'))


def test_escalation_and_alert_retry_ticks_report_to_alerts_subsystem():
    # 버그 수정(2026-10-17): escalation.tick/alert_retry.tick이 이전엔
    # APScheduler 작업으로 직접 등록돼서 health에 전혀 안 보고했다 --
    # 그 안에서 예외가 나도 "알림 엔진" 상태가 전혀 안 드러났음. 새
    # 래퍼(_run_escalation_tick/_run_alert_retry_tick)가 실제로
    # 'alerts' 서브시스템에 보고하는지 확인.
    from collector import scheduler, health, escalation, alert_retry
    orig_subsystems = health._subsystems
    health._subsystems = {}
    orig_esc_tick = escalation.tick
    orig_retry_tick = alert_retry.tick
    try:
        escalation.tick = lambda: None
        scheduler._run_escalation_tick()
        h = health.get_health()
        check('S9 _run_escalation_tick reports success to the alerts subsystem', h['alerts'] == 'up', h)

        health._subsystems = {}
        alert_retry.tick = lambda: None
        scheduler._run_alert_retry_tick()
        h2 = health.get_health()
        check('S10 _run_alert_retry_tick reports success to the alerts subsystem', h2['alerts'] == 'up', h2)

        health._subsystems = {}
        escalation.tick = lambda: (_ for _ in ()).throw(RuntimeError('escalation exploded'))
        scheduler._run_escalation_tick()
        h3 = health.get_health()
        check('S11 an exception inside escalation.tick is caught and reported, not left silently unlogged',
              h3['alerts'] == 'down' and 'escalation exploded' in h3['alertsLastError']['message'], h3)
    finally:
        escalation.tick = orig_esc_tick
        alert_retry.tick = orig_retry_tick
        health._subsystems = orig_subsystems


# ======================================================================
# T. check_remote_ports가 Comware/ArubaOS-Switch 접속 이력에 끼친 영향 수정
# ======================================================================

def test_check_remote_ports_does_not_live_probe_telnet_for_comware_and_aruba():
    # 버그 수정(2026-11-08, "HPE Arbua는 접속 하지도 않았는데 왜
    # 로그인성공, 로그인실패, 로그아웃 이력이 남아"): check_remote_ports가
    # 20초마다 포트 23(Telnet)에 실제 TCP 연결을 열어보는 게, Comware/
    # ArubaOS-Switch 쪽에서는 그 연결 시도 자체를 로그인 시도/성공으로
    # syslog에 남겨서(완전한 로그인 절차가 끝나기도 전에) device_access_log
    # 에 가짜 기록이 끊임없이 쌓이고 있었던 게 실제 운영 DB로 확인됨(두
    # 장비 모두 정확히 20초 간격으로 수천 건). 이 두 벤더는 Telnet이
    # 항상 열려 있는 게 이미 실측 확인돼 있어(device_control.py PROFILES
    # 주석) 고정값을 쓰도록 고쳤다 -- tcp_check를 포트 23에 대해서는 바로
    # 예외를 던지게 바꿔서, 실제로 그 포트에 연결을 시도하면 테스트가
    # 바로 실패하게 만들어 "진짜로 연결을 안 한다"를 검증한다. SSH(22)는
    # 이 문제가 관찰되지 않았던 포트라 그대로 라이브로 확인하므로, 닫혀
    # 있는 포트(127.0.0.1의 임의 포트)를 대상으로 걸어 False가 나오는지도
    # 같이 확인한다.
    from collector import ping_collector as pc
    orig_tcp_check = pc.tcp_check

    def guard(ip, port, timeout_s=1.0):
        if port == 23:
            raise AssertionError('port 23 must not be live-probed for this vendor profile')
        return orig_tcp_check(ip, port, timeout_s)

    pc.tcp_check = guard
    try:
        entity = {'reachable': True}
        pc.check_remote_ports(entity, '127.0.0.1', vendor_profile='hp-comware')
        check('T1 Comware(hp-comware profile), device reachable: telnetOpen is a static True, '
              'port 23 is never live-probed',
              entity.get('telnetOpen') is True, entity)

        entity2 = {'reachable': True}
        pc.check_remote_ports(entity2, '127.0.0.1', vendor_profile='hp')
        check('T2 ArubaOS-Switch(hp profile), device reachable: telnetOpen is a static True, '
              'port 23 is never live-probed',
              entity2.get('telnetOpen') is True, entity2)
    finally:
        pc.tcp_check = orig_tcp_check


def test_check_remote_ports_live_probes_telnet_when_hp_device_is_down():
    # 버그 수정(2026-11-09, "스위치 다 응답없음인데 HPE만 원격 telnet이
    # 보여"): 위 T1/T2의 고정값 처리가 entity['reachable']과 상관없이 항상
    # True였어서, HPE 장비가 실제로는 응답없음(다운)인데도 Telnet 버튼이
    # 계속 떠 있었다. entity['reachable']=False(sample_ping/sample_snmp가
    # 매 틱 갱신하는 실제 생존 여부)일 때는 고정값을 쓰지 말고 다른
    # 벤더처럼 실제 포트를 열어봐야 한다(닫힌 포트라 False가 나와야 함).
    from collector import ping_collector as pc
    entity = {'reachable': False}
    pc.check_remote_ports(entity, '127.0.0.1', vendor_profile='hp-comware')
    check('T1b Comware(hp-comware profile), device NOT reachable: telnetOpen comes from a real '
          'probe (False, not the stale static True) so the button correctly disappears',
          entity.get('telnetOpen') is False, entity)

    entity2 = {'reachable': False}
    pc.check_remote_ports(entity2, '127.0.0.1', vendor_profile='hp')
    check('T2b ArubaOS-Switch(hp profile), device NOT reachable: telnetOpen comes from a real '
          'probe (False, not the stale static True) so the button correctly disappears',
          entity2.get('telnetOpen') is False, entity2)


def test_scheduler_resolves_vendor_via_sysdescr_when_db_column_is_generic():
    # 버그 수정의 핵심 원인(2026-11-08): 위 T1/T2는 check_remote_ports에
    # vendor_profile='hp-comware'/'hp'를 "이미 정확히 넘겨준다"는 가정
    # 아래의 테스트였는데, 실제 운영 DB를 조회해보니 HPE 5500/Arbua 둘 다
    # devices.vendor_profile 컬럼이 'generic' 그대로였다(사용자가 수동으로
    # 지정한 적이 없었음) -- 그래서 1차 수정(T1/T2)을 배포했는데도 실제
    # 운영에서는 여전히 라이브 포트 체크가 돌고 있었다. 진짜 수정은
    # collector/scheduler.py가 device_row['vendor_profile']을 그대로 넘기지
    # 말고, snmp_profiles.resolve_profile_name()으로 sysDescr 기반 자동
    # 인식까지 거친 뒤 넘기는 것 -- 그게 실제로 'generic'을 'hp-comware'로
    # 바꿔주는지 여기서 직접 확인한다.
    from collector import snmp_profiles as sp
    resolved = sp.resolve_profile_name(
        'generic', 'HP Comware Platform Software ... Hewlett-Packard Development Company, L.P.')
    check('T4 a device whose vendor_profile column is still "generic" is correctly auto-detected '
          'as hp-comware from its sysDescr (the actual production root cause)',
          resolved == 'hp-comware', resolved)

    resolved2 = sp.resolve_profile_name(
        'generic', 'HP J9776A 2530-24G Switch, revision YA.16.06.0006 (Formerly ProCurve)')
    check('T5 a device whose vendor_profile column is still "generic" is correctly auto-detected '
          'as hp (ArubaOS-Switch classic) from its sysDescr', resolved2 == 'hp', resolved2)


def test_check_remote_ports_still_live_probes_other_vendors():
    # 위 고정값 처리가 cisco/juniper/generic 등 다른 벤더에는 영향이
    # 없는지 확인(이 벤더들은 라이브 포트 체크로 실제 상태를 반영해야
    # 한다 -- Cisco는 AAA 인증 완료 전엔 SEC_LOGIN이 안 찍혀서 애초에 이
    # 문제가 없었던 벤더).
    from collector import ping_collector as pc
    entity = {}
    pc.check_remote_ports(entity, '127.0.0.1', vendor_profile='cisco')
    check('T3 Cisco profile: telnetOpen still comes from a real (live) probe, not the static override',
          'telnetOpen' in entity and 'sshOpen' in entity, entity)


# ======================================================================
# U. 서버 서비스 포트별 모니터링 (사용자 요청: "등록된 서버가 서비스하는
#    포트를 모니터링해서 정상인지, 문제가 있으면 무엇이 문제인지 보여줄
#    수 있어?")
# ======================================================================

def _pick_closed_port():
    """아무것도 듣고 있지 않은 포트 번호 하나를 얻는다(바인드 후 바로
    닫음) -- 그 포트로 연결을 시도하면 ConnectionRefusedError가 나는지
    확인하는 테스트용."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_validate_service_ports():
    v = validation.validate_service_ports
    cleaned = v([{'name': '웹', 'port': 80}, {'name': '', 'port': '443'}])
    check('U1 valid list is cleaned (string port coerced to int, blank name kept blank)',
          cleaned == [{'name': '웹', 'port': 80}, {'name': '', 'port': 443}], cleaned)

    for label, bad_input in (
        ('U2 non-list input raises ValueError', 'not a list'),
        ('U3 out-of-range port raises ValueError', [{'name': 'x', 'port': 99999}]),
        ('U4 duplicate port raises ValueError', [{'name': 'x', 'port': 80}, {'name': 'y', 'port': 80}]),
        ('U5 overlong name raises ValueError', [{'name': 'a' * 41, 'port': 80}]),
        ('U6 more than MAX_SERVICE_PORTS_PER_DEVICE raises ValueError',
         [{'name': f'p{i}', 'port': i + 1} for i in range(validation.MAX_SERVICE_PORTS_PER_DEVICE + 1)]),
    ):
        try:
            v(bad_input)
            check(label, False, bad_input)
        except ValueError:
            check(label, True)


def test_tcp_check_detailed_distinguishes_refused_from_success():
    from collector import ping_collector as pc
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)
    open_port = srv.getsockname()[1]
    try:
        reachable, latency, reason = pc.tcp_check_detailed('127.0.0.1', open_port, 1.0)
        check('U7 an actually-listening port is reported reachable with no failure reason',
              reachable is True and reason is None, (reachable, reason))
    finally:
        srv.close()

    # Windows는 닫힌 포트에 대해 리눅스처럼 즉시 RST(REFUSED)를 돌려주지
    # 않고 방화벽이 조용히 드롭해 타임아웃으로 보일 때가 실측으로 확인됨
    # -- 플랫폼마다 달라도 "실패했고, 이유가 둘 중 하나로 분류된다"는
    # 계약만 확인한다(정확히 어느 쪽인지는 OS/방화벽 설정에 달림).
    closed_port = _pick_closed_port()
    reachable2, latency2, reason2 = pc.tcp_check_detailed('127.0.0.1', closed_port, 1.0)
    check('U8 a closed port on a live host is reported unreachable with REFUSED or TIMEOUT '
          '(exact reason is platform-dependent)',
          reachable2 is False and reason2 in ('REFUSED', 'TIMEOUT'), (reachable2, reason2))


def test_check_service_ports_end_to_end():
    # 포트 하나가 다운 -> warn -> crit로 악화되며 그 포트 전용 장애
    # 이력이 열리고(장비 전체 REACHABILITY와는 별개 event_type), 포트가
    # 다시 살아나면 같은 이력이 복구(resolved)로 닫히는지 전체 과정을
    # 실제 소켓으로 확인한다.
    from collector import ping_collector as pc
    dev_id = 'unittest_service_ports_dev'
    closed_port = _pick_closed_port()
    event_type = f'PORT_DOWN_{closed_port}'
    device_row = {'id': dev_id, 'name': 'UnitTestServicePortsDev', 'ip': '127.0.0.1', 'category': 'server',
                  'fields': {'servicePorts': [{'name': '웹', 'port': closed_port}]}}
    entity = {}
    conn = storage.get_db()
    conn.execute('DELETE FROM incidents WHERE device_id=?', (dev_id,))
    conn.commit()
    conn.close()
    try:
        pc.check_service_ports(entity, device_row)
        st = entity['servicePortStatus'][str(closed_port)]
        check('U9 first failed check: status is warn (1 consecutive failure), reason classified',
              st['status'] == 'warn' and st['consecutiveFailures'] == 1
              and st['reason'] in ('REFUSED', 'TIMEOUT'), st)

        conn = storage.get_db()
        row = conn.execute('SELECT severity, status FROM incidents WHERE device_id=? AND event_type=?',
                            (dev_id, event_type)).fetchone()
        conn.close()
        check('U10 a warn-level incident was opened for this specific port (not the whole device)',
              row is not None and row['severity'] == 'warn' and row['status'] == 'open',
              dict(row) if row else None)

        entity['_servicePortCheckedAt'] = 0  # 틱 쓰로틀 건너뛰어 바로 재확인
        pc.check_service_ports(entity, device_row)
        st2 = entity['servicePortStatus'][str(closed_port)]
        check('U11 second consecutive failure escalates to crit',
              st2['status'] == 'crit' and st2['consecutiveFailures'] == 2, st2)

        conn = storage.get_db()
        row2 = conn.execute('SELECT severity FROM incidents WHERE device_id=? AND event_type=?',
                             (dev_id, event_type)).fetchone()
        conn.close()
        check('U12 the same incident row escalated to crit severity (not a second row)',
              row2 is not None and row2['severity'] == 'crit', dict(row2) if row2 else None)

        recovery_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        recovery_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            recovery_srv.bind(('127.0.0.1', closed_port))
            recovery_srv.listen(1)
            entity['_servicePortCheckedAt'] = 0
            pc.check_service_ports(entity, device_row)
            st3 = entity['servicePortStatus'][str(closed_port)]
            check('U13 port comes back up: reachable True, status good, failures reset to 0',
                  st3['reachable'] is True and st3['status'] == 'good' and st3['consecutiveFailures'] == 0, st3)

            conn = storage.get_db()
            row3 = conn.execute('SELECT status, resolved_at FROM incidents WHERE device_id=? AND event_type=?',
                                 (dev_id, event_type)).fetchone()
            conn.close()
            check('U14 the incident is closed out as resolved on recovery',
                  row3 is not None and row3['status'] == 'resolved' and row3['resolved_at'] is not None,
                  dict(row3) if row3 else None)
        finally:
            recovery_srv.close()
    finally:
        conn = storage.get_db()
        conn.execute('DELETE FROM incidents WHERE device_id=?', (dev_id,))
        conn.commit()
        conn.close()


# ======================================================================
# V. 운영 점검(2026-12-18, "모니터링시스템 전체 확인해서 문제점 있으면
#    수정해줘")에서 찾은 문제들
# ======================================================================
def test_metrics_retention_per_device_commits():
    # 새벽 보존 작업이 3일 치 raw 전체를 한 트랜잭션으로 처리해 쓰기 잠금을
    # 15초 넘게 잡던 문제 -- 장비별로 나눠도 집계/삭제 결과가 같은지 확인.
    test_dir = tempfile.mkdtemp(prefix='infrasight_unittest_ret_')
    test_db = os.path.join(test_dir, 'test.db')
    shutil.copy(storage.DB_PATH, test_db)
    orig_path = storage.DB_PATH
    storage.DB_PATH = test_db
    try:
        storage.init_db()
        devs = ('unittest_ret_a', 'unittest_ret_b')
        conn = storage.get_db()
        for t in ('metrics_raw', 'metrics_5m', 'metrics_1h'):
            conn.execute(f"DELETE FROM {t} WHERE device_id IN (?,?)", devs)
        conn.commit()
        conn.close()
        now = int(time.time() * 1000)
        old = ((now - storage.RAW_RETENTION_MS - 2 * storage.ONE_HOUR_MS) // storage.FIVE_MIN_MS) * storage.FIVE_MIN_MS
        new = (now // storage.FIVE_MIN_MS) * storage.FIVE_MIN_MS
        rows = []
        for d in devs:
            rows += [(d, 'cpu', old + 1000, 10.0), (d, 'cpu', old + 2000, 30.0), (d, 'cpu', new + 1000, 50.0)]
        storage.record_metrics(rows)

        storage.run_metrics_retention()
        conn = storage.get_db()
        for d in devs:
            raw = [r[0] for r in conn.execute("SELECT ts FROM metrics_raw WHERE device_id=?", (d,))]
            agg_old = conn.execute("SELECT avg_value, sample_count FROM metrics_5m WHERE device_id=? AND bucket_ts=?",
                                   (d, old)).fetchone()
            agg_new = conn.execute("SELECT avg_value FROM metrics_5m WHERE device_id=? AND bucket_ts=?",
                                   (d, new)).fetchone()
            check(f'V1 {d}: samples past raw retention are rolled up before being purged',
                  agg_old is not None and agg_old['avg_value'] == 20.0 and agg_old['sample_count'] == 2,
                  agg_old and dict(agg_old))
            check(f'V2 {d}: only the expired raw samples are purged, the recent one stays',
                  raw == [new + 1000], raw)
            check(f'V3 {d}: recent bucket is rolled up too', agg_new is not None and agg_new['avg_value'] == 50.0)
        conn.close()
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_public_rate_limiter_is_thread_safe():
    # 운영 2026-12-03: 여러 waitress 스레드가 동시에 health-public을 부르면
    # "dictionary keys changed during iteration"으로 500이 났다.
    import threading
    from collections import defaultdict, deque
    orig = server._public_requests_by_ip
    server._public_requests_by_ip = defaultdict(deque)
    errors = []

    def worker(n):
        try:
            for i in range(300):
                server._public_rate_limited(f'10.{n}.{i % 250}.{i % 7}')
        except Exception as e:
            errors.append(repr(e))
    try:
        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        check('V4 public rate limiter survives concurrent calls from many threads', not errors, errors[:3])
        server._public_requests_by_ip = defaultdict(deque)
        blocked = [server._public_rate_limited('10.99.99.99') for _ in range(server.PUBLIC_IP_MAX_REQUESTS + 1)]
        check('V5 the limit itself still applies after the locking change', blocked[-1] is True and not any(blocked[:-1]))
    finally:
        server._public_requests_by_ip = orig


def test_health_public_tolerates_short_collector_gap():
    # supervisor가 쓰는 health-public은 수집이 30초만 밀려도(DB 일시 잠금 등)
    # 먹통으로 판정해 강제 재시작했다 -- 화면용 기준은 그대로 두고
    # health-public만 넉넉한 기준을 쓰는지 확인.
    from collector import health
    orig = health._subsystems
    health._subsystems = {}
    try:
        health.record_tick_success('collector')
        health._subsystems['collector']['last_ok'] = time.time() - 60
        health.record_tick_success('scheduler')
        check('V6 dashboard health still reports a 60s collector gap as down', health.get_health()['collector'] == 'down')
        h = health.get_health(collector_stale_sec=server.PUBLIC_HEALTH_COLLECTOR_STALE_SEC)
        check('V7 health-public threshold tolerates a 60s collector gap', h['collector'] == 'up', h['collector'])
        check('V8 the collector override does not change other subsystems', h['scheduler'] == 'up' and h['alerts'] == 'down', h)
        health._subsystems['collector']['last_ok'] = time.time() - server.PUBLIC_HEALTH_COLLECTOR_STALE_SEC - 5
        check('V9 a real hang beyond the health-public threshold is still reported',
              health.get_health(collector_stale_sec=server.PUBLIC_HEALTH_COLLECTOR_STALE_SEC)['collector'] == 'down')
    finally:
        health._subsystems = orig


def test_collection_error_incident_closed_after_restart():
    # 운영 2026-12-15: 수집 오류 장애가 열린 채로 재시작되면, 복구를 기록하는
    # '_collectorError' 표시가 메모리에서 사라져 장애가 영원히 열려 있었다.
    from collector import scheduler, ping_collector, state
    test_dir = tempfile.mkdtemp(prefix='infrasight_unittest_colerr_')
    test_db = os.path.join(test_dir, 'test.db')
    shutil.copy(storage.DB_PATH, test_db)
    orig_path = storage.DB_PATH
    storage.DB_PATH = test_db
    dev = 'unittest_colerr_dev'
    orig_sample_ping = ping_collector.sample_ping
    try:
        storage.init_db()
        now_ms = int(time.time() * 1000)
        conn = storage.get_db()
        conn.execute("DELETE FROM devices WHERE id=?", (dev,))
        conn.execute("DELETE FROM incidents WHERE device_id=?", (dev,))
        conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at,monitoring_enabled) "
                     "VALUES (?,'server','ColErrDev','ping','127.0.0.71','{}',?,1)", (dev, now_ms))
        conn.commit()
        conn.close()
        storage.add_incident('crit', 'ColErrDev', '서버', 'ColErrDev 수집 중 오류가 발생했습니다 (database is locked)',
                             device_id=dev, event_type='COLLECTION_ERROR', _no_alert=True)
        check('V10 precondition: an open COLLECTION_ERROR incident exists', storage.has_open_incident(dev, 'COLLECTION_ERROR'))
        with state.LOCK:
            state.LIVE.pop(dev, None)  # 재시작 직후: 메모리 상태 없음
        ping_collector.sample_ping = lambda entity, device_row: None
        scheduler._run_job(dev)
        check('V11 first successful poll after a restart closes the stale open COLLECTION_ERROR incident',
              not storage.has_open_incident(dev, 'COLLECTION_ERROR'))
    finally:
        ping_collector.sample_ping = orig_sample_ping
        with state.LOCK:
            state.LIVE.pop(dev, None)
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_config_backup_reports_snmp_unknown_vendor_reason():
    # SNMP 응답이 없는 장비는 sysDescr가 없어 'generic'으로 떨어지고, 백업이
    # "generic 벤더는 지원되지 않습니다"라는 엉뚱한 이유로 실패했다.
    from collector import config_backup, state
    saved = {}
    orig_save = storage.save_config_backup

    def fake_save(device_id, **kw):
        saved.update(kw)
    dev = {'id': 'unittest_cfg_nosnmp', 'name': 'NoSnmp', 'vendor_profile': 'generic', 'category': 'net',
           'ip': '127.0.0.72', 'mode': 'snmp'}
    storage.save_config_backup = fake_save
    try:
        with state.LOCK:
            state.LIVE.pop(dev['id'], None)
        config_backup.backup_one_device(dev)
        check('V12 backup failure says the real reason (no SNMP answer -> vendor unknown)',
              saved.get('success') is False and 'SNMP 응답이 없어' in (saved.get('error') or ''), saved)
    finally:
        storage.save_config_backup = orig_save


# ======================================================================
# W. 보안 정책 (제로 트러스트: 관리자 2FA 의무화 + 관리자 접속 허용 IP)
# ======================================================================
def test_allowed_networks_parsing_and_matching():
    nets = validation.parse_allowed_networks('192.168.30.0/24\n10.1.2.3, 192.168.30.7/24')
    check('W1 list normalized (single IP -> /32, host bits dropped, duplicates removed)',
          nets == ['192.168.30.0/24', '10.1.2.3/32'], nets)
    try:
        validation.parse_allowed_networks('192.168.300.1')
        check('W2 invalid entry rejected', False)
    except ValueError as e:
        check('W2 invalid entry rejected with the entry in the message', '192.168.300.1' in str(e), str(e))
    check('W3 empty list = no restriction', validation.ip_allowed('8.8.8.8', []))
    check('W4 IP inside a range allowed', validation.ip_allowed('192.168.30.15', nets))
    check('W5 IP outside blocked', not validation.ip_allowed('192.168.31.15', nets))
    check('W6 loopback always allowed', validation.ip_allowed('127.0.0.1', nets) and validation.ip_allowed('::1', nets))
    check('W7 IPv4-mapped IPv6 matched as IPv4', validation.ip_allowed('::ffff:10.1.2.3', nets))
    check('W8 garbage address blocked', not validation.ip_allowed('not-an-ip', nets))


def _zt_client(username, role, ip, stepped_up=True):
    from collector import login_guard
    # stepped_up: 중요 작업 재확인(step-up)을 방금 통과한 세션으로 만든다 -- 재확인 자체를 보는
    # 테스트(Y)만 False로 둔다.
    client = server.app.test_client()
    client.environ_base['REMOTE_ADDR'] = ip
    with client.session_transaction() as sess:
        sess['user'] = username
        sess['role'] = role
        sess['sv'] = storage.get_session_version(username)
        sess['csrf'] = 'unittest-csrf'
        sess['boot'] = server.BOOT_TIME
        sess['sid'] = login_guard.start_session(username, role, sess['sv'], ip, 'unittest', 'LOGIN')
        if stepped_up:
            sess['stepup_until'] = time.time() + 300
    return client


def test_security_policy_admin_ip_and_totp_enforcement():
    test_dir = tempfile.mkdtemp(prefix='infrasight_zt_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'zt.db')
    try:
        storage.init_db()
        storage.create_user('unittest_zt_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.create_user('unittest_zt_viewer', 'Unittest-Pass-123!', 'VIEWER')
        admin_id = storage.get_user_by_username('unittest_zt_admin')['id']
        hdr = {'X-CSRF-Token': 'unittest-csrf'}

        # --- 저장 단계의 자기 잠금 방지 ---
        c = _zt_client('unittest_zt_admin', 'ADMIN', '192.168.30.36')
        r = c.put('/api/security/policy', json={'requireAdminTotp': True, 'adminAllowedNetworks': ''}, headers=hdr)
        check('W9 cannot turn on 2FA enforcement before enrolling 2FA yourself', r.status_code == 400, r.get_json())
        r = c.put('/api/security/policy', json={'requireAdminTotp': False, 'adminAllowedNetworks': '10.0.0.0/8'}, headers=hdr)
        check('W10 cannot save an allowlist that excludes your own current IP', r.status_code == 400, r.get_json())
        r = c.put('/api/security/policy', json={'requireAdminTotp': False, 'adminAllowedNetworks': 'abc'}, headers=hdr)
        check('W11 invalid allowlist entry rejected', r.status_code == 400, r.get_json())
        r = c.put('/api/security/policy', json={'requireAdminTotp': False, 'adminAllowedNetworks': '192.168.30.0/24'}, headers=hdr)
        check('W12 valid allowlist containing your own IP is saved', r.status_code == 200
              and storage.get_security_policy()['adminAllowedNetworks'] == ['192.168.30.0/24'], r.get_json())

        # --- 허용 IP: 매 요청 + 로그인 ---
        r = _zt_client('unittest_zt_admin', 'ADMIN', '10.9.9.9').get('/api/security/policy')
        check('W13 admin session from outside the allowlist is cut off (401 admin_ip_not_allowed)',
              r.status_code == 401 and r.get_json().get('error') == 'admin_ip_not_allowed', (r.status_code, r.get_json()))
        r = _zt_client('unittest_zt_admin', 'ADMIN', '192.168.30.99').get('/api/security/policy')
        check('W14 admin session from inside the allowlist works', r.status_code == 200, r.status_code)
        r = _zt_client('unittest_zt_admin', 'ADMIN', '127.0.0.1').get('/api/security/policy')
        check('W15 admin session from the server PC itself always works', r.status_code == 200, r.status_code)
        lc = server.app.test_client()
        lc.environ_base['REMOTE_ADDR'] = '10.9.9.8'
        r = lc.post('/api/auth/login', json={'username': 'unittest_zt_admin', 'password': 'Unittest-Pass-123!'})
        check('W16 admin login from outside the allowlist refused (403)', r.status_code == 403, (r.status_code, r.get_json()))
        r = lc.post('/api/auth/login', json={'username': 'unittest_zt_viewer', 'password': 'Unittest-Pass-123!'})
        check('W17 non-admin login from the same IP is not affected', r.status_code == 200, (r.status_code, r.get_json()))
        conn = storage.get_db()
        n = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='ADMIN_IP_BLOCKED'").fetchone()[0]
        conn.close()
        check('W18 blocked attempts are audited', n >= 2, n)

        # --- 2FA 의무화 ---
        storage.set_security_policy(True, [])
        c = _zt_client('unittest_zt_admin', 'ADMIN', '192.168.30.36')
        r = c.put('/api/security/policy', json={'requireAdminTotp': True, 'adminAllowedNetworks': ''}, headers=hdr)
        check('W19 with enforcement on, an admin without 2FA is blocked from changes (totp_enrollment_required)',
              r.status_code == 403 and r.get_json().get('error') == 'totp_enrollment_required', (r.status_code, r.get_json()))
        r = c.get('/api/auth/totp/status')
        check('W20 ...but can still reach the 2FA enrollment screen', r.status_code == 200, r.status_code)
        storage.set_user_totp_enabled(admin_id, True)
        r = c.put('/api/security/policy', json={'requireAdminTotp': True, 'adminAllowedNetworks': ''}, headers=hdr)
        check('W21 after enrolling 2FA the admin can make changes again', r.status_code == 200, (r.status_code, r.get_json()))
        storage.set_security_policy(False, [])
        r = _zt_client('unittest_zt_admin', 'ADMIN', '10.9.9.9').get('/api/security/policy')
        check('W22 both policies off (default) -> no restriction', r.status_code == 200, r.status_code)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


# ======================================================================
# X. PC 보안 상태 점검 (제로 트러스트 - 사용자 PC)
# ======================================================================
def _posture_ok(**over):
    p = {'os': {'product': 'Windows 11 Pro', 'edition': 'Professional', 'displayVersion': '25H2', 'build': 26200, 'ubr': 100},
         'av': [{'name': 'Windows Defender', 'enabled': True, 'upToDate': True}],
         'defender': {'rtp': True, 'enabled': True, 'sigAgeDays': 1},
         'firewall': [{'name': 'Domain', 'enabled': True}, {'name': 'Private', 'enabled': True}, {'name': 'Public', 'enabled': True}],
         'firewall3rd': [], 'lastUpdate': '2026-12-10', 'bitlocker': 1, 'programs': ['Google Chrome', '7-Zip 24.08']}
    p.update(over)
    return p


def test_pc_security_assessment_rules():
    from collector import pc_security
    now = int(datetime_mod.datetime(2026, 12, 18, 12, 0).timestamp() * 1000)
    pol = dict(pc_security.DEFAULT_POLICY)
    r = pc_security.assess(_posture_ok(), pol, now_ms=now)
    check('X1 healthy PC -> good, score 100, no findings', r['status'] == 'good' and r['score'] == 100 and not r['findings'], r)
    r = pc_security.assess(_posture_ok(av=[{'name': 'Windows Defender', 'enabled': False, 'upToDate': True}],
                                       defender={'rtp': False, 'enabled': False, 'sigAgeDays': 1}), pol, now_ms=now)
    check('X2 antivirus off -> crit', r['status'] == 'crit' and r['findings'][0]['key'] == 'av', r)
    r = pc_security.assess(_posture_ok(av=[{'name': 'V3 Lite', 'enabled': True, 'upToDate': True}],
                                       defender={'rtp': False, 'enabled': False, 'sigAgeDays': 40}), pol, now_ms=now)
    check('X3 third-party AV on while Defender passive -> not flagged', r['status'] == 'good', r)
    r = pc_security.assess(_posture_ok(firewall=[{'name': 'Domain', 'enabled': True}, {'name': 'Private', 'enabled': False},
                                                 {'name': 'Public', 'enabled': False}]), pol, now_ms=now)
    check('X4 some firewall profiles off -> warn (score 90)', r['status'] == 'warn' and r['score'] == 90, r)
    r = pc_security.assess(_posture_ok(firewall=[{'name': 'Domain', 'enabled': False}, {'name': 'Private', 'enabled': False},
                                                 {'name': 'Public', 'enabled': False}]), pol, now_ms=now)
    check('X5 all firewall profiles off -> crit', r['status'] == 'crit', r)
    r = pc_security.assess(_posture_ok(firewall=[{'name': 'Public', 'enabled': False}],
                                       firewall3rd=[{'name': 'AhnLab Firewall', 'enabled': True}]), pol, now_ms=now)
    check('X6 third-party firewall on covers Windows firewall off', r['status'] == 'good', r)
    r = pc_security.assess(_posture_ok(lastUpdate='2026-09-01'), pol, now_ms=now)
    check('X7 no Windows update for > 45 days -> warn', r['status'] == 'warn' and r['findings'][0]['key'] == 'update', r)
    r = pc_security.assess(_posture_ok(defender={'rtp': True, 'enabled': True, 'sigAgeDays': 20}), pol, now_ms=now)
    check('X8 Defender signatures older than 7 days -> warn', r['status'] == 'warn' and r['findings'][0]['key'] == 'avsig', r)
    r = pc_security.assess(_posture_ok(os={'product': 'Windows 10 Pro', 'edition': 'Professional', 'displayVersion': '22H2', 'build': 19045}),
                           pol, now_ms=now)
    check('X9 Windows 10 22H2 after 2025-10-14 -> end-of-support warn', r['status'] == 'warn' and r['findings'][0]['key'] == 'os', r)
    r = pc_security.assess(_posture_ok(os={'product': 'Windows 11 Enterprise', 'edition': 'Enterprise', 'build': 26100}), pol, now_ms=now)
    check('X10 Win11 24H2 Enterprise still supported (Home/Pro already ended)', r['status'] == 'good', r)
    r = pc_security.assess(_posture_ok(os={'product': 'Windows 11 Pro', 'edition': 'Professional', 'build': 26300}), pol, now_ms=now)
    check('X11 build newer than the table -> treated as supported', r['status'] == 'good', r)
    r = pc_security.assess(_posture_ok(bitlocker=2), pol, now_ms=now)
    check('X12 BitLocker off is fine while not required', r['status'] == 'good' and r['facts']['bitlocker'] == '꺼짐', r)
    r = pc_security.assess(_posture_ok(bitlocker=2), dict(pol, requireBitlocker=True), now_ms=now)
    check('X13 BitLocker off -> warn when required', r['status'] == 'warn' and r['findings'][0]['key'] == 'bitlocker', r)
    r = pc_security.assess(_posture_ok(programs=['uTorrent 3.6', 'Google Chrome']), dict(pol, forbiddenPrograms=['utorrent']), now_ms=now)
    check('X14 forbidden program (case-insensitive) -> crit with its name', r['status'] == 'crit' and 'uTorrent 3.6' in r['findings'][0]['detail'], r)
    r = pc_security.assess(_posture_ok(), pol, collected_at=now - 5 * 86400000, now_ms=now)
    check('X15 posture older than 3 days -> info note only (status unchanged)', r['status'] == 'good' and r['findings'][0]['key'] == 'stale', r)
    r = pc_security.assess({}, pol, now_ms=now)
    check('X16 no posture -> unknown', r['status'] == 'unknown' and r['score'] is None, r)
    try:
        pc_security.normalize_policy({'sigMaxDays': 0})
        check('X17 out-of-range days rejected', False)
    except ValueError:
        check('X17 out-of-range days rejected', True)
    np = pc_security.normalize_policy({'forbiddenPrograms': 'uTorrent\n, utorrent\nTeamViewer', 'requireBitlocker': 1})
    check('X18 forbidden list split/deduped, flags normalized',
          np['forbiddenPrograms'] == ['uTorrent', 'TeamViewer'] and np['requireBitlocker'] is True and np['sigMaxDays'] == 7, np)


def test_pc_security_ingest_and_incident_lifecycle():
    from collector import pc_security, pc_agents
    test_dir = tempfile.mkdtemp(prefix='infrasight_pcsec_')
    orig_path = storage.DB_PATH
    orig_dispatch = storage._dispatch_alert
    sent = []
    storage._dispatch_alert = lambda *a, **k: sent.append(a)
    storage.DB_PATH = os.path.join(test_dir, 'pcsec.db')
    try:
        storage.init_db()
        pc_id = storage.enroll_pc_agent('unittest-mid', 'UNITTEST-PC', 'aa:bb:cc:dd:ee:ff', 'Windows 11', 'unittest-pc-token')
        pc_row = storage.find_pc_by_token('unittest-pc-token')
        bad = _posture_ok(av=[{'name': 'Windows Defender', 'enabled': False, 'upToDate': True}],
                          defender={'rtp': False, 'enabled': False, 'sigAgeDays': 1})
        rep = {'hostname': 'UNITTEST-PC', 'net': {'ip': '192.168.30.77'}, 'posture': bad}
        pc_agents.ingest_report(pc_row, rep, '192.168.30.77')
        check('X19 posture is taken out of the 1-minute report (not kept in the snapshot)', 'posture' not in rep, list(rep))
        row = storage.load_pc_security(pc_id)
        check('X20 posture saved with crit verdict', row and row['status'] == 'crit', row)
        check('X21 new crit opens a PC_SECURITY incident', storage.has_open_incident('pc:' + pc_id, 'PC_SECURITY'))
        pc_security.ingest(pc_row, bad)
        conn = storage.get_db()
        n = conn.execute("SELECT COUNT(*) FROM incidents WHERE device_id=? AND event_type='PC_SECURITY'", ('pc:' + pc_id,)).fetchone()[0]
        conn.close()
        check('X22 repeated crit report does not open a second incident', n == 1, n)
        pc_security.ingest(pc_row, _posture_ok())
        check('X23 fixed PC resolves the incident', not storage.has_open_incident('pc:' + pc_id, 'PC_SECURITY'))
        ov = pc_security.overview()
        check('X24 overview lists the PC with counts', ov['counts']['total'] == 1 and ov['pcs'][0]['hostname'] == 'UNITTEST-PC', ov['counts'])
        pc_security.set_policy(dict(pc_security.DEFAULT_POLICY, forbiddenPrograms=['chrome']))
        pc_security.reassess_all()
        check('X25 policy change re-judges stored posture (forbidden program -> crit + incident)',
              storage.load_pc_security(pc_id)['status'] == 'crit' and storage.has_open_incident('pc:' + pc_id, 'PC_SECURITY'))
        storage.delete_pc_agent(pc_id)
        check('X26 deleting the PC deletes its security row', storage.load_pc_security(pc_id) is None)
    finally:
        storage._dispatch_alert = orig_dispatch
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_agent_version_file_matches_agent_version():
    # 1.4.0 배포 때 agent.py만 올리고 InfraSightAgent.version.txt(exe 파일 속성의 버전)는
    # 1.3.1로 남아 있었다 -- 둘이 어긋나면 탐색기/백신 화면의 버전이 실제와 달라진다.
    import re
    import agent
    txt = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'InfraSightAgent.version.txt'), encoding='utf-8').read()
    vers = set(re.findall(r"'(?:FileVersion|ProductVersion)', '([0-9.]+)'", txt))
    tup = '(' + ', '.join(agent.AGENT_VERSION.split('.') + ['0']) + ')'
    check('X27 exe version info matches AGENT_VERSION', vers == {agent.AGENT_VERSION} and txt.count(tup) == 2,
          (vers, agent.AGENT_VERSION))
    check('X28 storage.AGENT_VERSION (구버전 표시 기준) matches agent.py', storage.AGENT_VERSION == agent.AGENT_VERSION,
          (storage.AGENT_VERSION, agent.AGENT_VERSION))


def test_linux_agent_install():
    info = server._agent_install_info({'os': 'linux'}, '192.168.0.10', 'TOK')
    check('LX1 Linux 설치 명령에 막힐 수 있는 pip 명령이 없다',
          'pip' not in info['agentCommand'] + info['agentOneLinerCommand']
          and info['agentOneLinerCommand'].endswith('&& python3 InfraSightAgent.py'), info)
    html = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'index.html'), encoding='utf-8').read()
    check('LX2 화면 안내에도 pip 명령이 없다', 'pip install psutil' not in html)

    m = agent._is_agent_script_cmdline
    f = '/home/u/.config/InfraSightAgent/InfraSightAgent.py'
    check('LX3 실행 중인 에이전트를 알아본다', m(['/usr/bin/python3', f]) and m(['python3', '-u', 'InfraSightAgent.py', '--uninstall']))
    check('LX4 설치 셸/sudo/편집기/pip은 에이전트로 보지 않는다', not any(m(c) for c in (
        ['bash', '-c', 'curl x -o InfraSightAgent.py && python3 InfraSightAgent.py'], ['sudo', 'python3', f],
        ['vi', f], ['python3', '-m', 'pip', 'install', 'psutil'], ['python3', 'other.py', f], ['python3'], [], None)))

    steps = agent._psutil_install_steps
    only = lambda *names: (lambda n: n in names)
    managed = steps(True, True, ['sudo'], only('apt-get'))
    check('LX5 pip이 막힌 Ubuntu는 apt로 설치하고 다른 서비스를 재시작하지 않는다',
          managed and all('pip' not in c and c[0] == 'sudo' and 'NEEDRESTART_MODE=l' in c for c in managed)
          and managed[0][-3:] == ['install', '-y', 'python3-psutil'], managed)
    plain = steps(False, True, [], only('dnf'))
    check('LX6 pip이 되는 배포판은 pip 먼저, 안 되면 dnf', 'pip' in plain[0] and plain[1] == ['dnf', 'install', '-y', 'python3-psutil'], plain)
    check('LX7 배포판 파이썬이 아니거나 sudo가 없으면 시스템 패키지를 건드리지 않는다',
          len(steps(False, False, [], only('apt-get'))) == 1 and steps(True, True, None, only('apt-get')) == [])


# ======================================================================
# Y. 중요 작업 재확인(step-up) + 이상 로그인 감지
# ======================================================================
def test_step_up_reconfirmation_for_sensitive_actions():
    import base64
    import totp
    test_dir = tempfile.mkdtemp(prefix='infrasight_stepup_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'su.db')
    try:
        storage.init_db()
        storage.create_user('unittest_su_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.create_user('unittest_su_victim', 'Unittest-Pass-123!', 'VIEWER')
        admin = storage.get_user_by_username('unittest_su_admin')
        victim = storage.get_user_by_username('unittest_su_victim')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        b64 = lambda v: base64.b64encode(v.encode('utf-8')).decode('ascii')
        c = _zt_client('unittest_su_admin', 'ADMIN', '192.168.30.36', stepped_up=False)
        r = c.delete(f"/api/users/{victim['id']}", headers=hdr)
        check('Y1 deleting a user without re-confirmation -> 403 asking for password (no 2FA yet)',
              r.status_code == 403 and r.get_json().get('stepUp') == 'password', (r.status_code, r.get_json()))
        check('Y2 ...and the user was NOT deleted', storage.get_user_by_id(victim['id']) is not None)
        r = c.delete(f"/api/users/{victim['id']}", headers=dict(hdr, **{'X-Step-Up': b64('wrong-password')}))
        check('Y3 wrong password -> 403 stepUpFailed, still not deleted',
              r.status_code == 403 and r.get_json().get('stepUpFailed') and storage.get_user_by_id(victim['id']) is not None,
              r.get_json())
        r = c.delete(f"/api/users/{victim['id']}", headers=dict(hdr, **{'X-Step-Up': b64('Unittest-Pass-123!')}))
        check('Y4 correct password -> action runs', r.status_code == 200 and storage.get_user_by_id(victim['id']) is None,
              (r.status_code, r.get_json()))
        storage.create_user('unittest_su_victim2', 'Unittest-Pass-123!', 'VIEWER')
        v2 = storage.get_user_by_username('unittest_su_victim2')
        r = c.delete(f"/api/users/{v2['id']}", headers=hdr)
        check('Y5 within 5 minutes of a successful re-confirmation, no second prompt', r.status_code == 200, r.get_json())
        # 2FA가 있는 계정은 비밀번호가 아니라 OTP
        storage.set_credential(f"user:{admin['id']}", 'totp_secret', totp.generate_secret())
        storage.set_user_totp_enabled(admin['id'], True)
        c2 = _zt_client('unittest_su_admin', 'ADMIN', '192.168.30.36', stepped_up=False)
        r = c2.put('/api/pc-security/policy', json={'sigMaxDays': 7, 'updateMaxDays': 45}, headers=hdr)
        check('Y6 account with 2FA is asked for the authenticator code', r.get_json().get('stepUp') == 'totp', r.get_json())
        secret = storage.get_credential(f"user:{admin['id']}", 'totp_secret')
        code = totp.generate_totp(secret) if hasattr(totp, 'generate_totp') else totp.totp_now(secret)
        r = c2.put('/api/pc-security/policy', json={'sigMaxDays': 7, 'updateMaxDays': 45}, headers=dict(hdr, **{'X-Step-Up': b64(code)}))
        check('Y7 correct OTP -> action runs', r.status_code == 200, (r.status_code, r.get_json()))
        r = c2.get('/api/security/policy')
        check('Y8 read-only screens never ask for re-confirmation', r.status_code == 200, r.status_code)
        conn = storage.get_db()
        acts = [row[0] for row in conn.execute("SELECT action FROM audit_log WHERE action LIKE 'STEP_UP%'")]
        conn.close()
        check('Y9 re-confirmation success and failure are audited', 'STEP_UP_OK' in acts and 'STEP_UP_FAILED' in acts, acts)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_login_watch_alerts():
    from collector import login_watch
    test_dir = tempfile.mkdtemp(prefix='infrasight_lw_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'lw.db')
    login_watch.reset_dedup()
    try:
        storage.init_db()
        weekday_noon = int(datetime_mod.datetime(2026, 12, 16, 12, 0).timestamp() * 1000)   # 수요일
        sunday_night = int(datetime_mod.datetime(2026, 12, 20, 23, 30).timestamp() * 1000)
        check('Y10 first-ever login of an account -> no "new location" alert',
              login_watch.on_login_success('u1', 'VIEWER', '192.168.30.15', weekday_noon) == [])
        storage.write_audit('u1', 'LOGIN', source_ip='192.168.30.15')
        check('Y11 same location again -> no alert', login_watch.on_login_success('u1', 'VIEWER', '192.168.30.15', weekday_noon) == [])
        check('Y12 new IP for an account that logged in before -> alert',
              login_watch.on_login_success('u1', 'VIEWER', '10.1.1.1', weekday_noon) == ['newIp'])
        check('Y13 same new-IP alert is not repeated within 30 minutes',
              login_watch.on_login_success('u1', 'VIEWER', '10.1.1.1', weekday_noon) == [])
        check('Y14 server PC itself (loopback) is never "new"', login_watch.on_login_success('u1', 'VIEWER', '::1', weekday_noon) == [])
        check('Y15 admin login on Sunday night -> off-hours alert',
              'offHours' in login_watch.on_login_success('a1', 'ADMIN', '::1', sunday_night))
        check('Y16 non-admin off-hours -> no alert', login_watch.on_login_success('v1', 'VIEWER', '::1', sunday_night) == [])
        check('Y17 admin during working hours -> no alert', login_watch.on_login_success('a1', 'ADMIN', '::1', weekday_noon) == [])
        for i in range(4):
            storage.write_audit(f'guess{i}', 'LOGIN_FAILED', source_ip='10.6.6.6')
        check('Y18 4 failures (< 5) -> no brute-force alert', login_watch.on_auth_failure('guess3', '10.6.6.6', 'LOGIN_FAILED') == [])
        storage.write_audit('admin', 'LOGIN_FAILED', source_ip='10.6.6.6')
        check('Y19 5th failure from the same IP within 10 minutes -> brute-force alert',
              login_watch.on_auth_failure('admin', '10.6.6.6', 'LOGIN_FAILED') == ['bruteForce'])
        conn = storage.get_db()
        msgs = [r[0] for r in conn.execute("SELECT message FROM incidents WHERE category='SECURITY'")]
        conn.close()
        check('Y20 alerts land in incidents as SECURITY with readable messages',
              any('처음 보는 위치(10.1.1.1)' in m for m in msgs) and any('실패 5회' in m for m in msgs), msgs)
        login_watch.set_settings(dict(login_watch.DEFAULTS, newIp=False, offHours=False, bruteForce=False))
        login_watch.reset_dedup()
        check('Y21 all detections off -> nothing fires',
              login_watch.on_login_success('u1', 'ADMIN', '10.9.9.9', sunday_night) == []
              and login_watch.on_auth_failure('admin', '10.6.6.6', 'LOGIN_FAILED') == [])
        try:
            login_watch.normalize_settings({'workStart': 20, 'workEnd': 8})
            check('Y22 inverted working hours rejected', False)
        except ValueError:
            check('Y22 inverted working hours rejected', True)
    finally:
        login_watch.reset_dedup()
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


# ======================================================================
# Z. 네트워크 보안: 미등록 기기 탐지(D) / 격리(C) / SNMP 보안(E)
# ======================================================================
def test_netsec_unknown_devices_quarantine_snmp():
    from collector import netsec, state as st
    test_dir = tempfile.mkdtemp(prefix='infrasight_netsec_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'ns.db')
    orig_server_macs = netsec.server_macs
    orig_shut, orig_up = server.device_control.shutdown_interface, server.device_control.bring_up_interface
    live_backup = dict(st.LIVE)
    netsec.server_macs = lambda: {'00:11:22:33:44:55'}
    calls = []
    server.device_control.shutdown_interface = lambda row, prof, ifn: calls.append(('shut', row['id'], ifn)) or 'ok'
    server.device_control.bring_up_interface = lambda row, prof, ifn: calls.append(('up', row['id'], ifn)) or 'ok'
    try:
        storage.init_db()
        conn = storage.get_db()
        for did, name, ip in (('sw1', 'SW-1F', '192.168.30.2'), ('sw2', 'SW-CORE', '192.168.30.1')):
            conn.execute('INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES (?,?,?,?,?,?,?,?)',
                         (did, 'network', name, 'snmp', ip, None, json.dumps({'snmpVersion': 'v2c'}), 0))
        conn.execute("INSERT INTO pc_agents(id,hostname,mac,ip) VALUES ('pc1','SOODOGYUN','AA-AA-AA-00-00-01','192.168.30.15')")
        conn.commit(); conn.close()
        st.LIVE['sw1'] = {'name': 'SW-1F', 'interfaces': [{'idx': '5', 'name': '1/1/5'}, {'idx': '6', 'name': '1/1/6'}, {'idx': '49', 'name': '1/1/49'}]}
        st.LIVE['sw2'] = {'name': 'SW-CORE', 'interfaces': [{'idx': '1', 'name': 'Gi1/0/1'}]}
        t0 = int(time.time() * 1000)
        e = lambda mac, idx, name: {'mac': mac, 'ifIndex': idx, 'ifName': name, 'vlanId': 30}
        fresh = netsec.observe('sw1', [e('ba:bb:bb:00:00:01', '5', '1/1/5')], now_ms=t0)
        check('Z1 first MAC-table snapshot starts the learning window and auto-approves what it sees',
              fresh == [] and storage.nac_get('ba:bb:bb:00:00:01')['status'] == 'approved' and netsec.learning_state(t0)['learning'])
        after = t0 + 25 * 3600 * 1000
        fresh = netsec.observe('sw1', [e('ba:bb:bb:00:00:01', '5', '1/1/5'), e('cc:cc:cc:00:00:09', '6', '1/1/6'),
                                       e('aa:aa:aa:00:00:01', '6', '1/1/6'), e('01:00:5e:00:00:fb', '6', '1/1/6')], now_ms=after)
        check('Z2 after learning, an unknown MAC is flagged "new"', fresh == ['cc:cc:cc:00:00:09'], fresh)
        check('Z3 a PC-agent MAC is auto-approved, multicast is ignored',
              storage.nac_get('aa:aa:aa:00:00:01')['status'] == 'approved' and storage.nac_get('01:00:5e:00:00:fb') is None)
        check('Z4 new device opens a SECURITY incident', storage.has_open_incident('mac:cc:cc:cc:00:00:09', netsec.EVT_UNKNOWN))
        netsec.observe('sw2', [e('cc:cc:cc:00:00:%02x' % i, '1', 'Gi1/0/1') for i in range(10, 17)], now_ms=after)
        conn = storage.get_db()
        summary = conn.execute("SELECT COUNT(*) FROM incidents WHERE message LIKE '%미등록 기기 7대%'").fetchone()[0]
        conn.close()
        check('Z5 more than 5 new devices at once -> one summary alert, not a flood', summary == 1, summary)
        netsec.observe('sw2', [e('cc:cc:cc:00:00:09', '1', 'Gi1/0/1')] + [e('cc:cc:cc:00:00:%02x' % i, '1', 'Gi1/0/1') for i in range(10, 17)], now_ms=after)
        check('Z6 location stays on the access port (fewer MACs), not the core uplink',
              storage.nac_get('cc:cc:cc:00:00:09')['device_id'] == 'sw1')
        netsec.approve('cc:cc:cc:00:00:10', 'admin', '회의실 프린터')
        check('Z7 approving closes its incident and keeps the note',
              storage.nac_get('cc:cc:cc:00:00:10')['status'] == 'approved' and storage.nac_get('cc:cc:cc:00:00:10')['note'] == '회의실 프린터')
        # mac_table 실제 저장(격리 위치 찾기용)
        storage.replace_mac_table('sw1', [e('cc:cc:cc:00:00:09', '6', '1/1/6')] + [e('de:dd:dd:00:00:%02x' % i, '49', '1/1/49') for i in range(8)])
        plan = netsec.quarantine_plan('CC-CC-CC-00-00-09')
        check('Z8 quarantine plan finds the access switch port', plan['deviceId'] == 'sw1' and plan['ifName'] == '1/1/6', plan)
        try:
            netsec.quarantine_plan('de:dd:dd:00:00:01'); check('Z9 port shared by 8 devices is refused', False)
        except netsec.QuarantineError as ex:
            check('Z9 port shared by 8 devices is refused', '다른 기기' in str(ex), str(ex))
        try:
            netsec.quarantine_plan('00:11:22:33:44:55'); check('Z10 InfraSight server itself is refused', False)
        except netsec.QuarantineError:
            check('Z10 InfraSight server itself is refused', True)
        storage.create_user('unittest_ns_admin', 'Unittest-Pass-123!', 'ADMIN')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        c0 = _zt_client('unittest_ns_admin', 'ADMIN', '192.168.30.36', stepped_up=False)
        r = c0.post('/api/netsec/quarantine', json={'mac': 'cc:cc:cc:00:00:09'}, headers=hdr)
        check('Z11 quarantine requires re-confirmation (step-up)', r.status_code == 403 and r.get_json().get('stepUp') and not calls, r.get_json())
        c = _zt_client('unittest_ns_admin', 'ADMIN', '192.168.30.36')
        r = c.post('/api/netsec/quarantine', json={'mac': 'cc:cc:cc:00:00:09', 'reason': '악성코드 의심'}, headers=hdr)
        q = storage.quarantine_active_for(mac='cc:cc:cc:00:00:09')
        check('Z12 quarantine shuts the port and records it',
              r.status_code == 200 and calls == [('shut', 'sw1', '1/1/6')] and q and storage.nac_get('cc:cc:cc:00:00:09')['status'] == 'quarantined',
              (r.status_code, r.get_json(), calls))
        r = c.post('/api/netsec/quarantine', json={'mac': 'cc:cc:cc:00:00:09'}, headers=hdr)
        check('Z13 quarantining twice is refused', r.status_code == 400)
        r = c.post(f"/api/netsec/quarantine/{q['id']}/release", json={'approve': True}, headers=hdr)
        check('Z14 release brings the port back up and (optionally) approves the device',
              r.status_code == 200 and calls[-1] == ('up', 'sw1', '1/1/6') and storage.nac_get('cc:cc:cc:00:00:09')['status'] == 'approved'
              and not storage.quarantine_active_for(mac='cc:cc:cc:00:00:09'), (r.get_json(), calls))
        r = c.get('/api/netsec/devices')
        check('Z15 device list API works', r.status_code == 200 and r.get_json()['counts']['new'] >= 1, r.get_json().get('counts'))
        # E. SNMP 보안
        check('Z16 v2c with "public" -> crit', netsec.snmp_assess('v2c', 'public', None, None)[0] == 'crit')
        check('Z17 v2c with a custom community -> warn (still plaintext)', netsec.snmp_assess('v2c', 'X9-secret', None, None)[0] == 'warn')
        check('Z18 v3 authPriv SHA/AES -> good', netsec.snmp_assess('v3', None, 'SHA', 'AES')[:2] == ('good', 'authPriv'))
        check('Z19 v3 authNoPriv / DES -> warn', netsec.snmp_assess('v3', None, 'SHA', None)[0] == 'warn'
              and netsec.snmp_assess('v3', None, 'SHA', 'DES')[0] == 'warn')
        r = c.get('/api/netsec/snmp')
        js = r.get_json()
        check('Z20 SNMP overview lists devices without exposing community strings',
              r.status_code == 200 and js['counts']['total'] == 2 and 'public' not in json.dumps(js['devices']), js.get('counts'))
        check('Z21 stronger SNMPv3 algorithms accepted (SHA-256 / AES-256)',
              validation.validate_snmpv3_params('u', 'SHA256', 'authpass123', 'AES256', 'privpass123') is None
              and sc.build_auth_data_raw('v3', None, 'u', 'SHA512', 'authpass123', 'AES192', 'privpass123') is not None)
        check('Z22 every SNMPv3 example vendor key is a real profile name',
              all(k in sp.PROFILES for k in netsec.V3_EXAMPLES), [k for k in netsec.V3_EXAMPLES if k not in sp.PROFILES])
    finally:
        netsec.server_macs = orig_server_macs
        server.device_control.shutdown_interface, server.device_control.bring_up_interface = orig_shut, orig_up
        st.LIVE.clear(); st.LIVE.update(live_backup)
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_pc_security_scale_alert_grouping():
    """500대 규모: PC 보안 위험 알림이 PC 수만큼 쏟아지지 않는지 + 일괄 점검 API."""
    from collector import pc_security, pc_agents
    test_dir = tempfile.mkdtemp(prefix='infrasight_pcscale_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'sc.db')
    orig_dispatch = storage._dispatch_alert
    sent = []
    storage._dispatch_alert = lambda sev, src, msg, force=False: sent.append(msg)
    pc_security.reset_alert_limiter()
    try:
        storage.init_db()
        conn = storage.get_db()
        for i in range(20):
            conn.execute("INSERT INTO pc_agents(id,hostname,agent_version) VALUES (?,?,?)", (f'p{i}', f'PC-{i:02d}', '1.4.2'))
        conn.commit(); conn.close()
        bad = {'av': [{'name': 'Defender', 'enabled': False}], 'firewall': [{'name': 'Private', 'enabled': True}],
               'lastUpdate': time.strftime('%Y-%m-%d'), 'programs': ['Notepad++', 'uTorrent 3.6']}
        for i in range(8):
            pc_security.ingest(storage.load_pc_agent(f'p{i}'), bad)
        conn = storage.get_db()
        n_inc = conn.execute("SELECT COUNT(*) FROM incidents WHERE event_type='PC_SECURITY'").fetchone()[0]
        conn.close()
        check('PS1 8 PCs going critical at once: every PC is recorded as an incident', n_inc == 8, n_inc)
        check('PS2 ...but only 5 individual alerts + 1 "grouping" notice are sent',
              len(sent) == 6 and sum('묶습니다' in m for m in sent) == 1, sent)
        good = dict(bad, av=[{'name': 'Defender', 'enabled': True, 'upToDate': True}])
        for i in range(8, 20):
            pc_security.ingest(storage.load_pc_agent(f'p{i}'), good)
        sent.clear(); pc_security.reset_alert_limiter()
        pol = pc_security.get_policy(); pol['forbiddenPrograms'] = ['uTorrent']
        pc_security.set_policy(pol)
        summary = pc_security.reassess_all()
        check('PS3 policy change that turns 12 PCs critical -> ONE summary alert naming the reason',
              summary['newCrit'] == 12 and len(sent) == 1 and '12대' in sent[0] and '금지' in sent[0], (summary, sent))
        ov = pc_security.overview()
        check('PS4 overview carries an online flag for filtering', all('online' in p for p in ov['pcs']))
        storage.create_user('unittest_sc_op', 'Unittest-Pass-123!', 'OPERATOR')
        c = _zt_client('unittest_sc_op', 'OPERATOR', '192.168.30.36')
        r = c.post('/api/pc-agents/check-bulk', json={'ids': ['p1', 'p2', 'nope']}, headers={'X-CSRF-Token': 'unittest-csrf'})
        check('PS5 bulk "check now" requests only known PCs', r.status_code == 200 and r.get_json()['count'] == 2
              and pc_agents.check_pending('p1') and not pc_agents.check_pending('p3'), r.get_json())
    finally:
        storage._dispatch_alert = orig_dispatch
        pc_security.reset_alert_limiter()
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_private_python():
    """운영 전용 Python(2026-12-22): requirements에서 의존성을 따라가는 규칙과, site-packages 밖 파일은 복사하지 않는 규칙."""
    import importlib.util, tempfile, pathlib
    from importlib import metadata
    spec = importlib.util.spec_from_file_location('private_python', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ops', 'private_python.py'))
    pp = importlib.util.module_from_spec(spec); spec.loader.exec_module(pp)
    names = list(pp.req_names(['flask==3.1.3', '# 주석', '', 'pyasn1==0.6.5  # 고정', '-r other.txt', 'foo; extra == "x"', 'Py_Yaml>=6']))
    check('PP1 requirements lines -> names (comments/options/extras skipped)', names == ['flask', 'pyasn1', 'Py_Yaml'], names)

    class D:
        def __init__(self, name, requires): self.metadata, self.requires = {'Name': name}, requires
    fake = {'a': D('A', ['B>=1', 'C; extra == "dev"', 'win-only; sys_platform == "win32"']), 'b': D('B', ['A']), 'win-only': D('win-only', None)}
    def find(n):
        k = pp.canon(n)
        if k not in fake: raise metadata.PackageNotFoundError(n)
        return fake[k]
    found, missing = pp.closure(['A', 'zzz'], find)
    check('PP2 closure follows deps once, skips extras, reports missing', sorted(found) == ['a', 'b', 'win-only'] and missing == ['zzz'], (sorted(found), missing))

    with tempfile.TemporaryDirectory() as td:
        site = os.path.join(td, 'Lib', 'site-packages'); os.makedirs(os.path.join(site, 'pkg')); os.makedirs(os.path.join(td, 'Scripts'))
        for f in ('pkg/__init__.py', '../../Scripts/tool.exe'):
            pathlib.Path(site, f).write_text('x')
        class F(str):
            def locate(self): return pathlib.Path(site, self)
        class Dist: files = [F('pkg/__init__.py'), F('../../Scripts/tool.exe'), F('pkg/gone.py')]
        out = [rel.replace('\\', '/') for _, rel in pp.site_files(Dist, site)]
        check('PP3 only files inside site-packages that exist are copied (no Scripts/*.exe)', out == ['pkg/__init__.py'], out)
        class NoRecord: files = None; metadata = {'Name': 'x'}
        try: pp.site_files(NoRecord, site); raised = False
        except RuntimeError: raised = True
        check('PP4 a package without RECORD stops the build instead of copying half', raised)


def test_agent_check_ui_rows():
    """PC 에이전트 1.9.1 점검 창(2026-12-21): 점검 결과를 [정상]/[주의]/[문제]로 나누는 규칙."""
    import agent_check_ui as ui
    good = {'ip': '10.0.0.5', 'gateway': '10.0.0.1', 'nic': {'linkMbps': 1000}, 'gwPing': {'ms': 2, 'loss': 0},
            'internetTcpMs': 9, 'serverTcpMs': 3, 'dns': {'ok': True, 'ms': 20, 'servers': ['10.0.0.2']},
            'cpu': 20, 'mem': 40, 'disks': [{'mount': 'C:\\', 'freePct': 50, 'freeGB': 100}],
            'processes': {'topCpu': [{'name': 'chrome.exe', 'cpu': 12}]}, 'systemErrors': {'count': 3}}
    rows = ui.check_rows(good)
    check('CU1 healthy PC -> no warn/bad, summary says no problem',
          not [r for r in rows if r[0] in ('warn', 'bad')] and ui.summary_text(rows).startswith('문제 없음'), rows)
    check('CU2 drive shown as C: (Korean font draws backslash as won sign), .exe trimmed',
          ('ok', '디스크 C:', '남은 공간 50%  (100GB)') in rows and ('info', 'CPU 많이 쓰는 프로그램', 'chrome(12%)') in rows, rows)
    bad = dict(good, gwPing={'ms': None, 'loss': 100}, dns={'ok': False, 'servers': []}, serverTcpMs=None,
               internetTcpMs=None, mem=95, wifi={'ssid': 'Office', 'signalPct': 30},
               disks=[{'mount': 'D:\\', 'freePct': 5, 'freeGB': 3}], systemErrors={'count': 40})
    lv = {label: level for level, label, _ in ui.check_rows(bad)}
    check('CU3 no gateway / DNS fail / no server = problem; weak wifi, full disk, high memory, many errors, no internet = check',
          [lv['게이트웨이 응답'], lv['DNS(이름 찾기)'], lv['InfraSight 서버']] == ['bad'] * 3
          and [lv['연결'], lv['디스크 D:'], lv['메모리'], lv['Windows 오류 기록'], lv['인터넷']] == ['warn'] * 5, lv)
    rows = ui.check_rows(bad)
    check('CU4 summary counts problems and checks', ui.summary_text(rows).startswith('문제 3개, 확인 필요 5개'), ui.summary_text(rows))
    check('CU5 result text uses tabs and CRLF for the Windows text box',
          ui.rows_text(rows[:2]) == '[정보]\t이 PC\t10.0.0.5   (게이트웨이 10.0.0.1)\r\n[주의]\t연결\t무선 Office  신호 30%')
    check('CU6 empty result does not crash', ui.check_rows(None)[0][1] == '이 PC')
    # 카드형 화면 (알약처럼 보기 좋게, 2026-12-21): 큰 상태 판 문구와 점검 단계 카드
    (t1, t2, lv), _, _ = ui.hero_texts({'done': True, 'rows': ui.check_rows(good), 'sent': 'x'})
    check('CU7 all normal -> "네트워크·PC 상태 정상" in green', (t1 + t2, lv) == ('네트워크·PC 상태 정상', 'ok'), (t1, t2, lv))
    (t1, t2, lv), sub, _ = ui.hero_texts({'done': True, 'rows': rows, 'sent': 'x'})
    check('CU8 problems win over checks: "문제가 있는 항목 3개" in red, checks mentioned',
          (t1 + t2, lv) == ('문제가 있는 항목 3개', 'bad') and '5개' in sub, (t1, t2, lv, sub))
    (t1, t2, lv), _, _ = ui.hero_texts({'done': True, 'rows': [], 'text': '오류: x'})
    check('CU9 check crashed -> says it could not check', lv == 'bad' and '하지 못했' in t2, (t1, t2))
    steps = ui.step_rows(50)
    check('CU10 step cards: done / checking now / waiting follow progress',
          [s_[0] for s_ in steps] == ['ok', 'ok', 'ok', 'info', 'wait', 'wait', 'wait'] and steps[3][1] == 'DNS(이름 찾기)', steps)


def test_pc_install_code():
    """짧은 설치 주소(2026-12-21): /agent 에서 6자리 설치 번호로 PC 에이전트 설치 파일 받기 -- 기간, 틀린 번호 막기, 권한."""
    test_dir = tempfile.mkdtemp(prefix='infrasight_pccode_')
    orig_path, orig_exe = storage.DB_PATH, server._agent_exe_path
    storage.DB_PATH = os.path.join(test_dir, 'code.db')
    exe = os.path.join(test_dir, 'InfraSightAgent.exe')
    with open(exe, 'wb') as f:
        f.write(b'MZ-fake-agent')
    server._agent_exe_path = lambda: exe
    server._install_code_fails.clear()
    try:
        storage.init_db()
        storage.create_user('ut_code_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.create_user('ut_code_oper', 'Unittest-Pass-123!', 'OPERATOR')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        pub = server.app.test_client()
        r = pub.get('/agent')
        check('IC1 /agent page opens without login (form only)', r.status_code == 200 and '설치 번호' in r.get_data(as_text=True))
        r = pub.post('/agent', data={'code': '123456'}, environ_base={'REMOTE_ADDR': '10.9.0.1'})
        check('IC2 no code made yet -> refused, no file', r.status_code == 403 and r.mimetype == 'text/html')
        o = _zt_client('ut_code_oper', 'OPERATOR', '192.168.30.36')
        check('IC3 OPERATOR cannot make a code', o.post('/api/pc-agents/install-code', json={'hours': 8}, headers=hdr).status_code == 403)
        a = _zt_client('ut_code_admin', 'ADMIN', '192.168.30.36')
        check('IC4 odd duration refused', a.post('/api/pc-agents/install-code', json={'hours': 5}, headers=hdr).status_code == 400)
        j = a.post('/api/pc-agents/install-code', json={'hours': 8}, headers=hdr).get_json()
        code = (j.get('installCode') or {}).get('code', '')
        check('IC5 ADMIN makes a 6-digit code valid about 8 hours; short url shown',
              len(code) == 6 and code.isdigit() and j['shortUrl'].endswith('/agent')
              and abs(j['installCode']['expiresAt'] - (time.time() + 8 * 3600) * 1000) < 60000, j)
        r = pub.post('/agent', data={'code': code[:3] + ' ' + code[3:]}, environ_base={'REMOTE_ADDR': '10.9.0.2'})
        key = storage.get_pc_enroll_key()
        check('IC6 right code (spaces ok) -> installer with the enroll key built in',
              r.status_code == 200 and r.data.startswith(b'MZ-fake-agent') and key.encode() in r.data
              and 'InfraSightPCAgent.exe' in r.headers.get('Content-Disposition', ''), r.status_code)
        wrong = '000000' if code != '000000' else '111111'
        codes = [pub.post('/agent', data={'code': wrong}, environ_base={'REMOTE_ADDR': '10.9.0.3'}).status_code for _ in range(5)]
        r = pub.post('/agent', data={'code': code}, environ_base={'REMOTE_ADDR': '10.9.0.3'})
        check('IC7 5 wrong tries from one PC -> that PC blocked even with the right code',
              codes == [403] * 5 and r.status_code == 429, (codes, r.status_code))
        r = pub.post('/agent', data={'code': code}, environ_base={'REMOTE_ADDR': '10.9.0.4'})
        check('IC8 other PCs still work', r.status_code == 200)
        for i in range(server.PC_INSTALL_CODE_TOTAL_FAILS):
            pub.post('/agent', data={'code': wrong}, environ_base={'REMOTE_ADDR': f'10.8.{i}.1'})
        r = pub.post('/agent', data={'code': code}, environ_base={'REMOTE_ADDR': '10.9.0.5'})
        acts = [x for (x,) in storage.get_db().execute("SELECT action FROM audit_log WHERE action LIKE 'PC_INSTALL_CODE%' ORDER BY id").fetchall()]
        check('IC9 too many wrong tries overall -> code removed and audited',
              r.status_code == 403 and a.get('/api/pc-agents/setup').get_json()['installCode'] is None
              and acts == ['PC_INSTALL_CODE_CREATE', 'PC_INSTALL_CODE_LOCKED'], (r.status_code, acts))
        server._install_code_fails.clear()
        code = a.post('/api/pc-agents/install-code', json={'hours': 1}, headers=hdr).get_json()['installCode']['code']
        cur = json.loads(storage.get_setting(server.PC_INSTALL_CODE_KEY))
        cur['expiresAt'] = int(time.time() * 1000) - 1
        storage.set_setting(server.PC_INSTALL_CODE_KEY, json.dumps(cur))
        r = pub.post('/agent', data={'code': code}, environ_base={'REMOTE_ADDR': '10.9.0.6'})
        check('IC10 expired code refused', r.status_code == 403)
        code = a.post('/api/pc-agents/install-code', json={'hours': 1}, headers=hdr).get_json()['installCode']['code']
        j = a.delete('/api/pc-agents/install-code', headers=hdr).get_json()
        r = pub.post('/agent', data={'code': code}, environ_base={'REMOTE_ADDR': '10.9.0.7'})
        check('IC11 removed code refused', j['installCode'] is None and r.status_code == 403)
        a.post('/api/pc-agents/install-code', json={'hours': 1}, headers=hdr)
        r = a.post('/api/pc-agents/rotate-key', headers=hdr)
        check('IC12 new enroll key also removes the install code', r.status_code == 200 and r.get_json()['installCode'] is None, r.get_json())
        check('IC13 long address still works', pub.get('/download/pc-agent/' + storage.get_pc_enroll_key()).status_code == 200)
    finally:
        server._agent_exe_path = orig_exe
        server._install_code_fails.clear()
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_pc_agent_auto_update():
    """에이전트 자동 업데이트: 서버가 새 버전을 안내(속도 제한 포함)하고 토큰으로만 내려준다."""
    from collector import pc_agents
    test_dir = tempfile.mkdtemp(prefix='infrasight_autoupd_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'au.db')
    orig_exe = server._agent_exe_path
    exe = os.path.join(test_dir, 'InfraSightAgent.exe')
    def make_exe(ver):
        blob = b'MZ' + os.urandom(64) + 'FileVersion'.encode('utf-16-le') + b'\0\0' + b'\0\0' + ver.encode('utf-16-le') + b'\0\0' + os.urandom(64)
        with open(exe, 'wb') as f:
            f.write(blob)
        return blob
    server._agent_exe_path = lambda: exe
    pc_agents.reset_update_offers()
    try:
        storage.init_db()
        blob = make_exe('1.5.3')
        check('AU1 version is read from the exe version resource', pc_agents.latest_build(exe)['version'] == '1.5.3')
        check('AU2 the real built agent exe has a readable version (what the server offers)',
              pc_agents.parse_version(pc_agents.exe_file_version(open('dist/InfraSightAgent.exe', 'rb').read())) is not None
              if os.path.exists('dist/InfraSightAgent.exe') else True)
        check('AU3 agents older than 1.5.2 are never offered (1.5.0/1.5.1 cannot complete a self-update)',
              pc_agents.update_offer('a', '1.4.2', exe) is None and pc_agents.update_offer('a', '1.5.1', exe) is None)
        off = pc_agents.update_offer('a', '1.5.2', exe, now=1000)
        check('AU4 1.5.2 agent is offered 1.5.3 with sha256/size',
              off and off['version'] == '1.5.3' and off['size'] == len(blob) and len(off['sha256']) == 64, off)
        check('AU5 the same PC is not re-offered within 10 minutes', pc_agents.update_offer('a', '1.5.2', exe, now=1100) is None)
        check('AU6 an up-to-date agent gets nothing', pc_agents.update_offer('b', '1.5.3', exe, now=1000) is None)
        n = sum(1 for i in range(40) if pc_agents.update_offer(f'p{i}', '1.5.2', exe, now=1001))
        check('AU7 at most 20 PCs are offered per minute (500 PCs do not download 8MB at once)', n == 19, n)
        check('AU8 next minute more PCs get it', pc_agents.update_offer('p39', '1.5.2', exe, now=1062) is not None)
        pc_agents.set_auto_update(False)
        check('AU9 turning auto-update off stops offers', pc_agents.update_offer('zz', '1.5.2', exe, now=5000) is None)
        pc_agents.set_auto_update(True)
        pc_agents.reset_update_offers()
        import secrets as _sec
        tok = _sec.token_hex(16)
        conn = storage.get_db()
        conn.execute("INSERT INTO pc_agents(id,hostname,token_hash,agent_version) VALUES ('pcx','PCX',?,'1.5.2')", (storage.hash_token(tok),))
        conn.commit(); conn.close()
        cl = server.app.test_client()
        r = cl.post('/api/pc-agent/report', json={'token': tok, 'ts': int(time.time() * 1000), 'agentVersion': '1.5.2', 'hostname': 'PCX'})
        check('AU10 report response carries the update offer', r.status_code == 200 and (r.get_json().get('update') or {}).get('version') == '1.5.3',
              r.get_json())
        r = cl.post('/api/pc-agent/update', json={'token': 'nope'})
        check('AU11 update download refuses unknown tokens', r.status_code == 404)
        r = cl.post('/api/pc-agent/update', json={'token': tok})
        check('AU12 registered PC downloads exactly the served exe', r.status_code == 200 and r.data == blob)
        storage.create_user('unittest_au_admin', 'Unittest-Pass-123!', 'ADMIN')
        c = _zt_client('unittest_au_admin', 'ADMIN', '192.168.30.36')
        v = c.get('/api/pc-agents/versions').get_json()
        check('AU13 version summary shows latest + outdated counts', v['latestVersion'] == '1.5.3' and v['outdated'] == 1, v)
        # 에이전트 쪽
        sw = os.path.join(test_dir, 'swap')
        os.makedirs(sw)
        ex, nw = os.path.join(sw, 'InfraSightAgent.exe'), os.path.join(sw, 'InfraSightAgent.new.exe')
        open(ex, 'w').write('OLD'); open(nw, 'w').write('NEW'); open(os.path.join(sw, 'InfraSightAgent.old.exe'), 'w').write('STALE')
        agent.swap_in_new_exe(ex, nw)
        check('AU14 agent swaps the new exe into place in-process (no helper that the task scheduler can kill)',
              open(ex).read() == 'NEW' and open(os.path.join(sw, 'InfraSightAgent.old.exe')).read() == 'OLD' and not os.path.exists(nw))
        check('AU15 agent only updates to a strictly newer version (and never from a dev run)',
              agent.try_self_update('http://x', 't', {'version': '9.9.9', 'sha256': 'a' * 64}) is False
              and agent._ver_tuple('1.5') == (1, 5, 0))
    finally:
        server._agent_exe_path = orig_exe
        pc_agents.reset_update_offers()
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_pc_agent_silent_install():
    """조용한 설치(--silent, GPO 로그온 스크립트): 로그인마다 실행돼도 안전 + 관리자 권한 없는 자동 시작."""
    d = tempfile.mkdtemp(prefix='infrasight_silent_')
    try:
        exe = os.path.join(d, 'InfraSightAgent.exe')
        open(exe, 'wb').write(b'x')
        check('SI1 agent already running -> silent install does nothing',
              agent.silent_should_skip(exe, (1, 6, 0), True, None)[0])
        check('SI2 installed version newer (auto-updated) -> never downgraded by the logon script',
              agent.silent_should_skip(exe, (1, 6, 0), False, (1, 7, 0)) == (True, '같거나 새 버전이 이미 설치됨'))
        check('SI3 installed but older and stopped -> install/upgrade proceeds',
              agent.silent_should_skip(exe, (1, 6, 0), False, (1, 5, 3))[0] is False)
        check('SI4 not installed at all -> install proceeds',
              agent.silent_should_skip(os.path.join(d, 'none.exe'), (1, 6, 0), False, None)[0] is False)
        blob = b'MZ' + 'FileVersion'.encode('utf-16-le') + b'\0\0\0\0' + '1.6.0'.encode('utf-16-le') + b'\0\0'
        open(exe, 'wb').write(blob)
        check('SI5 agent reads the installed exe version resource', agent.exe_file_version(exe) == (1, 6, 0))
        cmd = agent._REGISTER_USER_TASK_PS.format(arg=agent._ps_literal('"C:\\Users\\o\'neil\\run.vbs"'), dir="'d'", user="'u'", name="'n'")
        check('SI6 no-admin autostart is a per-user Interactive task with 1-minute re-check, paths safely quoted',
              '-LogonType Interactive' in cmd and 'RepetitionInterval (New-TimeSpan -Minutes 1)' in cmd and "o''neil" in cmd
              and 'S4U' not in cmd and 'RunAs' not in cmd)
        # 1.9.2: 로그인한 화면에서 도는 작업은 콘솔 exe를 직접 실행하지 않고 wscript + 창 없는 .vbs(UTF-16)로 -- 1분마다 도스창 깜빡임
        orig_dir, orig_s4u, orig_reg = agent._agent_install_dir, agent.startup_task_is_s4u, agent.startup_task_registered
        try:
            agent._agent_install_dir = lambda: d
            agent.startup_task_is_s4u = lambda exe=None: False
            exe2 = 'C:\\Users\\홍길동\\AppData\\Local\\InfraSightAgent\\InfraSightAgent.exe'
            registered = {'path': exe2}           # 1.9.1 방식: 작업이 exe를 직접 실행
            agent.startup_task_registered = lambda p=None: os.path.normcase(p or '') == os.path.normcase(registered['path'])
            old_ok = agent.startup_task_ok(exe2)
            vbs = agent.write_agent_run_vbs(exe2)
            raw = open(vbs, 'rb').read()
            registered['path'] = vbs
            new_ok = agent.startup_task_ok(exe2)
            open(vbs, 'w', encoding='utf-8').write(agent.agent_run_vbs_text(exe2))
            utf8_ok = agent.startup_task_ok(exe2)
        finally:
            agent._agent_install_dir, agent.startup_task_is_s4u, agent.startup_task_registered = orig_dir, orig_s4u, orig_reg
        check('SI8 사용자 전용 작업: exe 직접 실행(예전)은 다시 등록 대상, 창 없는 .vbs(UTF-16, 한글 경로 그대로)면 정상',
              "-Execute 'wscript.exe'" in cmd and old_ok is False and new_ok is True and utf8_ok is False
              and raw[:2] == b'\xff\xfe' and '홍길동' in raw.decode('utf-16') and ', 0, False' in raw.decode('utf-16'),
              (old_ok, new_ok, utf8_ok, raw[:60]))
        x = '<Arguments>"C:\\Users\\홍길동\\run.vbs"</Arguments>'
        check('SI9 schtasks /XML 출력: CP949(파이프)·UTF-16·UTF-8 모두 한글 경로 그대로 읽음',
              all('홍길동' in agent._decode_task_xml(b) for b in (x.encode('cp949'), x.encode('utf-16'), x.encode('utf-8'))))
        r = __import__('subprocess').run([sys.executable, 'agent.py', '--help'], capture_output=True, text=True, encoding='utf-8', errors='replace')
        check('SI7 --silent / --no-shortcut options exist', '--silent' in r.stdout and '--no-shortcut' in r.stdout, r.stdout[-300:])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_pc_agent_version_persisted_immediately():
    """자동 업데이트 직후 새 버전 보고는 5분 주기를 기다리지 않고 DB에 저장 (서버 재시작해도 유지)."""
    from collector import pc_agents
    test_dir = tempfile.mkdtemp(prefix='infrasight_pcver_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'pcver.db')
    try:
        storage.init_db()
        pc_id = storage.enroll_pc_agent('ver-mid', 'VER-PC', 'aa:bb:cc:00:11:22', 'Windows 11', 'ver-pc-token')
        base = {'hostname': 'VER-PC', 'net': {'ip': '192.168.30.78'}}
        pc_agents.ingest_report(storage.find_pc_by_token('ver-pc-token'), dict(base, agentVersion='1.5.2'), '192.168.30.78', now_ms=1_000_000)
        pc_agents.ingest_report(storage.find_pc_by_token('ver-pc-token'), dict(base, agentVersion='1.5.2'), '192.168.30.78', now_ms=1_060_000)
        check('PV1 same-version report within 5 minutes is not re-written (DB keeps the first)',
              storage.find_pc_by_token('ver-pc-token')['last_seen'] == 1_000_000)
        pc_agents.ingest_report(storage.find_pc_by_token('ver-pc-token'), dict(base, agentVersion='1.6.0'), '192.168.30.78', now_ms=1_120_000)
        row = storage.find_pc_by_token('ver-pc-token')
        check('PV2 new agent version is written at once', row['agent_version'] == '1.6.0' and row['last_seen'] == 1_120_000, row['agent_version'])
        pc_agents.forget(pc_id)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_pc_groups():
    """PC 그룹(부서·위치): IP 대역/이름 패턴 자동 배정, 직접 지정 우선, 그룹 알림, 권한."""
    from collector import pc_groups, pc_agents
    test_dir = tempfile.mkdtemp(prefix='infrasight_pcgrp_')
    orig_path = storage.DB_PATH
    orig_dispatch, orig_group = storage._dispatch_alert, storage._dispatch_group_alert
    sent, gsent = [], []
    storage._dispatch_alert = lambda *a, **k: sent.append(a)
    storage._dispatch_group_alert = lambda g, *a, **k: gsent.append((g, a, k))
    storage.DB_PATH = os.path.join(test_dir, 'pcgrp.db')
    pc_groups.invalidate()
    try:
        storage.init_db()
        cols = {r[1] for r in storage.get_db().execute('PRAGMA table_info(pc_agents)')}
        check('GR1 pc_agents.group_id column exists (migration)', 'group_id' in cols)
        for bad, why in (({'name': ''}, 'empty name'), ({'name': 'a', 'cidrs': '300.1.1.0/24'}, 'bad cidr'),
                         ({'name': 'a', 'alertEmails': 'not-an-email'}, 'bad email'), ({'name': 'a', 'hostPatterns': 'a b;c|d'}, 'bad pattern')):
            try:
                pc_groups.normalize(bad)
                ok = False
            except ValueError:
                ok = True
            check(f'GR2 invalid input rejected ({why})', ok)
        n = pc_groups.normalize({'name': ' 영업팀 ', 'cidrs': '192.168.30.7/24, 192.168.30.0/24', 'hostPatterns': 'SALES-*\nsales-*',
                                 'alertEmails': 'a@x.com; A@x.com b@y.org'})
        check('GR3 normalized: trimmed, CIDR host bits cleared + deduped, patterns/emails deduped case-insensitively',
              n['name'] == '영업팀' and n['cidrs'] == '192.168.30.0/24' and n['host_patterns'] == 'SALES-*'
              and n['alert_emails'] == 'a@x.com\nb@y.org', n)
        g_sales = storage.pc_group_save(None, n)
        g_3f = storage.pc_group_save(None, pc_groups.normalize({'name': '본관 3층', 'cidrs': '10.1.3.0/24', 'hostPatterns': '*-3F-??', 'sort': 5}))
        pc_groups.invalidate()
        a = storage.enroll_pc_agent('m-a', 'SALES-01', 'aa:00:00:00:00:01', 'Windows 11', 'tok-a')
        b = storage.enroll_pc_agent('m-b', 'HR-3F-07', 'aa:00:00:00:00:02', 'Windows 11', 'tok-b')
        c = storage.enroll_pc_agent('m-c', 'DEV-9', 'aa:00:00:00:00:03', 'Windows 11', 'tok-c')
        d = storage.enroll_pc_agent('m-d', 'sales-02', 'aa:00:00:00:00:04', 'Windows 11', 'tok-d')
        items = [{'id': a, 'hostname': 'SALES-01', 'ip': '172.16.0.5'}, {'id': b, 'hostname': 'HR-3F-07', 'ip': '172.16.0.6'},
                 {'id': c, 'hostname': 'DEV-9', 'ip': '10.1.3.44'}, {'id': d, 'hostname': 'sales-02', 'ip': '10.1.3.45'}]
        pc_groups.annotate(items)
        got = {i['hostname']: i['group'] for i in items}
        check('GR4 auto: name pattern (case-insensitive) and IP range both assign',
              got == {'SALES-01': '영업팀', 'HR-3F-07': '본관 3층', 'DEV-9': '본관 3층', 'sales-02': '영업팀'}, got)
        check('GR5 both rules match -> lower sort order wins (sales-02 in 10.1.3.x still 영업팀)', got['sales-02'] == '영업팀')
        storage.pc_set_group([a], g_3f)
        storage.pc_set_group([c], 0)
        pc_groups.annotate(items)
        got = {i['hostname']: (i['group'], i['groupManual']) for i in items}
        check('GR6 manual assignment beats rules; 0 = manually no group',
              got['SALES-01'] == ('본관 3층', True) and got['DEV-9'] == (None, True), got)
        storage.pc_set_group([a, c], None)
        pc_groups.annotate(items)
        check('GR7 null puts PCs back on automatic rules', items[0]['group'] == '영업팀' and items[2]['group'] == '본관 3층' and not items[0]['groupManual'])
        storage.pc_set_group([b], g_sales)
        storage.pc_group_delete(g_sales)
        pc_groups.invalidate()
        check('GR8 deleting a group returns its manually assigned PCs to auto', storage.load_pc_agent(b)['group_id'] is None)
        g_sales = storage.pc_group_save(None, n)
        pc_groups.invalidate()
        # 알림: 그룹 이름이 앞에 붙고 그룹 담당자 메일로도 나간다
        storage.add_incident('crit', 'PC 보안', 'SECURITY', 'SALES-01: 백신 꺼짐', device_id='pc:' + a, event_type='PC_SECURITY')
        check('GR9 PC incident message is prefixed with its group', sent and sent[-1][2] == '[영업팀] SALES-01: 백신 꺼짐', sent[-1:])
        check('GR10 group recipients get it too', gsent and gsent[-1][0]['emails'] == ['a@x.com', 'b@y.org'], gsent[-1:])
        storage.add_incident('info', 'PC 보안', 'SECURITY', 'SALES-01: 정상', device_id='pc:' + a, event_type='PC_SECURITY')
        check('GR11 recovery also goes to the group (forced past severity floor), prefixed once',
              gsent[-1][2].get('force') is True and sent[-1][2] == '[영업팀] SALES-01: 정상')
        before = len(gsent)
        storage.add_incident('crit', 'X', 'DEVICE', 'switch down', device_id='dev-1', event_type='REACHABILITY')
        check('GR12 non-PC incidents are untouched', len(gsent) == before and sent[-1][2] == 'switch down')
        # 그룹 메일 기준(주의 이상/위험만) -- 실제 발송 함수
        storage._dispatch_group_alert = orig_group
        orig_res, orig_send, orig_rec = storage.resolve_alert_channel, storage.send_via_channel, storage.record_email_alert
        mails = []
        storage.resolve_alert_channel = lambda name: ('CH', 'all@x.com', 'warn')
        storage.send_via_channel = lambda name, ch, dest, sev, src, msg: (mails.append((dest, sev)), (True, None))[1]
        storage.record_email_alert = lambda *a, **k: None
        try:
            storage._dispatch_group_alert({'emails': ['a@x.com', 'b@y.org'], 'minSeverity': 'crit'}, 'warn', 's', 'm')
            storage._dispatch_group_alert({'emails': ['a@x.com', 'b@y.org'], 'minSeverity': 'crit'}, 'crit', 's', 'm')
            for _ in range(50):
                if mails:
                    break
                time.sleep(0.02)
            time.sleep(0.05)
            check('GR13 group mail honours its own floor and goes only to group addresses', mails == [('a@x.com,b@y.org', 'crit')], mails)
        finally:
            storage.resolve_alert_channel, storage.send_via_channel, storage.record_email_alert = orig_res, orig_send, orig_rec
        # API + 권한
        storage.create_user('ut_grp_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.create_user('ut_grp_op', 'Unittest-Pass-123!', 'OPERATOR')
        storage.create_user('ut_grp_view', 'Unittest-Pass-123!', 'VIEWER')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        adm = _zt_client('ut_grp_admin', 'ADMIN', '192.168.30.36')
        r = adm.post('/api/pc-groups', json={'name': '영업팀'}, headers=hdr)
        check('GR14 duplicate group name -> 400', r.status_code == 400 and '이미' in r.get_json()['error'], r.status_code)
        r = adm.post('/api/pc-groups', json={'name': '개발팀', 'hostPatterns': 'DEV-*'}, headers=hdr)
        check('GR15 ADMIN creates a group', r.status_code == 200 and any(g['name'] == '개발팀' for g in r.get_json()['groups']), r.status_code)
        r = adm.post('/api/pc-groups/preview', json={'cidrs': '10.1.3.0/24'}, headers=hdr)
        check('GR16 preview counts PCs that the rule would take', r.status_code == 200 and r.get_json()['count'] >= 0, r.get_json())
        op = _zt_client('ut_grp_op', 'OPERATOR', '192.168.30.36')
        r = op.post('/api/pc-groups', json={'name': '운영자가 만든'}, headers=hdr)
        check('GR17 OPERATOR cannot create groups', r.status_code == 403, r.status_code)
        r = op.post('/api/pc-groups/assign', json={'ids': [c], 'groupId': g_sales}, headers=hdr)
        check('GR18 OPERATOR assigns PCs', r.status_code == 200 and r.get_json()['count'] == 1 and storage.load_pc_agent(c)['group_id'] == g_sales)
        r = op.post('/api/pc-groups/assign', json={'ids': [c], 'groupId': 99999}, headers=hdr)
        check('GR19 unknown group -> 400', r.status_code == 400)
        vw = _zt_client('ut_grp_view', 'VIEWER', '192.168.30.36')
        r = vw.get('/api/pc-groups')
        j = r.get_json()
        check('GR20 VIEWER sees groups with PC counts', r.status_code == 200 and sum(g['total'] for g in j['groups']) + j['ungrouped']['total'] == 4, j)
        check('GR21 VIEWER cannot assign', vw.post('/api/pc-groups/assign', json={'ids': [c], 'groupId': None}, headers=hdr).status_code == 403)
        r = vw.get('/api/pc-security')
        check('GR22 PC security list carries each PC\'s group', all('group' in p for p in r.get_json()['pcs']))
    finally:
        storage._dispatch_alert, storage._dispatch_group_alert = orig_dispatch, orig_group
        storage.DB_PATH = orig_path
        pc_groups.invalidate()
        shutil.rmtree(test_dir, ignore_errors=True)


def test_agent_tray():
    """서버 에이전트 상태 아이콘: 상태 판정/메뉴 내용/status.json 기록 -- 에이전트 동작과 분리."""
    import agent_tray
    now = 1_800_000_000.0
    base = {'server': 'http://192.168.30.36:5057', 'version': '1.7.0', 'hostname': 'SRV1', 'lastOkAt': now - 3,
            'updatedAt': now - 2, 'cpu': 10, 'mem': 50, 'disk': 60, 'disks': [{'mount': 'C:\\', 'usedPct': 60, 'freeGB': 40}]}
    check('TR1 recent successful report -> ok (green)', agent_tray.tray_state(base, now) == 'ok')
    check('TR2 CPU/mem/disk >= 90% -> warn (yellow)', agent_tray.tray_state(dict(base, mem=93), now) == 'warn')
    check('TR3 no successful report for over a minute -> crit (connection lost)',
          agent_tray.tray_state(dict(base, lastOkAt=now - 120), now) == 'crit' and agent_tray.tray_state(dict(base, lastOkAt=None), now) == 'crit')
    check('TR4 agent stopped writing status (or no file) -> down (grey)',
          agent_tray.tray_state(dict(base, updatedAt=now - 600), now) == 'down' and agent_tray.tray_state(None, now) == 'down')
    lines = agent_tray.menu_lines(dict(base, lastError='timed out', lastErrorAt=now - 1, lastOkAt=now - 200), now)
    check('TR5 menu shows state, target server, last success, current error, usage, disks, version',
          lines[0].endswith('InfraSight 연결 끊김') and any('192.168.30.36' in l for l in lines) and any('timed out' in l for l in lines)
          and any('CPU 10%' in l for l in lines) and any('C:' in l and '여유 40GB' in l for l in lines) and any('1.7.0' in l for l in lines), lines)
    check('TR6 old error hidden once a later report succeeded',
          not any('오류' in l for l in agent_tray.menu_lines(dict(base, lastError='x', lastErrorAt=now - 100), now)))
    check('TR7 dashboard link: report port 5057 -> https :8443', agent_tray.dashboard_url('http://192.168.30.36:5057') == 'https://192.168.30.36:8443/'
          and agent_tray.dashboard_url('') is None)
    check('TR8 tooltip fits the 127-char tray limit', len(agent_tray.tooltip(dict(base, hostname='x' * 300), now)) <= 127)
    dib = agent_tray.icon_dib('ok')
    check('TR9 icon image is a 32x32 32-bit DIB with mask', len(dib) == 40 + 32 * 32 * 4 + 4 * 32 and dib[:4] == (40).to_bytes(4, 'little'))
    # 에이전트 쪽: status.json 기록 (몇 초에 한 번, 실패해도 예외 없음)
    d = tempfile.mkdtemp(prefix='infrasight_tray_')
    orig_dir, orig_last = agent._agent_install_dir, agent._STATUS_LAST_WRITE
    agent._agent_install_dir = lambda: d
    agent._STATUS_LAST_WRITE = 0.0
    try:
        st = agent.status_from_payload({'server': 's'}, {'cpu': 5, 'mem': 6, 'disk': 7, 'disks': [{'mount': 'C:\\', 'total': 100, 'used': 30, 'pct': 30}]})
        check('TR10 report reduced to what the icon shows (free GB computed)', st['disks'][0] == {'mount': 'C:\\', 'usedPct': 30, 'freeGB': 70}, st)
        w1 = agent.write_local_status(st, now=1000.0)
        w2 = agent.write_local_status(st, now=1002.0)
        w3 = agent.write_local_status(st, now=1006.0)
        saved = json.load(open(agent.local_status_path(), encoding='utf-8'))
        check('TR11 status.json written at most every 5 s, with updatedAt', (w1, w2, w3) == (True, False, True) and saved['updatedAt'] == 1006.0)
        check('TR12 status from a failed sample (no payload) keeps previous values', agent.status_from_payload({'cpu': 1}, None) == {'cpu': 1})
        agent._agent_install_dir = lambda: os.path.join(d, 'no\0such')
        agent._STATUS_LAST_WRITE = 0.0
        check('TR13 unwritable status path never raises', agent.write_local_status({'a': 1}) is False)
    finally:
        agent._agent_install_dir, agent._STATUS_LAST_WRITE = orig_dir, orig_last
        shutil.rmtree(d, ignore_errors=True)
    check('TR14 tray copy has its own exe name -- not counted as a running agent (duplicate check is by InfraSightAgent.exe)',
          agent.TRAY_EXE_NAME.lower() != 'infrasightagent.exe')
    orig_mode = agent.AGENT_MODE
    try:
        agent.AGENT_MODE = 'pc'
        check('TR15 PC mode installs no tray (decided separately for 500 user PCs)', agent.install_tray() is False)
    finally:
        agent.AGENT_MODE = orig_mode
    r = __import__('subprocess').run([sys.executable, 'agent.py', '--help'], capture_output=True, text=True, encoding='utf-8', errors='replace')
    check('TR16 --tray option exists', '--tray' in r.stdout)


def test_pc_tray():
    """PC 상태 아이콘: 그룹별 켬/끔(기본 끔), 보고 응답에 아이콘 여부+보안 요약, PC 모드 표시."""
    from collector import pc_groups, pc_security
    import agent_tray
    test_dir = tempfile.mkdtemp(prefix='infrasight_pctray_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'pctray.db')
    pc_groups.invalidate()
    try:
        storage.init_db()
        check('PT1 default is OFF (no icon on 500 PCs until an admin turns it on)', pc_groups.tray_default() is False)
        g_it = storage.pc_group_save(None, pc_groups.normalize({'name': 'IT팀', 'hostPatterns': 'IT-*', 'tray': '1'}))
        g_off = storage.pc_group_save(None, pc_groups.normalize({'name': '영업', 'hostPatterns': 'SALES-*', 'tray': '0'}))
        storage.pc_group_save(None, pc_groups.normalize({'name': '총무', 'hostPatterns': 'GA-*', 'tray': 'inherit'}))
        pc_groups.invalidate()
        f = lambda host: pc_groups.tray_for(None, '10.0.0.1', host)
        check('PT2 group ON shows, group OFF hides, inherit/no group follow default (off)',
              (f('IT-01'), f('SALES-01'), f('GA-01'), f('X-01')) == (True, False, False, False))
        pc_groups.set_tray_default(True)
        check('PT3 default ON: inherit/no-group PCs show, group OFF still hidden',
              (f('IT-01'), f('SALES-01'), f('GA-01'), f('X-01')) == (True, False, True, True))
        check('PT4 manual assignment decides the group for the icon too', pc_groups.tray_for(g_it, '10.0.0.1', 'SALES-9') is True)
        pub = {g['name']: g['tray'] for g in pc_groups.overview([])['groups']}
        check('PT5 group list shows tray on/off/inherit', pub == {'IT팀': True, '영업': False, '총무': None}, pub)
        # 보고 응답
        storage.create_user('ut_tray_admin', 'Unittest-Pass-123!', 'ADMIN')
        pc_id = storage.enroll_pc_agent('m-t', 'IT-05', 'aa:00:00:00:00:09', 'Windows 11', 'tok-tray')
        storage.save_pc_security(pc_id, 1000, '{}', 'crit', 70, json.dumps([
            {'key': 'av', 'level': 'crit', 'title': '백신 꺼짐'}, {'key': 'x', 'level': 'info', 'title': '참고'}], ensure_ascii=False))
        c = server.app.test_client()
        r = c.post('/api/pc-agent/report', json={'token': 'tok-tray', 'ts': int(time.time() * 1000), 'hostname': 'IT-05',
                                                 'agentVersion': '1.8.0', 'net': {'ip': '10.0.0.5'}})
        j = r.get_json()
        check('PT6 report reply tells the PC to show the icon + security summary (crit/warn findings only)',
              r.status_code == 200 and j.get('tray') is True and j['security']['status'] == 'crit'
              and j['security']['findings'] == [{'level': 'crit', 'title': '백신 꺼짐'}], j)
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        adm = _zt_client('ut_tray_admin', 'ADMIN', '192.168.30.36')
        r = adm.put('/api/pc-groups/tray-default', json={'enabled': False}, headers=hdr)
        check('PT7 ADMIN changes the default', r.status_code == 200 and r.get_json()['trayDefault'] is False)
        r = adm.put(f'/api/pc-groups/{g_it}', json={'name': 'IT팀', 'hostPatterns': 'IT-*', 'tray': '0'}, headers=hdr)
        pc_groups.invalidate()
        r = c.post('/api/pc-agent/report', json={'token': 'tok-tray', 'ts': int(time.time() * 1000) + 1, 'hostname': 'IT-05',
                                                 'agentVersion': '1.8.0', 'net': {'ip': '10.0.0.5'}})
        check('PT8 turning the group off is sent on the next report', r.get_json().get('tray') is False)
        pc_security.reassess_all()
        check('PT9 tray summary follows re-judged status (cache keyed on content, not only time)',
              pc_security.tray_summary(pc_id)['status'] == storage.load_pc_security(pc_id)['status'])
    finally:
        storage.DB_PATH = orig_path
        pc_groups.invalidate()
        shutil.rmtree(test_dir, ignore_errors=True)
    # 아이콘 (PC 모드)
    now = 1_800_000_000.0
    pc = {'mode': 'pc', 'server': 'http://192.168.30.36:5057', 'version': '1.8.0', 'hostname': 'IT-05', 'failSec': 180,
          'lastOkAt': now - 90, 'updatedAt': now - 3, 'cpu': 10, 'mem': 40, 'disk': 50, 'agentExe': 'C:\\x\\InfraSightAgent.exe',
          'security': {'status': 'good', 'findings': [], 'checkedAt': (now - 3600) * 1000},
          'net': {'adapter': 'Wi-Fi', 'wifiSignal': 80, 'gwMs': 2.0, 'inetMs': 30.0, 'inetOk': True}, 'tray': True}
    check('PT10 PC: 90 s since the last 1-minute report is still connected (3-minute rule)', agent_tray.tray_state(pc, now) == 'ok')
    bad = dict(pc, security={'status': 'crit', 'findings': [{'level': 'crit', 'title': '백신 꺼짐'}], 'checkedAt': now * 1000})
    check('PT11 PC security crit -> red with the problem in the label', agent_tray.tray_state(bad, now) == 'crit'
          and agent_tray.state_label(bad, now) == '보안 점검 위험 1건')
    lines = agent_tray.menu_lines(bad, now)
    check('PT12 PC menu lists findings and network (Wi-Fi signal, gateway, internet)',
          any('[위험] 백신 꺼짐' in l for l in lines) and any('신호 80%' in l and '게이트웨이 2.0ms' in l for l in lines), lines)
    check('PT13 PC: over 3 minutes without a report -> connection lost', agent_tray.state_label(dict(pc, lastOkAt=now - 400), now) == 'InfraSight 연결 끊김')
    st = agent.pc_status_from_report({}, {'cpu': {'avg': 12.0}, 'mem': {'pct': 55}, 'disk': {'sysFreePct': 30.0, 'sysFreeGB': 70.5},
                                         'net': {'adapter': 'Ethernet', 'linkMbps': 1000, 'wifi': None}, 'lat': {'gwMs': 1.0, 'inetOk': True}})
    check('PT14 agent maps the PC report to icon values (disk used = 100 - free)',
          st['disk'] == 70.0 and st['disks'][0]['freeGB'] == 70.5 and st['net']['adapter'] == 'Ethernet' and st['net']['wifiSignal'] is None, st)
    calls = []
    orig_i, orig_u, orig_e = agent.install_tray, agent.uninstall_tray, agent.tray_exe_path
    agent.install_tray = lambda allow_pc=False: calls.append(('install', allow_pc))
    agent.uninstall_tray = lambda: calls.append(('uninstall',))
    agent.tray_exe_path = lambda: os.path.join(tempfile.gettempdir(), 'no-such-tray.exe')
    try:
        a = agent.apply_tray_setting(True, None)
        a = agent.apply_tray_setting(True, a)
        a = agent.apply_tray_setting(False, a)
        check('PT15 tray applied only when the server setting changes (install with allow_pc, no repeated work)',
              calls == [('install', True)] and a is False, calls)
    finally:
        agent.install_tray, agent.uninstall_tray, agent.tray_exe_path = orig_i, orig_u, orig_e
    src = open('agent_tray.py', encoding='utf-8').read()
    check('PT16 no balloon pop-ups on user PCs (PC mode skips notifications)', "st.get('mode') == 'pc'" in src and 'pass' in src)


def test_agent_uninstaller_matches_agent():
    """제거 파일(uninstall-agent.ps1)이 에이전트가 만드는 작업/프로그램을 빠짐없이 지우는지 (이름이 어긋나면 실패)."""
    src = open('uninstall-agent.ps1', encoding='utf-8-sig').read()
    tasks = re.search(r"\$taskNames = @\(([^)]*)\)", src)
    procs = re.search(r"\$procNames = @\(([^)]*)\)", src)
    tasks = set(re.findall(r"'([^']+)'", tasks.group(1))) if tasks else set()
    procs = set(re.findall(r"'([^']+)'", procs.group(1))) if procs else set()
    check('UA1 uninstaller removes exactly the agent and tray tasks (never the InfraSight server ones)',
          tasks == {agent.STARTUP_TASK_NAME, agent.TRAY_TASK_NAME}, tasks)
    check('UA2 uninstaller stops exactly the agent and tray programs',
          procs == {'InfraSightAgent', agent.TRAY_EXE_NAME[:-4]}, procs)
    elevated = src[src.index('$cmd = '):src.index('Start-Process powershell')]
    check('UA3 the elevated step covers the same tasks and programs', all(n in elevated for n in tasks | procs))
    check('UA4 leftovers are reported with exit code 2, not as finished', '$exitCode = 2' in src and 'exit $exitCode' in src)


def test_audit_log_pages():
    """감사 로그 번호 페이지: 전체 건수와 offset으로 빠짐·겹침 없이 나뉘고, ADMIN만 볼 수 있다."""
    test_dir = tempfile.mkdtemp(prefix='infrasight_auditpg_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'auditpg.db')
    try:
        storage.init_db()
        storage.create_user('ut_aud_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.create_user('ut_aud_oper', 'Unittest-Pass-123!', 'OPERATOR')
        conn = storage.get_db()
        conn.execute('DELETE FROM audit_log')
        conn.executemany('INSERT INTO audit_log(username,action,target,ts,source_ip,details) VALUES (?,?,?,?,?,?)',
                         [('u', 'LOGIN' if i % 2 else 'LOGOUT', None, 1000 + i, '10.0.0.1', str(i)) for i in range(37)])
        conn.commit()
        conn.close()
        c = _zt_client('ut_aud_admin', 'ADMIN', '192.168.30.36')
        pages = [c.get(f'/api/audit-log?limit=15&offset={o}').get_json() for o in (0, 15, 30, 45)]
        got = [e['details'] for p in pages for e in p['entries']]
        check('AL1 pages cover every record once, newest first', got == [str(i) for i in range(36, -1, -1)], got)
        check('AL2 page sizes 15/15/7/0 and total on every page',
              [len(p['entries']) for p in pages] == [15, 15, 7, 0] and {p['total'] for p in pages} == {37})
        j = c.get('/api/audit-log?limit=5&action=LOGIN').get_json()
        check('AL3 total follows the action filter', j['total'] == 18 and len(j['entries']) == 5, j['total'])
        check('AL4 bad or negative offset falls back to the first page',
              c.get('/api/audit-log?limit=1&offset=-5').get_json()['entries'][0]['details'] == '36'
              and c.get('/api/audit-log?limit=1&offset=abc').get_json()['entries'][0]['details'] == '36')
        check('AL5 OPERATOR still cannot read the audit log',
              _zt_client('ut_aud_oper', 'OPERATOR', '192.168.30.36').get('/api/audit-log').status_code == 403)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_overview_pc_card():
    """전체 현황 PC 카드 API: 개수 요약과 손볼 PC 몇 대만 작게 내려준다."""
    from collector import pc_security
    test_dir = tempfile.mkdtemp(prefix='infrasight_ovpc_')
    orig_path, orig_ov = storage.DB_PATH, pc_security.overview
    storage.DB_PATH = os.path.join(test_dir, 'ovpc.db')
    try:
        storage.init_db()
        storage.create_user('ut_ov_view', 'Unittest-Pass-123!', 'VIEWER')
        c = _zt_client('ut_ov_view', 'VIEWER', '192.168.30.36')
        j = c.get('/api/pc-agents/overview').get_json()
        check('OP1 no PCs: zero counts, empty list', j['total'] == 0 and j['offline'] == 0 and j['attention'] == [], j)

        def pc(n, st, on, fs=()):
            return {'id': n, 'hostname': n, 'user': 'u', 'ip': '10.0.0.1', 'online': on, 'status': st,
                    'findings': [{'level': lv, 'title': title, 'key': 'k'} for lv, title in fs], 'facts': {'os': 'x'}}
        pcs = [pc('C-OFF', 'crit', False, [('crit', '백신 꺼짐')]), pc('C-ON', 'crit', True, [('info', '참고'), ('crit', '방화벽 꺼짐')])]
        pcs += [pc(f'W{i}', 'warn', True, [('warn', '업데이트 오래됨')]) for i in range(6)] + [pc('G', 'good', True), pc('U', 'unknown', False)]
        pc_security.overview = lambda now_ms=None: {'counts': {'total': 10, 'good': 1, 'warn': 6, 'crit': 2, 'unknown': 1},
                                                    'pcs': pcs, 'policy': {}}
        j = c.get('/api/pc-agents/overview').get_json()
        check('OP2 online/offline and security counts', (j['total'], j['online'], j['offline']) == (10, 8, 2)
              and j['security'] == {'good': 1, 'warn': 6, 'crit': 2, 'unknown': 1}, j)
        names = [p['hostname'] for p in j['attention']]
        check('OP3 only 5 PCs listed: critical first, powered-on first',
              names == ['C-ON', 'C-OFF', 'W0', 'W1', 'W2'] and j['attentionTotal'] == 8, names)
        check('OP4 problems exclude info items, raw facts not sent',
              j['attention'][0]['problems'] == ['방화벽 꺼짐'] and 'facts' not in j['attention'][0])
        check('OP5 login required', server.app.test_client().get('/api/pc-agents/overview').status_code == 401)
    finally:
        storage.DB_PATH, pc_security.overview = orig_path, orig_ov
        shutil.rmtree(test_dir, ignore_errors=True)


# ======================================================================
# GT. 제로 트러스트 가이드라인 1단계 (2026-12-20): 감사 로그 위·변조 감지 / 에이전트 통신 암호화 /
#     업데이트 서명 / 운영자 2FA·관리자 접속 허용 시간
# ======================================================================
def test_audit_chain_detects_tampering():
    import audit_chain as ac_mod
    test_dir = tempfile.mkdtemp(prefix='infrasight_chain_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'c.db')

    def sql(q, *a):
        conn = storage.get_db()
        conn.execute(q, a)
        conn.commit()
        conn.close()

    def kinds():
        return [p['kind'] for p in storage.verify_audit_chain()['problems']]
    try:
        ac_mod.reset_memory()
        storage.init_db()
        for i in range(12):
            storage.write_audit('u', f'ACT{i}', target=i, details='한글 상세', source_ip='10.0.0.1')
        r = storage.verify_audit_chain()
        check('GT1 정상 기록은 모두 통과 (숫자 target 포함)', r['ok'] and r['total'] == 12, r)
        check('GT2 화면용 조회에는 검증값이 실리지 않는다', 'chain' not in storage.load_audit_log(limit=1)[0])
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            list(ex.map(lambda i: storage.write_audit('t', f'P{i}'), range(60)))
        r = storage.verify_audit_chain()
        check('GT3 여러 요청이 동시에 기록해도 순서가 꼬이지 않는다', r['ok'] and r['total'] == 72, r)
        sql("UPDATE audit_log SET details='x' WHERE id=5")
        check('GT4 내용을 고치면 감지', kinds() == ['changed'], kinds())
        sql("UPDATE audit_log SET details='한글 상세' WHERE id=5")
        check('GT4b 원래대로면 다시 정상', storage.verify_audit_chain()['ok'])
        conn = storage.get_db()
        saved = [tuple(x) for x in conn.execute('SELECT id,username,action,target,ts,source_ip,details,chain '
                                                'FROM audit_log WHERE id IN (7,8,71,72)')]
        head = conn.execute("SELECT value FROM settings WHERE key='audit_chain_head'").fetchone()[0]
        conn.close()
        sql('DELETE FROM audit_log WHERE id IN (7,8)')
        r = storage.verify_audit_chain()
        check('GT5 중간을 지우면 어느 번호가 빠졌는지까지 감지',
              [(p['kind'], p.get('fromId'), p.get('toId')) for p in r['problems']] == [('gap', 7, 8)], r['problems'])
        ins = 'INSERT INTO audit_log(id,username,action,target,ts,source_ip,details,chain) VALUES (?,?,?,?,?,?,?,?)'
        for x in saved[:2]:
            sql(ins, *x)
        sql('DELETE FROM audit_log WHERE id IN (71,72)')
        check('GT6 마지막 기록을 지우면 감지', kinds() == ['tail'], kinds())
        for x in saved[2:]:
            sql(ins, *x)
        sql("INSERT INTO audit_log(username,action,ts) VALUES ('evil','FAKE',1)")
        check('GT7 직접 끼워 넣은 기록(검증값 없음) 감지', kinds() == ['unchained'], kinds())
        sql("DELETE FROM audit_log WHERE action='FAKE'")
        storage.write_audit('u', 'AFTER')
        sql('DELETE FROM audit_log WHERE action=?', 'AFTER')
        sql("UPDATE settings SET value=? WHERE key='audit_chain_head'", head)
        check('GT8 기준 정보를 옛 값으로 되돌려도(실행 중) 감지', kinds() == ['tail'], kinds())
        sql("DELETE FROM settings WHERE key='audit_chain_head'")
        ac_mod.reset_memory()
        storage.init_db()
        check('GT9 기준 정보를 지우고 재시작해도 조용히 새로 시작하지 않는다', 'marker' in kinds(), kinds())

        storage.check_audit_chain()
        storage.check_audit_chain()
        conn = storage.get_db()
        n = conn.execute("SELECT COUNT(*) FROM incidents WHERE category='SECURITY' AND severity='crit'").fetchone()[0]
        conn.close()
        check('GT10 이상은 이벤트(위험)로 한 번만 알린다', n == 1, n)
        storage.rebaseline_audit_chain()
        check('GT11 기준을 다시 잡으면 정상', storage.verify_audit_chain()['ok'])

        old = int((time.time() - 400 * 86400) * 1000)
        sql('UPDATE audit_log SET ts=? WHERE id<=20', old)
        storage.rebaseline_audit_chain()
        storage.run_incident_retention()
        storage.write_audit('u', 'AFTER_PRUNE')
        r = storage.verify_audit_chain()
        check('GT12 보존 기간이 지나 지운 것은 이상으로 보지 않는다', r['ok'] and r['total'] == 53, (r['total'], r['problems']))

        real_mac = ac_mod._row_mac
        ac_mod._row_mac = lambda *a: 1 / 0
        try:
            storage.write_audit('u', 'CHAIN_BROKEN')
        finally:
            ac_mod._row_mac = real_mac
        conn = storage.get_db()
        row = conn.execute("SELECT chain FROM audit_log WHERE action='CHAIN_BROKEN'").fetchone()
        conn.close()
        check('GT13 검증값 계산이 실패해도 감사 기록은 남는다', row is not None and row[0] is None)

        # 예전 버전 DB(열 없음, 기록 있음) 업그레이드
        storage.DB_PATH = os.path.join(test_dir, 'old.db')
        ac_mod.reset_memory()
        storage.init_db()
        sql('ALTER TABLE audit_log DROP COLUMN chain')
        sql("DELETE FROM settings WHERE key LIKE 'audit_chain%'")
        sql("INSERT INTO audit_log(username,action,ts) VALUES ('a','OLD1',1)")
        sql("INSERT INTO audit_log(username,action,ts) VALUES ('a','OLD2',2)")
        storage.init_db()
        storage.write_audit('a', 'NEW')
        r = storage.verify_audit_chain()
        check('GT14 예전 DB는 업그레이드 시점부터 보호', r['ok'] and r['total'] == 3 and r['baselineTs'], r)
    finally:
        ac_mod.reset_memory()
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def _test_ca(name):
    """(CA 인증서 PEM, CA 키, CA 인증서) -- 테스트용 인증 기관."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime_mod.datetime.now(datetime_mod.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime_mod.timedelta(days=1))
            .not_valid_after(now + datetime_mod.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key, cert


def _test_leaf(ca_key, ca_cert, ip):
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime_mod.datetime.now(datetime_mod.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'leaf')]))
            .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime_mod.timedelta(days=1)).not_valid_after(now + datetime_mod.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def _test_http_server(reply, certfile=None):
    """받은 요청을 기록하고 reply를 돌려주는 작은 서버 -> (서버, 받은 요청 목록)."""
    import http.server
    import ssl
    import threading
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
            got.append((self.path, json.loads(body or b'{}')))
            code, obj = reply()
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    class S(http.server.ThreadingHTTPServer):
        def handle_error(self, *a):
            pass
    srv = S(('127.0.0.1', 0), H)
    if certfile:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
    return srv, got


def test_agent_tls_transport():
    import urllib.error
    d = tempfile.mkdtemp(prefix='infrasight_tls_')
    orig_dir, orig_tls = agent._agent_install_dir, dict(agent._TLS)
    agent._agent_install_dir = lambda: os.path.join(d, 'agent')
    fresh = lambda: agent._TLS.update(loaded=False, cfg=None, ctx=None, retryAt=0.0, err=None, secure=None)
    servers = []
    try:
        ca_pem, ca_key, ca_cert = _test_ca('good')
        bad_pem, bad_key, bad_cert = _test_ca('bad')
        paths = {}
        for nm, k, c, ip in (('good', ca_key, ca_cert, '127.0.0.1'), ('bad', bad_key, bad_cert, '127.0.0.1'),
                             ('other', ca_key, ca_cert, '10.1.2.3')):
            crt, key = _test_leaf(k, c, ip)
            paths[nm] = os.path.join(d, nm + '.pem')
            with open(paths[nm], 'wb') as f:
                f.write(crt + key)
        reply_s, reply_h = {'v': (200, {'ok': True, 'via': 'https'})}, {'v': (200, {'ok': True, 'via': 'http'})}
        https, got_s = _test_http_server(lambda: reply_s['v'], paths['good'])
        http_, got_h = _test_http_server(lambda: reply_h['v'])
        fake, got_f = _test_http_server(lambda: (200, {'ok': True, 'via': 'fake'}), paths['bad'])
        other, got_o = _test_http_server(lambda: (200, {'ok': True, 'via': 'other'}), paths['other'])
        servers += [https, http_, fake, other]
        base = f'http://127.0.0.1:{http_.server_port}'
        good = f'https://127.0.0.1:{https.server_port}'
        post = lambda: agent._http_post_json(base, '/r', {'token': 't', 'tls': agent.tls_report()}, timeout=5)
        fresh()
        reply_h['v'] = (200, {'ok': True, 'via': 'http', 'tls': {'url': good, 'ca': ca_pem, 'only': True}})
        check('GT20 처음에는 예전처럼 http로 보고', post()['via'] == 'http')
        c = agent._tls_cfg()
        check('GT21 응답으로 받은 정보를 저장하되 http로 온 "거부" 지시는 믿지 않는다',
              c and c['url'] == good and c['only'] is False and os.path.exists(agent._tls_path()), c)
        r = post()
        check('GT22 다음 보고부터 https', r['via'] == 'https' and agent._TLS['secure'] is True and agent._tls_cfg()['ok'], r)
        check('GT22b 보고에 실리는 지문이 서버 계산과 같다',
              got_s and agent.tls_report()['fp'] == server.agent_tls.fingerprint(good, ca_pem), got_s[:1])
        fresh()
        check('GT23 다시 시작해도 저장된 설정으로 https', post()['via'] == 'https')
        agent.tls_offer({'url': f'https://127.0.0.1:{fake.server_port}', 'ca': bad_pem, 'only': False}, False)
        check('GT24 한 번 성공한 뒤에는 http로 온 다른 인증 기관으로 바꾸지 않는다', agent._tls_cfg()['url'] == good)

        agent._tls_store({'url': f'https://127.0.0.1:{fake.server_port}', 'ca': ca_pem, 'only': False, 'ok': True})
        check('GT25 다른 기관이 만든 가짜 인증서에는 아무것도 보내지 않고 http로 이어간다',
              post()['via'] == 'http' and not got_f and 'https' in (agent._TLS['err'] or ''), agent._TLS['err'])
        n = len(got_h)
        check('GT26 실패 뒤 10분은 http만 쓴다(매번 기다리지 않게)', post()['via'] == 'http' and len(got_h) == n + 1
              and agent._TLS['retryAt'] > time.time() + 500)
        agent._tls_store({'url': f'https://127.0.0.1:{other.server_port}', 'ca': ca_pem, 'only': False, 'ok': True})
        check('GT27 주소가 다른 인증서도 거부', post()['via'] == 'http' and not got_o, agent._TLS['err'])
        agent._tls_store({'url': f'https://127.0.0.1:{fake.server_port}', 'ca': ca_pem, 'only': True, 'ok': True})
        n, failed = len(got_h), False
        try:
            post()
        except Exception:
            failed = True
        check('GT28 "거부"가 켜져 있으면 http로 돌아가지 않는다', failed and len(got_h) == n and not got_f)

        agent._tls_store({'url': good, 'ca': ca_pem, 'only': False, 'ok': True})
        reply_s['v'] = (200, {'ok': True, 'tls': {'url': good, 'ca': ca_pem, 'only': True}})
        post()
        check('GT29 https로 온 "거부" 지시는 따른다', agent._tls_cfg()['only'] is True and agent._tls_cfg()['ok'] is True)
        reply_s['v'] = (200, {'ok': True, 'tls': {'url': good, 'ca': ca_pem, 'only': False}})
        post()
        check('GT29b 서버가 풀면 다시 풀린다', agent._tls_cfg()['only'] is False)
        reply_s['v'] = (404, {'error': 'unknown token'})
        n, code = len(got_h), None
        try:
            post()
        except urllib.error.HTTPError as e:
            code = e.code
        check('GT30 서버가 거절(404 등)한 것은 http로 다시 보내지 않는다', code == 404 and len(got_h) == n)

        os.remove(agent._tls_path())
        fresh()
        reply_s['v'] = (200, {'ok': True, 'via': 'https'})
        reply_h['v'] = (403, {'error': 'tls_required', 'tls': {'url': good, 'ca': ca_pem, 'only': True}})
        try:
            post()
        except urllib.error.HTTPError:
            pass
        check('GT31 서버가 http를 거부하면 함께 온 정보로 다음 보고부터 https', post().get('via') == 'https')

        agent._TLS['retryAt'] = time.time() + 600
        try:
            post()
        except urllib.error.HTTPError:
            pass
        check('GT31b 10분 대기 중에 서버가 거부를 켜면 기다리지 않고 https로 돌아온다', post().get('via') == 'https')

        agent.tls_from_installer({'tls': {'url': 'https://1.2.3.4:8443', 'ca': ca_pem, 'only': False}})
        check('GT32 새 설치 파일을 실행하면 설치 파일의 값으로 바뀐다',
              agent._tls_cfg()['url'] == 'https://1.2.3.4:8443' and agent._tls_cfg()['ok'] is False)
        agent.tls_from_installer({'server': 'x', 'token': 'y'})
        agent.tls_offer({'url': 'http://evil', 'ca': ca_pem}, True)
        agent.tls_offer({'url': good, 'ca': '-----BEGIN CERTIFICATE-----\nxx\n-----END CERTIFICATE-----'}, True)
        check('GT33 잘못된 정보는 무시', agent._tls_cfg()['url'] == 'https://1.2.3.4:8443')
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()
        agent._agent_install_dir = orig_dir
        agent._TLS.clear()
        agent._TLS.update(orig_tls)
        shutil.rmtree(d, ignore_errors=True)


def test_agent_tls_server_side():
    at = server.agent_tls
    d = tempfile.mkdtemp(prefix='infrasight_tlss_')
    orig_path, orig_cert, orig_ip, orig_cand = storage.DB_PATH, at.CERT_DIR, storage.get_lan_ip, at._ca_candidates
    storage.DB_PATH = os.path.join(d, 's.db')
    try:
        storage.init_db()
        storage.get_lan_ip = lambda: '192.168.30.36'
        at.CERT_DIR = os.path.join(d, 'certs')
        at._ca_candidates = lambda: [os.path.join(d, 'wrong.pem'), os.path.join(d, 'rootCA.pem')]
        os.makedirs(at.CERT_DIR)
        at.reset_cache()
        check('GT40 인증서가 없으면 암호화 통신을 안내하지 않는다 (예전처럼 동작)', at.info()[0] is None and at.embed() is None)
        ca_pem, ca_key, ca_cert = _test_ca('good')
        wrong_pem = _test_ca('good')[0]
        crt, _ = _test_leaf(ca_key, ca_cert, '192.168.30.36')
        for p, b in (('rootCA.pem', ca_pem.encode()), ('wrong.pem', wrong_pem.encode()), ('certs/infrasight.crt', crt)):
            with open(os.path.join(d, p), 'wb') as f:
                f.write(b)
        at.reset_cache()
        i, why = at.info()
        check('GT41 실제로 이 인증서를 발급한 기관을 골라 알려준다', i and i['ca'].strip() == ca_pem.strip()
              and i['url'] == 'https://192.168.30.36:8443', why)
        storage.get_lan_ip = lambda: '192.168.30.99'
        at.reset_cache()
        check('GT42 인증서에 지금 서버 주소가 없으면 안내하지 않는다', at.info()[0] is None, at.info())
        storage.get_lan_ip = lambda: '192.168.30.36'
        at.reset_cache()

        storage.enroll_pc_agent('m1', 'GT-PC', None, 'Windows', 'tok-gt-1')
        c = server.app.test_client()

        def report(ver, tls=None, secure=False, ip='192.168.30.15'):
            body = {'token': 'tok-gt-1', 'ts': int(time.time() * 1000), 'hostname': 'GT-PC', 'agentVersion': ver}
            if tls is not None:
                body['tls'] = tls
            time.sleep(0.002)
            return c.post('/api/pc-agent/report', json=body, base_url='https://x' if secure else 'http://x',
                          environ_base={'REMOTE_ADDR': ip})
        r = report('1.8.0')
        check('GT43 예전 에이전트에게는 아무것도 더 보내지 않는다', r.status_code == 200 and 'tls' not in r.get_json(), r.get_json())
        r = report('1.9.0', {'fp': None, 'only': False, 'err': None}).get_json()
        check('GT44 1.9.0에는 주소와 인증 기관을 알려준다', r['tls']['ca'].strip() == ca_pem.strip() and r['tls']['only'] is False, r)
        r = report('1.9.0', {'fp': i['fp'], 'only': False, 'err': None}, secure=True).get_json()
        s = at.summary()
        check('GT45 이미 알고 있으면 다시 보내지 않고, 화면에 암호화로 표시',
              'tls' not in r and len(s['secure']) == 1 and not s['plain'], s)
        report('1.9.0', {'fp': i['fp'], 'only': False, 'err': 'https 연결 실패: x'})
        s = at.summary()
        check('GT46 http로 되돌아간 에이전트는 이유와 함께 표시',
              len(s['plain']) == 1 and 'https 연결 실패' in s['plain'][0]['reason'], s)

        storage.create_user('unittest_gt_admin', 'Unittest-Pass-123!', 'ADMIN')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        a = _zt_client('unittest_gt_admin', 'ADMIN', '127.0.0.1')
        r = a.put('/api/security/agent-tls', json={'require': True}, headers=hdr)
        check('GT47 아직 http인 에이전트가 있으면 바로 켜지 않고 목록을 보여준다',
              r.status_code == 409 and r.get_json()['needForce'] and not at.require_tls(), r.get_json())
        r = a.put('/api/security/agent-tls', json={'require': True, 'force': True}, headers=hdr)
        check('GT48 확인하면 켜진다', r.status_code == 200 and at.require_tls(), r.get_json())
        r = report('1.9.0', {'fp': None, 'only': False, 'err': None})
        check('GT49 켠 뒤 http 보고는 거부하고 전환 정보를 함께 준다',
              r.status_code == 403 and r.get_json()['tls']['only'] is True, r.get_json())
        r = report('1.9.0', {'fp': i['fp'], 'only': False, 'err': None}, secure=True)
        check('GT50 https 보고는 받고 http로 돌아가지 말라고 알린다', r.status_code == 200 and r.get_json()['tls']['only'] is True)
        ext = {'REMOTE_ADDR': '192.168.30.15'}
        codes = {p: c.get(p, environ_base=ext, base_url='http://x').status_code
                 for p in ('/', '/install', '/api/install/pending', '/api/agent/info', '/download/agent-source',
                           '/api/pc-agents/versions')}
        check('GT51 설치 파일 주소는 계속 열려 있고, 화면은 https로 보내고, 나머지는 막힌다',
              codes['/'] == 302 and codes['/api/pc-agents/versions'] == 403
              and all(codes[p] == 200 for p in ('/install', '/api/install/pending', '/api/agent/info', '/download/agent-source')), codes)
        loc = c.get('/api/auth/me', environ_base={'REMOTE_ADDR': '127.0.0.1'}, base_url='http://x').status_code
        check('GT52 서버 PC 자신의 http 접속(상태 확인)은 막지 않는다', loc == 401, loc)
        src = c.get('/download/installer/nope', environ_base=ext, base_url='http://x').status_code
        check('GT53 등록 장비 설치 파일 주소도 열려 있다(없는 토큰이면 404)', src == 404, src)
        cfg = json.loads(server._agent_payload(token='T'))
        check('GT54 새 설치 파일에 암호화 정보가 들어간다', cfg['token'] == 'T' and cfg['server'].startswith('http://')
              and agent._tls_valid(cfg['tls']) and cfg['tls']['only'] is True, cfg)
        acts = [e['action'] for e in storage.load_audit_log(limit=20)]
        check('GT55 설정 변경이 감사 로그에 남는다', 'AGENT_TLS_REQUIRE_CHANGED' in acts, acts)
        a.put('/api/security/agent-tls', json={'require': False}, headers=hdr)
        check('GT56 끄면 http 보고를 다시 받는다', report('1.8.0').status_code == 200)
    finally:
        storage.DB_PATH, at.CERT_DIR, storage.get_lan_ip, at._ca_candidates = orig_path, orig_cert, orig_ip, orig_cand
        at.reset_cache()
        shutil.rmtree(d, ignore_errors=True)


def test_agent_update_signature():
    import hashlib
    import agent_signing
    from collector import pc_agents
    from cryptography.hazmat.primitives.asymmetric import rsa
    check('GT60 에이전트와 서버의 공개 키가 같다', agent.UPDATE_PUBLIC_N == agent_signing.PUBLIC_N
          and agent.UPDATE_PUBLIC_E == agent_signing.PUBLIC_E and agent_signing.PUBLIC_N.bit_length() == 3072)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = key.public_key().public_numbers().n
    sha = 'ab' * 32
    sig = agent_signing.sign(key, '9.9.9', sha, 1234)
    ok = lambda *a: agent.update_signature_ok(*a, n=n)
    check('GT61 올바른 서명은 통과 (대문자 sha 포함)', ok('9.9.9', sha, 1234, sig) and ok('9.9.9', sha.upper(), '1234', sig))
    check('GT62 버전·내용·크기 중 하나라도 다르면 거부',
          not ok('9.9.8', sha, 1234, sig) and not ok('9.9.9', 'ac' * 32, 1234, sig) and not ok('9.9.9', sha, 1235, sig))
    check('GT63 서명이 없거나 망가졌거나 다른 키로 만든 것은 거부',
          not any(ok('9.9.9', sha, 1234, s) for s in (None, '', 'AAAA', 'not base64!', 'AAAA' + sig[4:]))
          and not agent.update_signature_ok('9.9.9', sha, 1234, sig))
    d = tempfile.mkdtemp(prefix='infrasight_sign_')
    orig_n, orig_path = agent_signing.PUBLIC_N, storage.DB_PATH
    storage.DB_PATH = os.path.join(d, 's.db')
    try:
        storage.init_db()
        agent_signing.PUBLIC_N = n
        exe = os.path.join(d, 'InfraSightAgent.exe')
        data = b'MZ' + 'FileVersion'.encode('utf-16-le') + b'\0\0\0\0' + '2.0.0'.encode('utf-16-le') + b'\0\0\0\0'
        with open(exe, 'wb') as f:
            f.write(data)
        pc_agents._BUILD_CACHE.clear()
        pc_agents.reset_update_offers()
        check('GT64 서명 없는 빌드: 1.8.0에는 안내, 1.9.0에는 안내하지 않음',
              pc_agents.update_offer('a', '1.8.0', exe) and pc_agents.update_offer('b', '1.9.0', exe) is None
              and pc_agents.version_summary(exe)['signed'] is False)
        h = hashlib.sha256(data).hexdigest()
        with open(exe + '.sig', 'w') as f:
            json.dump({'sig': agent_signing.sign(key, '2.0.0', h, len(data))}, f)
        pc_agents.reset_update_offers()
        o = pc_agents.update_offer('b', '1.9.0', exe)
        check('GT65 서명 파일을 놓으면 바로 인식해 서명과 함께 안내', o and ok(o['version'], o['sha256'], o['size'], o['sig']), o)
        with open(exe, 'ab') as f:
            f.write(b'tampered')
        pc_agents.reset_update_offers()
        check('GT66 서버의 exe가 바뀌면 서명이 맞지 않아 안내하지 않는다', pc_agents.update_offer('b', '1.9.0', exe) is None)

        # 에이전트 쪽: 서명이 틀리면 내려받지도 않는다
        calls = []
        saved = (agent.IS_WINDOWS, agent.installed_exe_path, agent._download_update)
        sys.frozen = True
        agent.IS_WINDOWS, agent.installed_exe_path = True, lambda: os.path.join(d, 'InfraSightAgent.exe')
        real_exe, sys.executable = sys.executable, os.path.join(d, 'InfraSightAgent.exe')
        agent._download_update = lambda *a: calls.append(a) or (0, '')
        try:
            res = agent.try_self_update('http://x', 't', {'version': '99.0.0', 'sha256': sha, 'size': 10, 'sig': sig})
            res2 = agent.try_self_update('http://x', 't', {'version': '99.0.0', 'sha256': sha, 'size': 10})
        finally:
            agent.IS_WINDOWS, agent.installed_exe_path, agent._download_update = saved
            sys.executable = real_exe
            del sys.frozen
        check('GT67 에이전트는 서명이 틀리거나 없는 업데이트를 받지 않는다',
              res is False and res2 is False and not calls and '서명' in (agent._LAST_ERROR or ''), agent._LAST_ERROR)
        agent._LAST_ERROR = None
    finally:
        agent_signing.PUBLIC_N = orig_n
        storage.DB_PATH = orig_path
        pc_agents._BUILD_CACHE.clear()
        pc_agents.reset_update_offers()
        shutil.rmtree(d, ignore_errors=True)


def test_security_policy_operator_totp_and_hours():
    import contextlib
    import io
    from datetime import datetime as dt
    f = validation.admin_time_allowed
    day = {'enabled': True, 'start': 8, 'end': 20, 'weekend': False}
    night = {'enabled': True, 'start': 22, 'end': 6, 'weekend': True}
    wed, sat = (lambda h: dt(2026, 12, 16, h, 30)), (lambda h: dt(2026, 12, 19, h, 30))
    check('GT70 낮 시간: 8~20시만, 주말 제외', [f(day, wed(h), '10.0.0.1') for h in (7, 8, 19, 20)] == [False, True, True, False]
          and not f(day, sat(10), '10.0.0.1') and f(dict(day, weekend=True), sat(10), '10.0.0.1'))
    check('GT71 자정을 넘는 시간', [f(night, wed(h), '10.0.0.1') for h in (21, 22, 3, 6)] == [False, True, True, False])
    check('GT72 꺼져 있거나 서버 PC 자신이면 항상 허용', f(dict(day, enabled=False), sat(3), '10.0.0.1')
          and f(day, sat(3), '127.0.0.1') and f(day, sat(3), '::1'))
    rejected = 0
    bads = ({'start': 8, 'end': 8}, {'start': 25, 'end': 3}, {'start': 'x', 'end': 3}, [], {'start': 0, 'end': 0})
    for bad in bads:
        try:
            validation.parse_admin_hours(bad)
        except ValueError:
            rejected += 1
    check('GT73 잘못된 시간은 거부', rejected == len(bads), rejected)
    d = tempfile.mkdtemp(prefix='infrasight_pol_')
    orig_path, orig_dt = storage.DB_PATH, server.datetime
    storage.DB_PATH = os.path.join(d, 'p.db')

    class FakeDT(dt):
        at = wed(10)

        @classmethod
        def now(cls, tz=None):
            return cls.at if tz is None else dt.now(tz)
    try:
        storage.init_db()
        server.datetime = FakeDT
        for n, role in (('unittest_gp_admin', 'ADMIN'), ('unittest_gp_op', 'OPERATOR'), ('unittest_gp_view', 'VIEWER')):
            storage.create_user(n, 'Unittest-Pass-123!', role)
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        conn = storage.get_db()
        conn.execute("UPDATE users SET totp_enabled=1, must_change_password=0 WHERE username='unittest_gp_admin'")
        conn.commit()
        conn.close()
        a = _zt_client('unittest_gp_admin', 'ADMIN', '192.168.30.36')
        op = _zt_client('unittest_gp_op', 'OPERATOR', '192.168.30.36')
        put = lambda **k: a.put('/api/security/policy', json=dict({'requireAdminTotp': True, 'adminAllowedNetworks': ''}, **k), headers=hdr)
        p = storage.get_security_policy()
        check('GT74 새 정책의 기본값은 모두 꺼짐', p['requireOperatorTotp'] is False and p['adminHours']['enabled'] is False, p)
        r = put(requireAdminTotp=False, requireOperatorTotp=True)
        check('GT75 운영자만 의무화할 수는 없다', r.status_code == 400, r.get_json())
        before = op.post('/api/incidents/999999/ack', json={}, headers=hdr).status_code
        r = put(requireOperatorTotp=True)
        after = op.post('/api/incidents/999999/ack', json={}, headers=hdr)
        check('GT76 켜면 2FA 미등록 운영자의 변경 작업이 막히고 조회는 된다', r.status_code == 200 and before == 200
              and after.status_code == 403 and after.get_json()['error'] == 'totp_enrollment_required'
              and op.get('/api/auth/me').status_code == 200, (before, after.status_code))
        r = a.get('/api/security/policy').get_json()
        check('GT77 2FA 미등록 운영자를 화면에 알려준다', r['operatorsWithoutTotp'] == ['unittest_gp_op'], r)
        put()
        check('GT78 예전 화면(새 항목을 안 보냄)에서 저장해도 새 설정이 꺼지지 않는다',
              storage.get_security_policy()['requireOperatorTotp'] is True)

        r = put(adminHours=dict(day, start=12, end=20))
        check('GT79 지금이 허용 시간이 아니면 저장 거부(스스로 잠기지 않게)', r.status_code == 400
              and not storage.get_security_policy()['adminHours']['enabled'], r.get_json())
        r = put(adminHours=day)
        check('GT80 허용 시간 저장', r.status_code == 200 and storage.get_security_policy()['adminHours'] == day, r.get_json())
        c = server.app.test_client()
        conn = storage.get_db()
        conn.execute('UPDATE users SET totp_enabled=0')
        conn.commit()
        conn.close()
        login = lambda u, ip: c.post('/api/auth/login', json={'username': u, 'password': 'Unittest-Pass-123!'},
                                     environ_base={'REMOTE_ADDR': ip})
        ok_day = login('unittest_gp_admin', '192.168.30.36').status_code
        FakeDT.at = wed(21)
        r = a.get('/api/auth/me')
        check('GT81 허용 시간이 끝나면 열려 있던 관리자 세션도 끊긴다',
              r.status_code == 401 and r.get_json()['error'] == 'admin_time_not_allowed', r.get_json())
        codes = (ok_day, login('unittest_gp_admin', '192.168.30.36').status_code, login('unittest_gp_admin', '127.0.0.1').status_code,
                 login('unittest_gp_op', '192.168.30.36').status_code)
        check('GT82 밤에는 관리자 로그인만 막고, 서버 PC와 운영자는 된다', codes == (200, 403, 200, 200), codes)
        acts = [e['action'] for e in storage.load_audit_log(limit=50)]
        check('GT83 막힌 시도가 감사 로그에 남는다', acts.count('ADMIN_TIME_BLOCKED') == 2, acts)
        FakeDT.at = wed(10)
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ops'))
        import reset_security_policy
        with contextlib.redirect_stdout(io.StringIO()):
            reset_security_policy.main()
        p = storage.get_security_policy()
        check('GT84 비상 해제 도구가 새 정책도 모두 끈다',
              not (p['requireAdminTotp'] or p['requireOperatorTotp'] or p['adminHours']['enabled']), p)
        r = _zt_client('unittest_gp_admin', 'ADMIN', '192.168.30.36').get('/api/audit-log/integrity').get_json()
        check('GT85 감사 로그 확인 API', r['ok'] and '정상' in r['message'], r)
    finally:
        server.datetime = orig_dt
        storage.DB_PATH = orig_path
        shutil.rmtree(d, ignore_errors=True)


def test_reset_admin_2fa_tool():
    """ops/reset_admin_2fa.py: 서버 PC에서만 쓰는 관리자 2FA 비상 초기화."""
    import builtins
    import contextlib
    import io
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ops'))
    import reset_admin_2fa as tool
    d = tempfile.mkdtemp(prefix='infrasight_r2fa_')
    orig_path, orig_input, orig_alert = storage.DB_PATH, builtins.input, storage._dispatch_alert
    orig_audit, sent = storage.write_audit, []

    def run(args, typed=None):
        def fake_input(prompt=''):
            if typed is None:
                raise EOFError
            return typed
        builtins.input = fake_input
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tool.main(args)
        return code, out.getvalue()

    def state(name):
        u = storage.get_user_by_username(name)
        conn = storage.get_db()
        n = conn.execute('SELECT COUNT(*) FROM totp_recovery_codes WHERE user_id=?', (u['id'],)).fetchone()[0]
        conn.close()
        return u['totp_enabled'], storage.get_credential(f"user:{u['id']}", 'totp_secret'), n, u['session_version']

    try:
        storage.DB_PATH = os.path.join(d, 'none.db')
        code, out = run(['a'])
        check('RF1 DB가 없으면 멈추고 새로 만들지 않는다', code == 1 and not os.path.exists(storage.DB_PATH), out)
        storage.DB_PATH = os.path.join(d, 'infrasight.db')
        storage.init_db()
        storage._dispatch_alert = lambda *a, **k: sent.append(a)
        for n, role in (('rf_admin', 'ADMIN'), ('rf_admin2', 'ADMIN'), ('rf_op', 'OPERATOR')):
            storage.create_user(n, 'Unittest-Pass-123!', role)
        for n in ('rf_admin', 'rf_op'):
            uid = storage.get_user_by_username(n)['id']
            storage.set_credential(f'user:{uid}', 'totp_secret', 'JBSWY3DPEHPK3PXP')
            storage.generate_recovery_codes(uid)
            storage.set_user_totp_enabled(uid, True)
        start, op_start = state('rf_admin'), state('rf_op')
        code, out = run([])
        check('RF2 계정 이름 없이 실행하면 관리자 목록만 보여준다', code == 0 and 'rf_admin ' in out and '사용 중' in out
              and 'rf_op' not in out and state('rf_admin') == start, out)
        check('RF3 관리자가 아닌 계정은 초기화하지 않는다', run(['rf_op'], 'rf_op')[0] == 1 and state('rf_op') == op_start)
        check('RF4 2FA를 등록하지 않은 관리자는 바꿀 것이 없다', run(['rf_admin2'], 'rf_admin2')[0] == 0)
        check('RF5 확인 입력이 다르거나 없으면 바꾸지 않는다', run(['rf_admin'], 'y')[0] == 1 and run(['rf_admin'])[0] == 1
              and state('rf_admin') == start and not sent)

        def broken(*a, **k):
            raise sqlite3.OperationalError('database is locked')
        storage.write_audit = broken
        try:
            run(['rf_admin'], 'rf_admin')
            raised = False
        except sqlite3.OperationalError:
            raised = True
        storage.write_audit = orig_audit
        check('RF6 감사 로그에 기록하지 못하면 초기화하지 않는다', raised and state('rf_admin') == start)

        client = _zt_client('rf_admin', 'ADMIN', '127.0.0.1')
        alive = client.get('/api/auth/me').status_code
        code, out = run(['rf_admin'], 'rf_admin')
        after = state('rf_admin')
        check('RF7 2FA 등록과 복구 코드를 지운다', code == 0 and after[:3] == (0, None, 0), (code, after[0], after[2], out))
        check('RF8 그 계정으로 열려 있던 화면은 로그아웃된다', alive == 200 and client.get('/api/auth/me').status_code == 401, alive)
        check('RF9 다른 계정의 2FA는 그대로다', state('rf_op') == op_start)
        conn = storage.get_db()
        rows = conn.execute("SELECT target, details FROM audit_log WHERE action='TOTP_RESET_LOCAL'").fetchall()
        inc = conn.execute("SELECT message FROM incidents WHERE category='SECURITY' AND severity='crit'").fetchall()
        conn.close()
        check('RF10 감사 로그에 한 번 기록되고 위·변조 확인도 정상', len(rows) == 1 and rows[0][0] == 'rf_admin' and '서버 PC' in rows[0][1]
              and storage.verify_audit_chain()['ok'], [tuple(r) for r in rows])
        check('RF11 이벤트와 알림으로도 알린다', len(inc) == 1 and 'rf_admin' in inc[0][0] and len(sent) == 1, sent)
        r = server.app.test_client().post('/api/auth/login', json={'username': 'rf_admin', 'password': 'Unittest-Pass-123!'},
                                          environ_base={'REMOTE_ADDR': '127.0.0.1'})
        check('RF12 초기화한 뒤에는 비밀번호만으로 로그인된다', r.status_code == 200 and r.get_json().get('ok') is True, r.get_json())
    finally:
        storage.write_audit, storage._dispatch_alert, builtins.input = orig_audit, orig_alert, orig_input
        storage.DB_PATH = orig_path
        shutil.rmtree(d, ignore_errors=True)


# ======================================================================
# BV. 암호화 백업 (제로 트러스트 2단계, 2026-12-20): backup_vault.py, /api/backup/*, 새 PC 복원 스크립트
# ======================================================================
def _vault_env(d):
    """격리된 설치 폴더처럼 꾸민다 -> 되돌리는 함수."""
    import secrets_crypto
    base = os.path.join(d, 'app')
    os.makedirs(os.path.join(base, 'certs'))
    os.makedirs(os.path.join(d, 'ca'))
    saved = (storage.DB_PATH, storage.BASE_DIR, secrets_crypto._KEY_PATH, secrets_crypto._fernet, os.environ.get('CAROOT'))
    storage.DB_PATH, storage.BASE_DIR = os.path.join(base, 'infrasight.db'), base
    secrets_crypto._KEY_PATH, secrets_crypto._fernet = os.path.join(base, '.infrasight_credentials_key'), None
    os.environ['CAROOT'] = os.path.join(d, 'ca')
    for p, t in (('app/.infrasight_secret_key', 'flask-secret'), ('app/certs/infrasight.crt', 'CRT'), ('app/certs/infrasight.key', 'CRTKEY'),
                 ('ca/rootCA.pem', 'CA'), ('ca/rootCA-key.pem', 'CAKEY')):
        with open(os.path.join(d, p), 'w') as f:
            f.write(t)
    import audit_chain
    audit_chain.reset_memory()
    storage.init_db()

    def undo():
        storage.DB_PATH, storage.BASE_DIR, secrets_crypto._KEY_PATH, secrets_crypto._fernet = saved[:4]
        if saved[4] is None:
            os.environ.pop('CAROOT', None)
        else:
            os.environ['CAROOT'] = saved[4]
        audit_chain.reset_memory()
        shutil.rmtree(d, ignore_errors=True)
    return base, undo


def _vault_wait():
    import backup_vault as bv
    t = time.time()
    while bv._JOB['running'] and time.time() - t < 60:
        time.sleep(0.05)
    return bv._JOB


def test_backup_vault_file_format():
    import io
    import backup_vault as bv
    code = bv.new_recovery_code()
    raw = bv.parse_recovery_code(code)
    check('BV1 복구 코드는 소문자·띄어쓰기로 적어도 읽는다',
          len(code) == 39 and bv.parse_recovery_code(code.lower().replace('-', ' ')) == raw)
    wrong = ('', 'abcd', code[:-1], ('A' if code[0] != 'A' else 'C') + code[1:], code + 'A')
    n = 0
    for w in wrong:
        try:
            bv.parse_recovery_code(w)
        except bv.VaultError:
            n += 1
    check('BV2 한 글자라도 틀리거나 빠지면 알려준다', n == len(wrong), n)
    amb = next(c for c in (bv.new_recovery_code() for _ in range(500)) if 'O' in c and 'I' in c and 'B' in c)
    check('BV3 O/0, I/1, B/8을 헷갈려 적어도 된다',
          bv.parse_recovery_code(amb.translate(str.maketrans('OIB', '018'))) == bv.parse_recovery_code(amb))

    d = tempfile.mkdtemp(prefix='infrasight_vault_')
    try:
        dbp = os.path.join(d, 'src.db')
        conn = sqlite3.connect(dbp)
        conn.execute('CREATE TABLE devices(id, blob)')
        conn.executemany('INSERT INTO devices VALUES (?,?)', [(i, os.urandom(40000)) for i in range(80)])
        conn.commit()
        conn.close()
        keyf = os.path.join(d, 'k')
        server_key = b'server-key-bytes'
        with open(keyf, 'wb') as f:
            f.write(server_key)
        path, pub = os.path.join(d, 'a.isbak'), bv.recovery_public(code)
        with open(path, 'wb') as f:
            bv.build(f, [('infrasight.db', dbp), ('keys/.infrasight_credentials_key', keyf)], {'devices': 80}, pub, server_key, 'H', 1000)
        data = open(path, 'rb').read()
        check('BV4 여러 조각으로 나뉘고 원본 내용이 그대로 보이지 않는다',
              len(data) > 2 * bv.CHUNK and b'SQLite format' not in data and server_key not in data and raw not in data)

        def opens(blob=None, **k):
            p = path
            if blob is not None:
                p = os.path.join(d, 'x.isbak')
                with open(p, 'wb') as f:
                    f.write(blob)
            out = os.path.join(d, 'out')
            shutil.rmtree(out, ignore_errors=True)
            try:
                bv.extract(p, out, **k)
                return bv._sha256(os.path.join(out, 'infrasight.db')) == bv._sha256(dbp)
            except bv.VaultError:
                return None
        check('BV5 서버 키로도, 복구 코드만으로도 풀린다', opens(server_key=server_key) and opens(code=code)
              and opens(server_key=b'other', code=code))
        check('BV6 다른 서버 키나 다른 복구 코드로는 풀리지 않는다',
              opens(server_key=b'other') is None and opens(code=bv.new_recovery_code()) is None and opens() is None)
        hl = len(bv.MAGIC) + 4 + int.from_bytes(data[len(bv.MAGIC):len(bv.MAGIC) + 4], 'big')
        size = bv.CHUNK + 16
        chunks = [data[i:i + size] for i in range(hl, len(data), size)]
        flip = lambda i: data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
        bad = {'가운데 1비트': flip(len(data) // 2), '끝 1비트': flip(len(data) - 1), '헤더(만든 서버 이름)': data.replace(b'"host": "H"', b'"host": "X"', 1),
               '마지막 조각 삭제': data[:hl] + b''.join(chunks[:-1]), '중간에서 잘림': data[:len(data) // 2], '조각 순서 바꿈': data[:hl] + chunks[1] + chunks[0] + b''.join(chunks[2:]),
               '뒤에 덧붙임': data + b'x' * 50, '빈 파일': b'', '다른 파일': b'PK' + os.urandom(500)}
        res = {k: opens(v, server_key=server_key) for k, v in bad.items()}
        check('BV7 바꾸거나 자르거나 순서를 섞은 파일은 모두 거부', all(v is None for v in res.values()) and bad['헤더(만든 서버 이름)'] != data, res)

        ok = True
        for n in (0, 1, bv.CHUNK - 1, bv.CHUNK, bv.CHUNK + 1, 2 * bv.CHUNK):
            buf, plain = io.BytesIO(), os.urandom(n)
            w = bv._Writer(buf, pub, server_key, {})
            w.write(plain)
            w.finish()
            buf.seek(0)
            head, aad = bv.read_header(buf)
            ok = ok and io.BufferedReader(bv._Reader(buf, bv._unlock(head, server_key), aad)).read() == plain
        check('BV8 조각 크기 경계에서도 원본과 같다', ok)

        evil = os.path.join(d, 'evil.isbak')
        with open(evil, 'wb') as f:
            bv.build(f, [('../../evil.txt', keyf)], {}, pub, server_key, 'H', 1)
        with open(evil, 'rb') as f:
            blob = f.read()
        check('BV9 폴더 밖을 가리키는 이름은 거부', opens(blob, server_key=server_key) is None and not os.path.exists(os.path.join(d, '..', 'evil.txt')))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_backup_vault_server():
    import backup_vault as bv
    import secrets_crypto
    from datetime import datetime as dt
    d = tempfile.mkdtemp(prefix='infrasight_vaultsrv_')
    base, undo = _vault_env(d)
    try:
        dest = os.path.join(d, 'dest')
        storage.create_user('unittest_bv_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.create_user('unittest_bv_op', 'Unittest-Pass-123!', 'OPERATOR')
        storage.set_credential('dev:1', 'snmp_community', 'top-secret-community')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        a = _zt_client('unittest_bv_admin', 'ADMIN', '127.0.0.1')
        op = _zt_client('unittest_bv_op', 'OPERATOR', '127.0.0.1')
        nostep = _zt_client('unittest_bv_admin', 'ADMIN', '127.0.0.1', stepped_up=False)
        check('BV20 관리자만 볼 수 있다', op.get('/api/backup/status').status_code == 403 and a.get('/api/backup/status').status_code == 200)
        codes = [nostep.post('/api/backup/recovery-code', json={}, headers=hdr), nostep.put('/api/backup/config', json={}, headers=hdr),
                 nostep.post('/api/backup/restore', json={}, headers=hdr)]
        check('BV21 코드 만들기·설정·복원은 본인 확인이 필요하다', all(r.status_code == 403 and r.get_json().get('stepUp') for r in codes))
        put = lambda **k: a.put('/api/backup/config', json=dict({'dest': dest, 'keepDays': 30, 'enabled': True}, **k), headers=hdr)
        check('BV22 복구 코드 없이는 켤 수 없다', put().status_code == 400 and not bv.get_config()['enabled'])
        r = a.post('/api/backup/recovery-code', json={}, headers=hdr).get_json()
        conf = lambda c: a.post('/api/backup/recovery-code/confirm', json={'code': c}, headers=hdr)
        check('BV23 만든 코드는 다시 입력해 확인해야 쓰인다', bv.get_config()['pub'] is None and conf(bv.new_recovery_code()).status_code == 400
              and conf(r['code'].lower()).status_code == 200 and bv.status()['kid'] == r['kid'])
        conn = storage.get_db()
        dump = '\n'.join(conn.iterdump())
        conn.close()
        check('BV24 복구 코드 원문은 DB와 감사 로그 어디에도 없다', r['code'] not in dump and r['code'].replace('-', '') not in dump and r['kid'] in dump)
        bad = [base, os.path.join(base, 'backups'), 'relative', '..\\x', 'E:\\a\\..\\b', '\\\\server', '\\\\?\\C:\\x', 'E:\\a?b', '']
        check('BV25 설치 폴더 안이나 잘못된 경로는 거부', all(put(dest=x).status_code == 400 for x in bad), [x for x in bad if put(dest=x).status_code != 400])
        check('BV26 없는 드라이브·잘못된 보관 기간도 거부', put(dest='Q:\\x').status_code == 400 and put(keepDays=3).status_code == 400 and put(keepDays='x').status_code == 400)
        check('BV27 드라이브만 고르면 전용 폴더를 쓴다', bv.normalize_dest('e:', base) == 'E:\\InfraSight-Backup' and bv.normalize_dest('e:\\', base) == 'E:\\InfraSight-Backup')

        r = put()
        check('BV28 켤 때 실제로 써 보고 시험 파일은 남기지 않는다', r.status_code == 200 and os.path.isdir(dest) and os.listdir(dest) == [], r.get_json())
        check('BV29 지금 백업', a.post('/api/backup/run', json={}, headers=hdr).status_code == 200 and _vault_wait()['error'] is None, dict(bv._JOB))
        fs = a.get('/api/backup/files').get_json()['files']
        st = bv.get_state()
        check('BV30 파일 하나가 생기고 상태에 기록된다', len(fs) == 1 and fs[0]['file'] == st['lastFile'] and fs[0]['kid'] == bv.status()['kid']
              and st['lastCounts']['users'] == 2 and os.listdir(dest) == [fs[0]['file']], (fs, st))
        check('BV31 암호화 안 된 임시 사본이 남지 않는다', not [n for n in os.listdir(os.path.join(base, 'backups')) if n.startswith('.vault')])
        name = fs[0]['file']
        a.post('/api/backup/test', json={'file': name}, headers=hdr)
        check('BV32 고른 파일 복원 시험', _vault_wait()['error'] is None and bv._JOB['file'] == name, dict(bv._JOB))
        a.post('/api/backup/test', json={'file': '..\\x.isbak'}, headers=hdr)
        check('BV33 목록 밖의 이름은 거부', '이름' in (_vault_wait()['error'] or ''), dict(bv._JOB))

        # 저장이 잘못되면(디스크가 다른 내용을 돌려줌) 성공으로 치지 않는다
        real = bv._Writer._emit
        bv._Writer._emit = lambda self, data, last: real(self, data[:-1] + bytes([data[-1] ^ 1]) if last and data else data, last)
        before = bv.get_state()['lastOkAt']
        try:
            bv.start('backup', bv.run_backup)
            j = dict(_vault_wait())
        finally:
            bv._Writer._emit = real
        check('BV34 복원 시험에 실패하면 실패로 기록하고 불완전한 파일을 남기지 않는다',
              j['error'] and bv.get_state()['lastOkAt'] == before and bv.get_state()['lastError'] and os.listdir(dest) == [name], (j, os.listdir(dest)))

        # 실행 시점
        at = lambda day, h, m=0: dt(2026, 12, day, h, m).timestamp()
        check('BV35 기준 시각은 가장 최근의 03:30', bv.last_slot(at(16, 3, 29)) == at(15, 3, 30) and bv.last_slot(at(16, 3, 31)) == at(16, 3, 30))
        ran = []
        real_run, bv.run_backup = bv.run_backup, lambda *x: ran.append(1) or 'f'
        try:
            def due(last, now):
                bv._save_state(lastOkAt=int(last * 1000))
                n = len(ran)
                bv.tick(now)
                return len(ran) > n
            res = (due(at(15, 3, 35), at(16, 3, 10)), due(at(15, 3, 35), at(16, 3, 40)), due(at(16, 3, 40), at(16, 9)), due(at(14, 3, 40), at(16, 9)))
            check('BV36 하루 한 번, PC가 꺼져 있었으면 켜진 뒤 실행', res == (False, True, False, True), res)
            bv._save_config(enabled=False)
            check('BV37 꺼져 있으면 실행하지 않는다', not due(0, at(16, 9)))
            bv._save_config(enabled=True)
        finally:
            bv.run_backup = real_run

        # 실패 알림: 이틀 뒤 한 번, 복구되면 알림
        def incs():
            conn = storage.get_db()
            n = [x[0] for x in conn.execute("SELECT severity FROM incidents WHERE source='InfraSight 백업' ORDER BY id")]
            conn.close()
            return n
        cfg_dest = bv.get_config()['dest']
        bv._save_config(dest='Q:\\gone', enabledAt=1)
        bv._save_state(lastOkAt=int((time.time() - 30 * 3600) * 1000), alerted=False)
        bv.tick()
        n1 = incs()
        bv._save_state(lastOkAt=int((time.time() - 50 * 3600) * 1000))
        bv.tick()
        bv.tick()
        n2 = incs()
        stale = bv.status()['stale']
        bv._save_config(dest=cfg_dest)
        time.sleep(1.1)
        bv.tick()
        check('BV38 USB를 하루 뺀 정도는 조용히, 이틀이 넘으면 한 번만 알리고 복구도 알린다',
              n1 == [] and n2 == ['warn'] and stale and incs() == ['warn', 'info'] and not bv.status()['stale'], (n1, n2, incs(), bv.get_state()))

        # 정리 규칙
        with open(os.path.join(dest, name), 'rb') as f:
            data = f.read()
        mk = lambda host, day: f'InfraSight_{host}_2026-01-{day:02d}_000000.isbak'
        for n in [mk(bv._host(), i) for i in range(1, 6)] + [mk('OTHER', 1), 'my-photo.jpg']:
            with open(os.path.join(dest, n), 'wb') as f:
                f.write(data if n.endswith('.isbak') else b'x')
        removed = bv.prune(dest, 30, now=time.time() + 60 * 86400)
        left = os.listdir(dest)
        check('BV39 오래된 것만 지우고 최신 3개와 남의 파일은 남긴다', len([n for n in left if bv._host() in n]) == 3 and len(removed) == 4
              and mk('OTHER', 1) in left and 'my-photo.jpg' in left, (removed, left))

        # 화면에서 복원
        keep = a.post('/api/backup/run', json={}, headers=hdr) and _vault_wait() and bv.get_state()['lastFile']
        storage.create_user('unittest_bv_later', 'Unittest-Pass-123!', 'VIEWER')
        storage.set_credential('dev:1', 'snmp_community', 'changed')
        bv._save_config(keepDays=99)
        r = a.post('/api/backup/restore', json={'file': keep}, headers=hdr)
        check('BV40 화면에서 복원하면 그 시점으로 돌아가고 백업 설정은 유지된다', r.status_code == 200 and not storage.get_user_by_username('unittest_bv_later')
              and storage.get_credential('dev:1', 'snmp_community') == 'top-secret-community' and bv.get_config()['keepDays'] == 99, r.get_json())
        left = os.listdir(os.path.join(base, 'backups'))
        check('BV41 되돌릴 수 있게 복원 전 DB만 남기고 풀어 둔 사본은 지운다', left == [r.get_json()['safetyBackup']], left)
        check('BV42 복원 뒤에도 감사 로그가 정상이고 복원이 기록된다', storage.verify_audit_chain()['ok']
              and any(e['action'] == 'RESTORE_DATABASE' for e in storage.load_audit_log(limit=5)), storage.verify_audit_chain())

        secrets_crypto._KEY_PATH, secrets_crypto._fernet = os.path.join(base, 'otherkey'), None
        r = a.post('/api/backup/restore', json={'file': keep}, headers=hdr)
        check('BV43 암호 키가 다른 서버에서는 화면 복원을 막고 스크립트로 안내', r.status_code == 400 and 'ops\\restore-encrypted-backup.ps1' in r.get_json()['error'], r.get_json())
        secrets_crypto._KEY_PATH, secrets_crypto._fernet = os.path.join(base, '.infrasight_credentials_key'), None

        # 공유 폴더 비밀번호
        bv._save_config(dest='\\\\nas\\bk', user='u1', password=secrets_crypto.encrypt('share-pw'), enabled=False)
        conn = storage.get_db()
        dump = '\n'.join(conn.iterdump())
        conn.close()
        check('BV44 공유 폴더 비밀번호는 암호화해 저장하고 화면에는 주지 않는다', 'share-pw' not in dump and 'password' not in bv.status() and bv.status()['hasPassword'])
        keep_pw = put(dest='\\\\NAS\\bk\\sub', user='u1', enabled=False).status_code == 200 and secrets_crypto.decrypt(bv.get_config()['password']) == 'share-pw'
        r = put(dest='\\\\evil\\bk', user='u1', enabled=False)
        check('BV45 서버 주소를 바꾸면 저장된 비밀번호를 그대로 쓰지 않는다', keep_pw and r.status_code == 400 and '다시 입력' in r.get_json()['error'], r.get_json())
    finally:
        undo()


def test_backup_vault_new_pc_restore():
    """디스크가 통째로 사라진 상황: 백업 파일과 복구 코드만으로 새 설치에 되살린다."""
    import subprocess
    import backup_vault as bv
    repo = os.path.dirname(os.path.abspath(__file__))
    d = tempfile.mkdtemp(prefix='infrasight_vaultpc_')
    base, undo = _vault_env(d)
    d2 = tempfile.mkdtemp(prefix='infrasight_newpc_')
    try:
        storage.create_user('unittest_old_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.set_credential('dev:1', 'snmp_community', 'old-community')
        code, _ = bv.begin_recovery_code()
        bv.confirm_recovery_code(code)
        dest = os.path.join(d, 'usb')
        bv.save_config(dest, '', None, 30, True)
        path = os.path.join(dest, bv.run_backup())
        shutil.rmtree(base)                      # 예전 서버의 DB와 키가 모두 사라짐

        new = os.path.join(d2, 'new')
        os.makedirs(os.path.join(new, 'ops'))
        for n in os.listdir(repo):
            if n.endswith('.py'):
                shutil.copy(os.path.join(repo, n), new)
        shutil.copy(os.path.join(repo, 'ops', 'restore-encrypted-backup.ps1'), os.path.join(new, 'ops'))
        env = dict(os.environ, CAROOT=os.path.join(d2, 'ca'), PYTHONIOENCODING='utf-8')
        py = [sys.executable, '-B', '-c']
        subprocess.run(py + ["import storage; storage.init_db(); storage.create_user('newpc','Unittest-Pass-123!','ADMIN'); storage.set_credential('x','k','v')"],
                       cwd=new, env=env, check=True, capture_output=True)
        newkey = open(os.path.join(new, '.infrasight_credentials_key'), 'rb').read()

        def script(text, *args):
            # Read-Host는 콘솔이 필요해 -Yes로 건너뛰고, 복구 코드는 파이썬 쪽 입력으로 넣는다
            return subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', os.path.join(new, 'ops', 'restore-encrypted-backup.ps1'),
                                   '-File', path, '-NoService', '-Yes', *args], input=text.encode(), env=env, capture_output=True, timeout=90)
        wrong = '\n'.join(bv.new_recovery_code() for _ in range(3)) + '\n'
        r = script(wrong)
        check('BV60 틀린 복구 코드로는 아무것도 바뀌지 않는다', r.returncode == 1 and open(os.path.join(new, '.infrasight_credentials_key'), 'rb').read() == newkey
              and not os.path.exists(os.path.join(new, 'backups')), r.stdout[-400:])
        r = script(code + '\n')
        out = subprocess.run(py + ["import storage; print(bool(storage.get_user_by_username('unittest_old_admin')), bool(storage.get_user_by_username('newpc')), "
                                   "storage.get_credential('dev:1','snmp_community'), storage.verify_audit_chain()['ok'])"], cwd=new, env=env, capture_output=True, text=True)
        check('BV61 복구 코드로 새 PC에 사용자·장비 비밀번호까지 되살아난다', r.returncode == 0 and out.stdout.split() == ['True', 'False', 'old-community', 'True'],
              (r.stdout[-600:].decode('utf-8', 'replace'), out.stdout, out.stderr[-300:]))
        read = lambda *p: open(os.path.join(d2, *p)).read()
        check('BV62 인증서와 로컬 인증 기관도 함께 돌아온다', read('new', 'certs', 'infrasight.crt') == 'CRT' and read('ca', 'rootCA-key.pem') == 'CAKEY')
        left = os.listdir(os.path.join(new, 'backups'))
        kept = [n for n in left if n.startswith('before-restore-')]
        check('BV63 새 PC에 있던 자료는 따로 보관하고 풀어 둔 사본은 지운다', len(left) == 1 and len(kept) == 1
              and os.path.exists(os.path.join(new, 'backups', kept[0], 'infrasight.db')), left)
        # 중간에 실패하면 원래대로
        with open(os.path.join(new, 'secrets_crypto.py'), 'a') as f:
            f.write("\nraise RuntimeError('unittest')\n")
        with open(os.path.join(new, 'certs', 'infrasight.crt'), 'w') as f:
            f.write('CURRENT')
        before = bv._sha256(os.path.join(new, 'infrasight.db'))
        r = script(code + '\n')
        check('BV64 바꾸는 도중 실패하면 원래 파일로 되돌린다', r.returncode == 1 and bv._sha256(os.path.join(new, 'infrasight.db')) == before
              and read('new', 'certs', 'infrasight.crt') == 'CURRENT', r.stdout[-500:].decode('utf-8', 'replace'))
    finally:
        undo()
        shutil.rmtree(d2, ignore_errors=True)


# ======================================================================
# SL. 의심 로그인 대응 (제로 트러스트 2단계, 2026-12-20): collector/login_guard.py
# ======================================================================
def test_login_guard():
    import totp
    from collector import login_guard as lg, login_watch
    test_dir = tempfile.mkdtemp(prefix='infrasight_lg_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'lg.db')
    login_watch.reset_dedup()
    lg.reset_memory()
    try:
        storage.init_db()
        pw = 'Unittest-Pass-123!'
        for u, role in (('lg_admin', 'ADMIN'), ('lg_op', 'OPERATOR'), ('lg_2fa', 'ADMIN')):
            storage.create_user(u, pw, role)
            storage.write_audit(u, 'LOGIN', source_ip='192.168.30.36')      # 전에 쓰던 위치
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        admin = _zt_client('lg_admin', 'ADMIN', '192.168.30.36')

        def browser(ip):
            c = server.app.test_client()
            c.environ_base['REMOTE_ADDR'] = ip
            return c
        login = lambda c, u: c.post('/api/auth/login', json={'username': u, 'password': pw},
                                    headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0) Chrome/140 Safari/537'})
        poll = lambda c: c.post('/api/auth/login-approval')
        me = lambda c: c.get('/api/auth/me')
        pend = lambda: admin.get('/api/security/logins').get_json()['pending']
        act = lambda rid, a, c=admin: c.post(f'/api/security/logins/{rid}/{a}', headers=hdr)
        setting = lambda **k: login_watch.set_settings(dict(login_watch.DEFAULTS, offHours=False, **k))

        check('SL1 기본은 승인 대기 없이 알림만', not login_watch.DEFAULTS['newIpVerify'] and not login_watch.DEFAULTS['offHoursVerify']
              and login_watch.DEFAULTS['ipChange'] == 'alert')
        r = login(browser('10.0.0.1'), 'lg_op')
        check('SL2 기본 설정에서는 처음 보는 위치도 바로 로그인된다', r.status_code == 200 and r.get_json().get('csrfToken'), r.get_json())

        setting(newIpVerify=True)
        new = browser('10.0.0.2')
        j = login(new, 'lg_op').get_json()
        check('SL3 처음 보는 위치는 세션을 주지 않고 확인 번호만 준다', j.get('needsApproval') and len(j['code']) == 4 and 'csrfToken' not in j
              and me(new).status_code == 401 and poll(new).get_json() == {'status': 'pending'}, j)
        p = pend()
        check('SL4 관리자 화면에 같은 번호와 위치가 보인다', len(p) == 1 and p[0]['code'] == j['code'] and p[0]['ip'] == '10.0.0.2'
              and p[0]['client'] == 'Chrome · Windows' and admin.get('/api/state').get_json()['pendingLogins'] == 1, p)
        op = _zt_client('lg_op', 'OPERATOR', '192.168.30.36')
        nostep = _zt_client('lg_admin', 'ADMIN', '192.168.30.36', stepped_up=False)
        check('SL5 승인은 관리자만, 본인 확인 후에만', act(p[0]['id'], 'approve', op).status_code == 403
              and act(p[0]['id'], 'approve', nostep).get_json().get('stepUp') and op.get('/api/security/logins').status_code == 403
              and 'pendingLogins' not in op.get('/api/state').get_json() and poll(new).get_json()['status'] == 'pending')
        with new.session_transaction() as s:
            rid = s['pending_login']
        thief = browser('10.0.0.99')
        with thief.session_transaction() as s:
            s['pending_login'] = rid
        check('SL6 승인하면 기다리던 화면만 로그인된다', act(rid, 'approve').status_code == 200 and poll(thief).status_code == 403
              and poll(new).get_json().get('username') == 'lg_op' and me(new).status_code == 200)
        with thief.session_transaction() as s:
            s['pending_login'] = rid
        thief.environ_base['REMOTE_ADDR'] = '10.0.0.2'
        check('SL7 승인은 한 번만 쓸 수 있다', poll(thief).status_code == 403 and act(rid, 'approve').status_code == 404)
        check('SL8 승인된 위치는 다음부터 아는 위치다', login(browser('10.0.0.2'), 'lg_op').get_json().get('csrfToken'))

        bad = browser('10.0.0.3')
        login(bad, 'lg_op')
        act(pend()[0]['id'], 'deny', nostep)
        r, r2 = poll(bad), login(bad, 'lg_op')
        check('SL9 거절하면 로그인되지 않고 그 위치는 한동안 다시 요청할 수 없다', r.status_code == 403 and '거절' in r.get_json()['error']
              and r2.status_code == 403 and not pend() and me(bad).status_code == 401, (r.get_json(), r2.get_json()))
        check('SL10 거절돼도 원래 쓰던 위치는 된다', login(browser('192.168.30.36'), 'lg_op').get_json().get('csrfToken'))
        r = browser('10.0.0.4').post('/api/auth/login', json={'username': 'lg_op', 'password': 'wrong'})
        check('SL11 비밀번호가 틀리면 승인 대기를 알려주지 않는다', r.status_code == 401 and not pend())
        check('SL12 서버 PC 자신은 기다리지 않는다', login(browser('127.0.0.1'), 'lg_op').get_json().get('csrfToken'))

        late = browser('10.0.0.5')
        login(late, 'lg_op')
        rid = pend()[0]['id']
        login(late, 'lg_op')
        check('SL13 다시 시도하면 앞 요청을 대신한다', len(pend()) == 1 and pend()[0]['id'] != rid)
        act(pend()[0]['id'], 'approve')
        storage.bump_session_version('lg_op')
        check('SL14 기다리는 사이 비밀번호·권한이 바뀌면 승인돼도 다시 로그인', poll(late).status_code == 403 and me(late).status_code == 401)
        login(late, 'lg_op')
        lg._PENDING[pend()[0]['id']]['created'] -= lg.PENDING_TTL + 1
        check('SL15 10분이 지나면 만료', not pend() and '시간' in poll(late).get_json()['error'])

        # 2FA 계정은 인증 코드로 이미 확인했다
        uid = storage.get_user_by_username('lg_2fa')['id']
        secret = totp.generate_secret()
        storage.set_credential(f'user:{uid}', 'totp_secret', secret)
        conn = storage.get_db()
        conn.execute('UPDATE users SET totp_enabled=1 WHERE id=?', (uid,))
        conn.commit()
        conn.close()
        c = browser('10.0.0.6')
        j = login(c, 'lg_2fa').get_json()
        r = c.post('/api/auth/totp-verify', json={'code': totp.totp_now(secret)})
        check('SL16 2FA 계정은 처음 보는 위치여도 인증 코드로 로그인된다', j.get('needsTotp') and r.status_code == 200 and me(c).status_code == 200, r.get_json())

        # 근무 시간 외 관리자
        at = lambda h, day=16: int(datetime_mod.datetime(2026, 12, day, h, 0).timestamp() * 1000)
        setting(offHoursVerify=True)
        v = login_watch.verify_reasons
        check('SL17 근무 시간 외에는 관리자만 승인 대기', v('lg_admin', 'ADMIN', '192.168.30.36', at(23)) and v('lg_admin', 'ADMIN', '192.168.30.36', at(12, 20))
              and not v('lg_admin', 'ADMIN', '192.168.30.36', at(12)) and not v('lg_op', 'OPERATOR', '192.168.30.36', at(23))
              and not v('lg_admin', 'ADMIN', '::1', at(23)))

        # 세션 끊기
        setting()
        a, b = browser('192.168.30.36'), browser('192.168.30.36')
        login(a, 'lg_op'), login(b, 'lg_op')
        ss = [s for s in admin.get('/api/security/logins').get_json()['sessions'] if s['username'] == 'lg_op']
        with a.session_transaction() as s:
            sid = s['sid']
            stolen = dict(s)
        n_ok = op.post(f'/api/security/sessions/{sid}/end', headers=hdr).status_code
        r = admin.post(f'/api/security/sessions/{sid}/end', headers=hdr)
        r2 = me(a)
        check('SL18 관리자가 고른 세션 하나만 끊긴다', n_ok in (401, 403) and r.status_code == 200 and r2.status_code == 401
              and r2.get_json()['error'] == 'session_ended_by_admin' and me(b).status_code == 200 and sid in [s['id'] for s in ss], (n_ok, r2.get_json()))

        def replay(ip, data=stolen):
            c = browser(ip)
            with c.session_transaction() as s:
                s.update(data)
            return me(c)
        lg.reset_memory()      # 서버 다시 시작
        check('SL19 끊긴 세션의 쿠키는 서버를 다시 시작해도 쓸 수 없고, 다른 세션은 이어진다', replay('192.168.30.36').status_code == 401 and me(b).status_code == 200)
        check('SL20 세션 번호가 없거나 모르는 쿠키는 거부', replay('192.168.30.36', {**stolen, 'sid': 'x'}).status_code == 401
              and replay('192.168.30.36', {k: x for k, x in stolen.items() if k != 'sid'}).status_code == 401)

        # 세션 도중 위치 변경
        audits = lambda: [e for e in storage.load_audit_log(limit=300) if e['action'] == 'SESSION_IP_CHANGED']
        n0 = len(audits())
        b.environ_base['REMOTE_ADDR'] = '10.5.5.5'
        with concurrent.futures.ThreadPoolExecutor(4) as ex:
            codes = [f.result().status_code for f in [ex.submit(me, b) for _ in range(8)]]
        b.environ_base['REMOTE_ADDR'] = '192.168.30.36'
        me(b)
        check('SL21 알림 설정: 끊지 않고 위치가 바뀔 때 한 번만 기록', set(codes) == {200} and len(audits()) == n0 + 1, (codes, len(audits()) - n0))
        setting(ipChange='end')
        with b.session_transaction() as s:
            data = dict(s)
        r = replay('10.7.7.7', data)
        check('SL22 끊기 설정: 훔친 쿠키와 원래 세션 모두 끊긴다', r.get_json()['error'] == 'session_ip_changed' and me(b).status_code == 401
              and len(audits()) == n0 + 2)
        l = browser('127.0.0.1')
        login(l, 'lg_op')
        l.environ_base['REMOTE_ADDR'] = '::1'
        check('SL23 서버 PC의 127.0.0.1과 ::1은 같은 위치', me(l).status_code == 200)
        l.post('/api/auth/logout')
        check('SL24 로그아웃한 계정은 목록에서 빠진다', not [s for s in admin.get('/api/security/logins').get_json()['sessions'] if s['username'] == 'lg_op'])

        # 정책 화면
        pol = {'requireAdminTotp': False, 'adminAllowedNetworks': ''}
        put = lambda la: admin.put('/api/security/policy', json={**pol, 'loginAlerts': la}, headers=hdr)
        r = put({'newIp': False, 'newIpVerify': True, 'ipChange': 'end'})
        s1 = login_watch.get_settings()
        put({'newIp': True})      # 새 항목을 모르는 예전 화면
        s2 = login_watch.get_settings()
        check('SL25 정책 저장: 승인을 켜면 감지도 켜지고, 예전 화면이 저장해도 유지된다', r.status_code == 200 and s1['newIp'] and s1['newIpVerify']
              and s2['newIpVerify'] and s2['ipChange'] == 'end' and put({'ipChange': 'x'}).status_code == 400, (s1, s2))
        conn = storage.get_db()
        msgs = [x[0] for x in conn.execute("SELECT message FROM incidents WHERE category='SECURITY'")]
        conn.close()
        acts = {e['action'] for e in storage.load_audit_log(limit=300)}
        check('SL26 알림과 감사 로그에 남는다', any('승인을 기다리고' in m for m in msgs) and any('세션을 끊었습니다' in m for m in msgs)
              and {'LOGIN_HELD', 'LOGIN_APPROVED', 'LOGIN_DENIED', 'LOGIN (approved)', 'SESSION_ENDED'} <= acts, (msgs, acts))

        # 새 표가 없던 때의 백업을 되돌려도 로그인할 수 있다
        bdir = os.path.join(test_dir, 'b')
        os.makedirs(bdir)
        shutil.copy(storage.backup_database(bdir), os.path.join(bdir, 'infrasight_old.db'))
        old = sqlite3.connect(os.path.join(bdir, 'infrasight_old.db'))
        old.execute('DROP TABLE login_sessions')
        old.commit()
        old.close()
        storage.restore_database(bdir, 'infrasight_old.db')
        lg.reset_memory()
        check('SL27 예전 버전 백업을 복원한 뒤에도 로그인된다', login(browser('192.168.30.36'), 'lg_op').status_code == 200)
    finally:
        storage.DB_PATH = orig_path
        login_watch.reset_dedup()
        lg.reset_memory()
        shutil.rmtree(test_dir, ignore_errors=True)


# ======================================================================
# DT. 중요 작업은 안전한 PC에서만 (제로 트러스트 2단계, 2026-12-20): collector/device_trust.py
# ======================================================================
def test_device_trust():
    from collector import device_trust as dt, login_watch, login_guard, pc_agents, pc_security
    test_dir = tempfile.mkdtemp(prefix='infrasight_dt_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'dt.db')
    latest, pc_agents._LATEST = pc_agents._LATEST, {}
    login_watch.reset_dedup()
    login_guard.reset_memory()
    pc_security.reset_alert_limiter()
    try:
        storage.init_db()
        storage.create_user('dt_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.create_user('dt_op', 'Unittest-Pass-123!', 'OPERATOR')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        now = int(time.time() * 1000)
        day = lambda n: (datetime_mod.date.today() - datetime_mod.timedelta(days=n)).isoformat()

        def posture(fw=(True, True, True), av=True):
            return {'av': [{'name': 'Defender', 'enabled': av, 'upToDate': True}], 'defender': {'rtp': av, 'sigAgeDays': 1},
                    'firewall': [{'name': n, 'enabled': e} for n, e in zip(('Domain', 'Private', 'Public'), fw)], 'lastUpdate': day(3),
                    'os': {'product': 'Windows 11 Pro', 'build': 99999, 'edition': 'Professional'}}
        pcs = {}

        def report(name, remote, p=None, claim=None, at=None):
            if name not in pcs:
                pcs[name] = storage.enroll_pc_agent('m-' + name, name, None, 'Windows 11', 'tok-' + name)
            rep = {'hostname': name, 'agentVersion': '1.9.0', 'net': {'ip': claim or remote}}
            if p is not None:
                rep['posture'] = p
            return pc_agents.ingest_report(storage.load_pc_agent(pcs[name]), rep, remote, at or now)
        report('GOOD', '10.1.0.1', posture())
        report('WARN', '10.1.0.2', posture(fw=(True, False, False)))
        report('CRIT', '10.1.0.3', posture(av=False))
        report('OLDVER', '10.1.0.4')
        st = lambda ip, **k: dt.evaluate(ip, **k)['state']
        check('DT1 접속 주소의 PC를 찾아 점검 결과로 판단한다', [st(f'10.1.0.{i}') for i in (1, 2, 3, 4, 9)] == ['good', 'warn', 'crit', 'unknown', 'unknown'],
              [dt.evaluate(f'10.1.0.{i}') for i in (1, 2, 3, 4, 9)])
        check('DT2 서버 PC 자신은 언제나 서버 PC', [st(x) for x in ('127.0.0.1', '::1', storage.get_lan_ip())] == ['server'] * 3 and st('') == 'unknown')
        report('LIAR', '10.1.0.66', posture(), claim='10.1.0.9')
        check('DT3 다른 PC의 IP라고 적어 보내도 속지 않는다', st('10.1.0.9') == 'unknown' and st('10.1.0.66') == 'good')
        check('DT4 보고가 끊기거나 점검 결과가 하루 넘으면 모르는 상태', st('10.1.0.1', now_ms=now + 10 * 60000) == 'unknown')
        report('GOOD', '10.1.0.1', at=now + 25 * 3600000)
        check('DT5 하루 넘은 점검 결과는 쓰지 않는다', st('10.1.0.1', now_ms=now + 25 * 3600000) == 'unknown')
        report('GOOD', '10.1.0.1', at=now)
        report('CRIT2', '10.1.0.1', posture(av=False))
        check('DT6 한 주소에 여러 PC면 가장 나쁜 쪽으로', st('10.1.0.1') == 'crit')
        pc_agents.forget(pcs['CRIT2'])
        t = lambda state, **k: dt.is_trusted({'state': state}, dict(dt.DEFAULTS, **k))
        check('DT7 기준 선택', t('warn') and not t('warn', level='warn') and not t('crit') and not t('unknown') and t('unknown', unknown='allow')
              and t('server', level='warn') and not t('crit', unknown='allow'))

        # 실제 작업: 사용자 만들기(중요 작업)와 조회
        cl = {ip: _zt_client('dt_admin', 'ADMIN', ip) for ip in ('10.1.0.1', '10.1.0.2', '10.1.0.3', '10.1.0.4', '10.1.0.9', '127.0.0.1')}
        n = [0]

        def make(ip, c=None):
            n[0] += 1
            return (c or cl[ip]).post('/api/users', json={'username': f'dt_u{n[0]}', 'password': 'Unittest-Pass-123!', 'role': 'VIEWER'}, headers=hdr)
        audits = lambda a: [e for e in storage.load_audit_log(limit=300) if e['action'] == a]
        check('DT8 기본은 막지 않고 알림과 기록만', make('10.1.0.3').status_code == 200 and make('10.1.0.3').status_code == 200
              and len(audits('UNTRUSTED_DEVICE')) == 1 and make('10.1.0.1').status_code == 200 and len(audits('UNTRUSTED_DEVICE')) == 1)
        dt.set_settings(dict(dt.DEFAULTS, mode='block'))
        res = {ip: make(ip).status_code for ip in cl}
        check('DT9 막기: 안전한 PC·주의·서버 PC는 되고 위험·모르는 PC는 안 된다', res == {'10.1.0.1': 200, '10.1.0.2': 200, '127.0.0.1': 200,
              '10.1.0.3': 403, '10.1.0.4': 403, '10.1.0.9': 403}, res)
        r = make('10.1.0.3').get_json()
        check('DT10 이유와 해결 방법을 알려준다', r.get('deviceBlocked') and 'CRIT' in r['error'] and '백신' in r['error'] and '서버 PC' in r['error'], r)
        check('DT11 막혀도 조회는 된다', cl['10.1.0.3'].get('/api/users').status_code == 200 and cl['10.1.0.9'].get('/api/state').status_code == 200)
        nostep = _zt_client('dt_admin', 'ADMIN', '10.1.0.3', stepped_up=False)
        r = make(None, nostep).get_json()
        check('DT12 안전하지 않은 PC에는 비밀번호를 묻지도 않는다', r.get('deviceBlocked') and not r.get('stepUp'), r)
        op = _zt_client('dt_op', 'OPERATOR', '10.1.0.9')
        check('DT13 운영자에게도 적용된다', op.post('/api/pc-agents/rotate-key', json={}, headers=hdr).status_code == 403)

        check('DT14 막히면 그 PC에 다시 점검을 요청하고, 고치면 바로 풀린다', report('CRIT', '10.1.0.3')['runCheck'] is True
              and report('CRIT', '10.1.0.3', posture()) and make('10.1.0.3').status_code == 200)
        report('CRIT', '10.1.0.3', posture(av=False))
        check('DT15 본인 확인을 통과한 세션이어도 PC가 위험해지면 막힌다', make('10.1.0.3').status_code == 403)

        # 설정
        pol = {'requireAdminTotp': False, 'adminAllowedNetworks': ''}
        put = lambda ip, **d: cl[ip].put('/api/security/policy', json={**pol, 'deviceTrust': d}, headers=hdr)
        check('DT16 막힌 PC에서는 설정도 못 바꾼다(서버 PC에서는 된다)', put('10.1.0.3', mode='off').status_code == 403
              and put('127.0.0.1', mode='off').status_code == 200 and dt.get_settings()['mode'] == 'off')
        r = put('10.1.0.2', mode='block', level='warn')
        check('DT17 저장하면 스스로 막히는 설정은 거부', r.status_code == 400 and '방화벽' in r.get_json()['error'] and dt.get_settings()['mode'] == 'off', r.get_json())
        check('DT18 잘못된 값 거부, 예전 화면이 저장해도 유지', put('127.0.0.1', mode='x').status_code == 400 and put('127.0.0.1', mode='block').status_code == 200
              and cl['127.0.0.1'].put('/api/security/policy', json=pol, headers=hdr).status_code == 200 and dt.get_settings()['mode'] == 'block')
        ss = {s['ip']: s['device'] for s in cl['127.0.0.1'].get('/api/security/logins').get_json()['sessions']}
        check('DT19 세션 목록에 PC 상태가 보인다', ss['127.0.0.1']['state'] == 'server' and ss['10.1.0.3']['state'] == 'crit' and ss['10.1.0.3']['name'] == 'CRIT'
              and cl['10.1.0.2'].get('/api/security/policy').get_json()['thisDevice']['state'] == 'warn', ss)
        conn = storage.get_db()
        msgs = [x[0] for x in conn.execute("SELECT message FROM incidents WHERE category='SECURITY'")]
        conn.close()
        check('DT20 알림과 감사 로그에 남는다', any('막았습니다' in m for m in msgs) and audits('UNTRUSTED_DEVICE_BLOCKED') and audits('DEVICE_TRUST_CHANGED'), msgs)
    finally:
        storage.DB_PATH = orig_path
        pc_agents._LATEST = latest
        pc_agents._CHECK_REQ.clear()
        login_watch.reset_dedup()
        login_guard.reset_memory()
        pc_security.reset_alert_limiter()
        shutil.rmtree(test_dir, ignore_errors=True)


# ======================================================================
# QP. 위험 PC 격리 제안 (제로 트러스트 2단계, 2026-12-20): collector/quarantine_proposals.py
# ======================================================================
def test_quarantine_proposals():
    from collector import netsec, pc_agents, pc_locator, pc_security, login_watch, login_guard, quarantine_proposals as qp, state as st
    test_dir = tempfile.mkdtemp(prefix='infrasight_qp_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'qp.db')
    saved = (pc_locator.reverse_name, netsec.server_macs, server.device_control.shutdown_interface, server.device_control.bring_up_interface, storage._dispatch_alert, pc_agents._LATEST)
    live_backup = dict(st.LIVE)
    calls, sent, fail = [], [], []

    def shut(row, prof, ifn):
        if fail:
            raise server.device_control.DeviceControlError('unittest')
        calls.append(('shut', row['id'], ifn))
    netsec.server_macs = lambda: {'aa:bb:cc:00:00:11'}       # PC17 = InfraSight 서버 PC
    pc_locator.reverse_name = lambda ip: None               # 실제 DNS에 묻지 않게
    server.device_control.shutdown_interface = shut
    server.device_control.bring_up_interface = lambda row, prof, ifn: calls.append(('up', row['id'], ifn))
    storage._dispatch_alert = lambda sev, src, msg, force=False: sent.append(msg)
    pc_agents._LATEST = {}
    pc_agents._CHECK_REQ.clear()
    for m in (login_watch.reset_dedup, login_guard.reset_memory, pc_security.reset_alert_limiter):
        m()
    try:
        storage.init_db()
        conn = storage.get_db()
        conn.execute("INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES ('sw1','net','SW-1F','snmp','10.2.0.250',NULL,'{}',0)")
        conn.commit()
        conn.close()
        st.LIVE['sw1'] = {'name': 'SW-1F', 'interfaces': [{'idx': str(i), 'name': f'1/1/{i}'} for i in range(1, 9)]}
        T0 = int(time.time() * 1000)
        H, M = 3600000, 60000
        mac = lambda i: 'aa:bb:cc:00:00:%02x' % i
        e = lambda m, idx: {'mac': m, 'ifIndex': str(idx), 'ifName': f'1/1/{idx}', 'vlanId': 30}
        storage.replace_mac_table('sw1', [e(mac(i), i) for i in range(1, 7)])
        pcs = {}

        def report(i, now, av=None, programs=(), wifi=False):
            if i not in pcs:
                pcs[i] = storage.enroll_pc_agent(f'm{i}', f'PC{i}', mac(i), 'Windows 11', f'tok{i}')
            # 무선 PC는 MAC 표기가 다른 경우까지 함께 확인
            rep = {'hostname': f'PC{i}', 'agentVersion': '1.9.0', 'net': {'ip': f'10.2.0.{i}', 'mac': mac(i).upper().replace(':', '-') if wifi else mac(i), 'adapter': 'Wi-Fi' if wifi else '이더넷'}}
            if av is not None:
                rep['posture'] = {'av': [{'name': 'Defender', 'enabled': av, 'upToDate': True}], 'firewall': [{'name': 'Private', 'enabled': True}],
                                  'lastUpdate': time.strftime('%Y-%m-%d'), 'programs': list(programs)}
            return pc_agents.ingest_report(storage.load_pc_agent(pcs[i]), rep, f'10.2.0.{i}', now)
        items = lambda now=None: {p['label']: p for p in qp.overview(now)['items']}

        # 제안이 만들어지기까지
        report(1, T0, av=False)
        report(2, T0, av=True)
        check('QP1 위험을 발견해도 바로 제안하지 않고 고칠 시간을 준다', qp.tick(T0) == 0 and not items() and qp.overview()['watching'] == 1 and not calls)
        t = T0 + 59 * M
        report(1, t)
        check('QP2 기다리는 시간 안에는 제안하지 않는다', qp.tick(t) == 0 and not items())
        t = T0 + 61 * M
        report(1, t)
        check('QP3 시간이 지나면 먼저 다시 점검을 요청한다(오래된 결과로 제안하지 않음)', qp.tick(t) == 0 and not items() and report(1, t)['runCheck'] is True)
        report(1, t + M, av=False)
        check('QP4 다시 점검해도 위험이면 제안한다', qp.tick(t + 2 * M) == 1 and list(items()) == ['PC1'] and items()['PC1']['plan']['ifName'] == '1/1/1'
              and any('PC1 PC 격리를 제안' in m and '백신' in m for m in sent), (items(), sent))
        check('QP5 제안만으로는 포트를 끄지 않고, 같은 PC를 두 번 제안하지 않는다', not calls and qp.tick(t + 7 * M) == 0 and len(items()) == 1
              and sum('제안합니다' in m for m in sent) == 1)
        report(1, t + 8 * M, av=True)
        qp.tick(t + 9 * M)
        check('QP6 고치면 제안이 저절로 사라진다', not items() and qp.overview()['history'][0]['status'] == 'resolved'
              and not storage.has_open_incident('pc:' + pcs[1], qp.EVENT_TYPE))
        report(3, T0, av=False)
        qp.tick(T0)
        report(17, T0, av=False)
        qp.tick(T0)
        check('QP7a InfraSight 서버 PC 자신은 제안하지 않는다', qp.overview()['watching'] == 1, qp.overview()['watching'])
        check('QP7 꺼진 PC는 제안하지 않는다', qp.tick(T0 + 5 * H) == 0 and not items())
        report(3, int(time.time() * 1000), av=True)     # 아래부터는 실제 시각을 쓰므로 PC3이 섞이지 않게

        # 화면에서 승인
        def propose(*ids, **k):
            for i in ids:
                report(i, now_ms := int(time.time() * 1000), av=False, **k)
            conn = storage.get_db()
            qp.tick(now_ms)
            conn.execute("UPDATE quarantine_proposals SET since=since-? WHERE status='watching'", (2 * H,))
            conn.commit()
            conn.close()
            n = qp.tick(now_ms)
            return {p['label']: p for p in qp.overview()['items']}, n
        conn = storage.get_db()
        conn.execute('DELETE FROM quarantine_proposals')
        conn.commit()
        conn.close()
        for u, r in (('qp_admin', 'ADMIN'), ('qp_op', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        lan = storage.get_lan_ip()
        a, op = _zt_client('qp_admin', 'ADMIN', lan), _zt_client('qp_op', 'OPERATOR', lan)
        nostep = _zt_client('qp_admin', 'ADMIN', lan, stepped_up=False)
        post = lambda c, pid, act, **b: c.post(f'/api/netsec/proposals/{pid}/{act}', json=b, headers=hdr)
        it, n = propose(1)
        pid = it['PC1']['id']
        plan = post(a, pid, 'preview').get_json()
        ok = {'deviceId': plan['deviceId'], 'ifName': plan['ifName'], 'otherMacs': plan['otherMacs']}
        check('QP8 운영자는 볼 수만 있고, 승인은 본인 확인 후에만', n == 1 and op.get('/api/netsec/proposals').status_code == 200
              and post(op, pid, 'approve', **ok).status_code == 403 and post(op, pid, 'dismiss', period='1d').status_code == 403
              and post(nostep, pid, 'approve', **ok).get_json().get('stepUp') and not calls)
        check('QP9 관리자에게만 제안 수를 알린다', a.get('/api/state').get_json()['quarantineProposals'] == 1 and 'quarantineProposals' not in op.get('/api/state').get_json())
        r1 = post(a, pid, 'approve', **dict(ok, ifName='1/1/9'))
        storage.replace_mac_table('sw1', [e(mac(i), i) for i in range(1, 7)] + [e('aa:bb:cc:00:00:99', 1)])
        r2 = post(a, pid, 'approve', **ok)
        check('QP10 확인한 뒤 포트나 같은 포트의 기기가 바뀌면 끄지 않는다', r1.status_code == 409 and r2.status_code == 409 and not calls and len(items()) == 1, (r1.get_json(), r2.get_json()))
        storage.replace_mac_table('sw1', [e(mac(i), i) for i in range(1, 7)])
        fail.append(1)
        r = post(a, pid, 'approve', **ok)
        fail.clear()
        check('QP11 포트를 못 끄면 제안이 그대로 남는다', r.status_code == 400 and items()['PC1']['status'] == 'open' and not storage.quarantine_active_for(mac=mac(1)))
        with concurrent.futures.ThreadPoolExecutor(4) as ex:
            clients = [_zt_client('qp_admin', 'ADMIN', lan) for _ in range(4)]
            codes = sorted(f.result().status_code for f in [ex.submit(post, c, pid, 'approve', **ok) for c in clients])
        q = storage.quarantine_active_for(mac=mac(1))
        check('QP12 승인하면 포트를 한 번만 끄고 격리로 기록한다', codes == [200, 404, 404, 404] and calls == [('shut', 'sw1', '1/1/1')] and q and '백신' in q['reason']
              and not items() and qp.overview()['history'][0]['status'] == 'approved', (codes, calls, q))
        check('QP13 격리 중인 PC는 다시 제안하지 않는다', propose(1)[1] == 0 and not items())
        r = a.post(f"/api/netsec/quarantine/{q['id']}/release", json={'approve': True}, headers=hdr)
        check('QP14 해제는 기존 격리와 같다', r.status_code == 200 and calls[-1] == ('up', 'sw1', '1/1/1'))
        qp.tick()
        w0 = qp.overview()['watching']
        report(1, int(time.time() * 1000) + 1000, av=False)
        qp.tick(int(time.time() * 1000) + 1000)
        check('QP14a 해제 직후에는 옛 점검 결과로 다시 제안하지 않고, 새로 점검해도 위험이면 지켜본다', (w0, qp.overview()['watching']) == (0, 1), w0)
        report(1, int(time.time() * 1000) + 2000, av=True)

        it, _ = propose(2)
        report(2, int(time.time() * 1000), av=True)
        r = post(a, it['PC2']['id'], 'approve', deviceId='sw1', ifName='1/1/2', otherMacs=[])
        check('QP15 승인하는 순간 이미 고쳐졌으면 격리하지 않는다', r.status_code == 409 and '해결' in r.get_json()['error'] and len(calls) == 2, r.get_json())

        # 보류
        it, _ = propose(4)
        pid = it['PC4']['id']
        check('QP16 보류하면 같은 이유로는 다시 제안하지 않는다', post(a, pid, 'dismiss', period='x').status_code == 400 and post(a, pid, 'dismiss', period='7d').status_code == 200
              and post(a, pid, 'dismiss', period='7d').status_code == 404 and propose(4)[1] == 0 and 'PC4' not in items())
        pol = dict(pc_security.DEFAULT_POLICY, forbiddenPrograms=['uTorrent'])
        pc_security.set_policy(pol)
        check('QP17 다른 위험이 새로 생기면 다시 제안한다', 'PC4' in propose(4, programs=['uTorrent 3.6'])[0])
        pc_security.set_policy(pc_security.DEFAULT_POLICY)
        qp.tick()
        check('QP18 보류 취소', 'PC4' not in items() and post(a, pid, 'undo-dismiss').status_code == 200 and post(a, pid, 'undo-dismiss').status_code == 404
              and 'PC4' in propose(4)[0])
        late = int(time.time() * 1000) + 8 * 24 * H
        check('QP19 보류 기간이 끝나면 다시 지켜본다', qp.dismiss(items()['PC4']['id'], 'x', '7d') and (report(4, late, av=False), qp.tick(late)) and qp.overview(late)['watching'] >= 1)

        # 격리하면 안 되는 경우
        it, _ = propose(5, wifi=True)
        r = post(a, it['PC5']['id'], 'approve', deviceId='sw1', ifName='1/1/5', otherMacs=[])
        check('QP20 무선 PC는 무선AP 포트를 끄지 않도록 막고 이유를 보여준다', it['PC5']['plan'] is None and '무선' in it['PC5']['planError'] and r.status_code == 400 and len(calls) == 2, it['PC5'])
        it, _ = propose(6)
        self6 = _zt_client('qp_admin', 'ADMIN', '10.2.0.6')
        r = self6.post('/api/netsec/quarantine/preview', json={'pcId': pcs[6]}, headers=hdr)
        check('QP21 지금 쓰고 있는 PC는 격리할 수 없다', post(self6, it['PC6']['id'], 'preview').status_code == 400 and '지금 이 화면' in r.get_json()['error'], r.get_json())
        conn = storage.get_db()
        conn.execute("UPDATE quarantine_proposals SET status='approving', decided_at=? WHERE id=?", (int(time.time() * 1000) - 6 * M, it['PC6']['id']))
        conn.commit()
        conn.close()
        qp.tick()
        check('QP22 승인 처리 도중 서버가 꺼져도 제안이 사라지지 않는다', items()['PC6']['status'] == 'open')
        storage.delete_pc_agent(pcs[6])
        pc_agents.forget(pcs[6])
        qp.tick()
        check('QP23 삭제된 PC의 제안은 정리된다', 'PC6' not in items())

        # 한꺼번에 많이
        sent.clear()
        storage.replace_mac_table('sw1', [e(mac(20 + i), 1 + i % 8) for i in range(8)])
        _, n = propose(*range(20, 28))
        msgs = [m for m in sent if '격리' in m]
        check('QP24 여러 대가 한꺼번에 위험해지면 알림을 묶는다', n == 8 and len(msgs) == 4 and any('8건' in m for m in msgs), (n, msgs))

        # 설정
        put = lambda c, **b: c.put('/api/netsec/proposals/settings', json=b, headers=hdr)
        check('QP25 설정 검증', put(op, enabled=False).status_code == 403 and put(a, graceHours=3).status_code == 400 and put(a, kinds=['x']).status_code == 400
              and put(a, enabled=True, kinds=[]).status_code == 400 and put(a, kinds=['fw']).status_code == 200)
        qp.tick()
        check('QP26 고르지 않은 위험은 제안하지 않는다', not items())
        check('QP27 끄면 제안도 사라진다', put(a, kinds=['av', 'fw'], graceHours=0).status_code == 200 and qp.tick() >= 1 and items() and put(a, enabled=False).status_code == 200
              and qp.tick() == 0 and not items())
        acts = {x['action'] for x in storage.load_audit_log(limit=300)}
        check('QP28 감사 로그에 남는다', {'QUARANTINE', 'QUARANTINE_FAILED', 'QUARANTINE_PROPOSAL_DISMISSED', 'QUARANTINE_PROPOSAL_SETTINGS'} <= acts, acts)
    finally:
        (pc_locator.reverse_name, netsec.server_macs, server.device_control.shutdown_interface, server.device_control.bring_up_interface, storage._dispatch_alert, pc_agents._LATEST) = saved
        pc_agents._CHECK_REQ.clear()
        st.LIVE.clear()
        st.LIVE.update(live_backup)
        storage.DB_PATH = orig_path
        for m in (login_watch.reset_dedup, login_guard.reset_memory, pc_security.reset_alert_limiter):
            m()
        shutil.rmtree(test_dir, ignore_errors=True)


# ======================================================================
# AC. 최소 권한 (제로 트러스트 3단계, 2026-12-20): collector/access.py
# ======================================================================
def _ac_env():
    """임시 DB + 초기화된 메모리 -> 되돌리는 함수"""
    from collector import login_watch, login_guard
    test_dir = tempfile.mkdtemp(prefix='infrasight_ac_')
    saved = (storage.DB_PATH, storage._dispatch_alert)
    storage.DB_PATH = os.path.join(test_dir, 'ac.db')
    storage._dispatch_alert = lambda *a, **k: None
    login_watch.reset_dedup()
    login_guard.reset_memory()
    storage.init_db()

    def undo():
        storage.DB_PATH, storage._dispatch_alert = saved
        login_watch.reset_dedup()
        login_guard.reset_memory()
        shutil.rmtree(test_dir, ignore_errors=True)
    return undo


def _ac_devices():
    conn = storage.get_db()
    for did, name, group in (('d1', 'WEB-1', '본사'), ('d2', 'WEB-2', '지점'), ('d3', 'DB-1', None)):
        conn.execute('INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES (?,?,?,?,?,?,?,?)',
                     (did, 'server', name, 'agent', None, 'tok-' + did, json.dumps({'group': group} if group else {}), 0))
    conn.commit()
    conn.close()
    storage.create_device_group('본사', None)


def test_switch_link_ports():
    # 포트맵에 스위치끼리 연결된 포트 표시(2026-12-26) -- 토폴로지와 같은 연결 정보(topoLinks)를 쓰고,
    # LLDP 약칭 포트 이름도 맞추며, 묶음 포트면 그 실제 포트들에 표시한다.
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'index.html'), encoding='utf-8') as f:
        html = f.read()
    check('SL1 화면: 연결 포트 칸 자체 보라색(연결 목록 칩은 없앰) + 포트 상세의 연결된 스위치/상대 장비 열기 + 네트워크 장비 IP 보라색',
          'function switchLinksForDevice(e, ifaces)' in html and 'pmSwLinkLook(f, errNow(f))' in html
          and 'class="pm-link-chip"' not in html and 'class="btn pm-open-peer"' in html
          and 'netDeviceByIp(m.ip)' in html and '(Array.isArray(l.pairs) && l.pairs.length) ? l.pairs' in html
          and "m.netDevice ? NETS.find(n=>n.id===m.netDevice)" in html and '게이트웨이(가상)' in html and 'border-left:4px solid #a78bfa' in html
          and 'function openPeerSwitchPort(peerId, peerPort)' in html and '보라색 = 다른 스위치와 연결된 포트' in html)
    check('SL2 화면: 포트 이름은 약칭까지 맞추고(Eth/Gi/Te/Po 등), 묶음 포트면 소속 실제 포트에도 표시',
          'function portNameKey(name)' in html and "ethernet:'et', eth:'et'" in html and "gigabitethernet:'gi'" in html
          and "portchannel:'po'" in html and "String(m.lag)===String(f.idx)) add(m, f.name)" in html
          and 'if(l.endpoint) return;' in html and 'function findIfaceByPortName(ifaces, name)' in html
          and "s.replace(/\\.\\d+$/, '')" in html
          and "if(found && found.physical!==false) return found;" in html and "String(u.name||'').startsWith(f.name+'.')" in html
          and "escapeHtml(m.ip || nd.ip)" in html and "(NETS.find(n=>n.id===l.peerId)||{}).ip" in html)


def test_menu_search():
    """왼쪽 메뉴 검색창: 적어 둔 안쪽 탭이 실제 화면에 있고, 모든 메뉴에 비슷한 말이 있다 (2026-12-29)"""
    import re
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'index.html'), encoding='utf-8') as f:
        html = f.read()
    side = html[html.index('<aside class="sidebar"'):html.index('</aside>')]
    check('MS1 검색창이 InfraSight 이름과 "모니터링" 사이에 있다',
          side.index('class="brand-text"') < side.index('id="menuSearch"') < side.index('data-group="navgrp-monitor"'))
    js = html[html.index('const MENU_KEYWORDS = {'):html.index('const menuNorm')]
    views = re.findall(r'class="nav-item[^"]*" data-view="(\w+)"', side)
    kw = set(re.findall(r"(\w+): '", js[:js.index('const MENU_TABS')]))
    check('MS2 모든 메뉴가 검색 대상이다', set(views) == kw, (set(views) ^ kw))
    bad = []
    for view, tab in re.findall(r"\{v:'(\w+)', sel:'#[\w-]+ \[data-tab=\"([\w-]+)\"\]'", js) + [('channels', k) for k in re.findall(r"\['([\w-]+-body)'", js)]:
        if view not in views or not (f"key:'{tab}'" in html or f'data-tab="{tab}">' in html.replace(js, '') or f"{{body:'{tab}'" in html):
            bad.append((view, tab))
    check('MS3 검색에 적힌 안쪽 탭이 모두 실제로 있다', not bad and js.count("{v:'") >= 20, bad)
    check('MS4 권한이 없는 메뉴·탭은 검색 결과에 나오지 않는다',
          "btn.style.display==='none' || wrap.style.display==='none'" in html and 'CURRENT_ROLE_RANK >= (x.r||0)' in html)


def test_bulk_device_group():
    """네트워크 화면 그룹 탭: 끌어 놓기 / "그룹 지정"이 부르는 /api/devices/bulk-group (2026-12-24)"""
    undo = _ac_env()
    try:
        _ac_devices()
        for u, r in (('ng_op', 'OPERATOR'), ('ng_view', 'VIEWER'), ('ng_scoped', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        uid = {u['username']: u['id'] for u in storage.list_users()}
        storage.set_device_scope(uid['ng_scoped'], json.dumps({'groups': ['본사'], 'devices': []}))
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        op, view, scoped = (_zt_client(u, r, '10.4.0.1') for u, r in (('ng_op', 'OPERATOR'), ('ng_view', 'VIEWER'), ('ng_scoped', 'OPERATOR')))
        grp = lambda d: (storage.load_device(d)['fields'] or {}).get('group')
        move = lambda c, ids, g: c.post('/api/devices/bulk-group', json={'ids': ids, 'group': g}, headers=hdr)
        check('NG1 조회 전용 계정은 그룹을 바꿀 수 없다', move(view, ['d1'], '코어').status_code == 403 and grp('d1') == '본사')
        check('NG2 담당 장비가 정해진 운영자도 막힌다', move(scoped, ['d1'], '코어').status_code == 403 and grp('d1') == '본사')
        r = move(op, ['d1', 'd3'], ' 코어 ')
        j = r.get_json()
        check('NG3 여러 대를 한 번에 옮긴다(앞뒤 공백 제거)', r.status_code == 200 and j['movedCount'] == 2
              and grp('d1') == '코어' and grp('d3') == '코어' and grp('d2') == '지점', j)
        j = move(op, ['d1', 'd2', 'nope', storage.LOCAL_ID], '코어').get_json()
        check('NG4 이미 그 그룹인 장비·없는 장비는 건너뛰고, 서버 자신도 그룹에 넣을 수 있다', j['unchangedIds'] == ['d1']
              and j['movedIds'] == ['d2', storage.LOCAL_ID] and j['skippedIds'] == ['nope'] and grp(storage.LOCAL_ID) == '코어', j)
        move(op, [storage.LOCAL_ID], '')
        r = move(op, ['d2'], '')
        check('NG5 빈 이름이면 그룹을 뺀다(미지정)', r.status_code == 200 and 'group' not in storage.load_device('d2')['fields'], r.get_json())
        bad = [move(op, ['d1'], 'a&b').status_code, move(op, ['d1'], 'x' * 61).status_code,
               op.post('/api/devices/bulk-group', json={'ids': 'd1', 'group': 'g'}, headers=hdr).status_code,
               op.post('/api/devices/bulk-group', json={'ids': [], 'group': 'g'}, headers=hdr).status_code,
               move(op, ['d1'], 5).status_code]
        check('NG6 잘못된 이름·형식은 거부하고 아무것도 바꾸지 않는다', bad == [400] * 5 and grp('d1') == '코어', bad)
        conn = storage.get_db()
        rows = [dict(x) for x in conn.execute("SELECT action,target,details FROM audit_log WHERE username='ng_op' ORDER BY id")]
        conn.close()
        ups = [x for x in rows if x['action'] == 'UPDATE_DEVICE']
        bulks = [x for x in rows if x['action'] == 'BULK_SET_DEVICE_GROUP']
        check('NG7 장비마다 바뀐 그룹을 감사 기록에 남기고 묶음 기록도 남긴다',
              len(ups) == 6 and any(x['target'] == 'd1' and "'본사'->'코어'" in x['details'] for x in ups)
              and any(x['target'] == 'd2' and "'코어'->None" in x['details'] for x in ups)
              and len(bulks) == 4 and '그룹 없음' in bulks[-1]['details'], rows)
        cat = lambda: {x['name'] for x in storage.load_device_groups()}
        j = move(op, ['d3'], '신규층').get_json()
        j2 = move(op, ['d2'], '본사').get_json()
        check('NG10 처음 쓰는 그룹 이름은 그룹 관리(정식 그룹)에도 만들어지고, 이미 있으면 그대로 쓴다',
              j['groupCreated'] is True and j2['groupCreated'] is False and {'신규층', '본사'} <= cat(), (j, j2))
        j = move(op, ['nope'], '빈이동').get_json()
        check('NG11 아무 장비도 옮기지 않았으면 그룹을 만들지 않는다', j['movedCount'] == 0 and '빈이동' not in cat(), j)
        move(op, ['d1'], '코어')
        st = op.get('/api/state').get_json()
        check('NG8 바꾼 그룹이 화면 데이터에 바로 나온다', {d['name']: d.get('group') for d in st['servers']}.get('WEB-1') == '코어')
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'index.html'), encoding='utf-8') as f:
            html = f.read()
        check('NG9 화면: 그룹 탭, 손잡이, 끌기 중 다시 그리기 멈춤, 그룹 지정 버튼이 같은 API를 쓴다',
              'id="net-group-tabs"' in html and 'class="drag-handle" data-id=' in html
              and 'if(NET_DRAG_IDS) return;' in html and "apiFetch('/api/devices/bulk-group'" in html
              and 'id="${prefix}-bulk-group-btn"' in html and 'id="net-group-filter"' not in html)
        check('NG12 화면: "+ 새 그룹"만 눌러도 그룹 관리에 빈 그룹을 만들고, 그룹 관리 목록을 탭에도 쓴다',
              'async function netCreateGroup(v, name)' in html and "ids.length ? netMoveGroup(v, ids, name) : netCreateGroup(v, name)" in html
              and 'setNetGroupCatalog(j.groups, j.netGroupOrder);' in html and 'const emptyManaged = (NET_GROUP_CATALOG||[])' in html)
        check('NG13 화면: 줄 전체 끌기 + 체크 칸 훑어 여러 대 선택(Shift 범위/Ctrl 추가), 훑는 중엔 선택 막대를 띄우지 않음(표가 안 밀리게)',
              "${edit ? ' draggable=\"true\"' : ''}" in html and 'function wireNetMultiSelect(tbody, v)' in html
              and "e.target.closest('tr[data-id]');\n    if(!h || !netCanEditGroup())" in html
              and "if(!NET_PAINT) updateSelectBar('net');" in html and 'net-drag-hint' not in html)
        # 그룹 탭 순서 (탭을 끌어 바꿈) -- 서버에 저장, 모든 사용자 공통
        order = lambda c, o: c.put('/api/net-group-order', json={'order': o}, headers=hdr)
        r = order(op, ['지점', ' 코어 ', '지점', '본사'])
        check('NG14 운영자가 그룹 탭 순서를 저장(공백 제거·중복 제거), 그룹 목록 API가 순서를 같이 준다',
              r.status_code == 200 and r.get_json()['order'] == ['지점', '코어', '본사']
              and view.get('/api/groups').get_json()['netGroupOrder'] == ['지점', '코어', '본사'], r.get_json())
        bad = [order(view, ['코어']).status_code, order(scoped, ['코어']).status_code, order(op, ['a&b']).status_code,
               order(op, 'x').status_code, order(op, ['g'] * 501).status_code, order(op, [5]).status_code]
        check('NG15 조회 계정·담당 장비 운영자는 못 바꾸고, 잘못된 값은 거부(순서 그대로)',
              bad == [403, 403, 400, 400, 400, 400] and storage.get_net_group_order() == ['지점', '코어', '본사'], bad)
        storage.create_device_group('코어', None) if not storage.get_device_group('코어') else None
        r = op.put('/api/groups/' + '코어', json={'name': '코어망'}, headers=hdr)
        check('NG16 그룹 이름을 바꾸면 탭 순서에서도 같은 자리에서 이름이 바뀐다',
              r.status_code == 200 and storage.get_net_group_order() == ['지점', '코어망', '본사'], (r.get_json(), storage.get_net_group_order()))
        check('NG17 화면: 그룹 탭을 끌어 순서 변경(전체·미지정은 고정), 순서대로 탭 정렬',
              "movable = edit && t.k!=='' && t.k!==NET_GRP_NONE" in html and "apiFetch('/api/net-group-order'" in html
              and 'rk(a) - rk(b) ||' in html and 'setNetGroupCatalog(j.groups, j.netGroupOrder);' in html)
        srv = html[html.index('function renderServersSkeleton()'):html.index('function groupFilterOptionsHtml()')]
        check('NG18 화면: 서버 목록도 네트워크 목록과 같은 그룹 탭·끌기·그룹 지정을 쓴다(그룹 고르는 칸은 없앰)',
              'id="srv-group-tabs"' in srv and "wireNetGroupTabs('srv');" in srv and "renderNetGroupTabs('srv');" in srv
              and 'if(NET_DRAG_IDS) return;' in srv and 'netInGroupTab(s, srvGroupFilter)' in srv
              and 'id="srv-group-filter"' not in html and "wireRowCheckboxes('srv-tbody', 'srv', 1);" in srv
              and "srv: {what:'서버', list:()=>SERVERS" in html)
    finally:
        undo()


def test_device_scope():
    from collector import access
    undo = _ac_env()
    try:
        _ac_devices()
        for u, r in (('ac_admin', 'ADMIN'), ('ac_op', 'OPERATOR'), ('ac_free', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        uid = {u['username']: u['id'] for u in storage.list_users()}
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        admin, op, free = (_zt_client(u, r, '10.3.0.1') for u, r in (('ac_admin', 'ADMIN'), ('ac_op', 'OPERATOR'), ('ac_free', 'OPERATOR')))
        maint = lambda c, d: c.put(f'/api/devices/{d}/maintenance', json={'enabled': False}, headers=hdr).status_code
        check('AC1 담당 장비를 정하지 않은 운영자는 예전과 같다', [maint(op, d) for d in ('d1', 'd2', 'd3')] == [200] * 3)
        setscope = lambda c, u, s: c.put(f'/api/users/{uid[u]}', json={'deviceScope': s}, headers=hdr)
        check('AC2 담당 장비는 관리자만 정한다', setscope(free, 'ac_op', {'groups': ['본사']}).status_code == 403
              and setscope(admin, 'ac_op', {'groups': ['없는그룹']}).status_code == 400 and setscope(admin, 'ac_op', {'groups': [], 'devices': []}).status_code == 400
              and setscope(admin, 'ac_op', {'groups': ['본사'], 'devices': ['d3']}).status_code == 200)
        check('AC3 담당 그룹과 장비만 바꿀 수 있다(로그인한 채로 바로 적용)', [maint(op, d) for d in ('d1', 'd2', 'd3')] == [200, 403, 200] and maint(free, 'd2') == 200)
        st = op.get('/api/state').get_json()
        check('AC4 조회는 그대로', {'WEB-1', 'WEB-2', 'DB-1'} <= {d['name'] for d in st['servers']})
        i1 = storage.add_incident('warn', 'x', 'SMS', 'm1', device_id='d1', event_type='E1')
        i2 = storage.add_incident('warn', 'x', 'SMS', 'm2', device_id='d2', event_type='E2')
        conn = storage.get_db()
        ids = {r['device_id']: r['id'] for r in conn.execute('SELECT id, device_id FROM incidents')}
        conn.close()
        ack = lambda d: op.post(f'/api/incidents/{ids[d]}/ack', json={}, headers=hdr).status_code
        check('AC5 장애 확인도 담당 장비만', (ack('d1'), ack('d2')) == (200, 403), (i1, i2))
        # 담당 장비와 관계없는 모든 운영자용 변경 API는 닫혀 있어야 한다(새 기능을 추가해도)
        opened = []
        for rule in server.app.url_map.iter_rules():
            for m in rule.methods & {'POST', 'PUT', 'DELETE', 'PATCH'}:
                if not rule.rule.startswith('/api/') or 'device_id' in rule.arguments or rule.endpoint in access.SCOPE_FREE_ENDPOINTS:
                    continue
                url = re.sub(r'<int:[^>]+>', '999999', rule.rule)
                url = re.sub(r'<[^>]+>', 'zz', url)
                with server.app.test_request_context(url, method=m):
                    pass
                fn = server.app.view_functions[rule.endpoint]
                cells = [c.cell_contents for c in (fn.__closure__ or ()) if isinstance(c.cell_contents, str)]
                if 'OPERATOR' not in cells:
                    continue
                r = op.open(url, method=m, json={}, headers=hdr)
                if r.status_code != 403:
                    opened.append((m, rule.rule, r.status_code))
        check('AC6 전체에 영향을 주는 운영자용 변경 API는 모두 막힌다', not opened, opened)
        names = {r.endpoint for r in server.app.url_map.iter_rules()}
        check('AC7 예외로 둔 작업 이름이 실제로 있다', access.SCOPE_FREE_ENDPOINTS <= names, access.SCOPE_FREE_ENDPOINTS - names)
        ed = lambda c, g: c.put('/api/devices/d1', json={'name': 'WEB-1', 'fields': {'group': g}}, headers=hdr)
        check('AC8 담당 장비의 그룹은 못 바꾼다', ed(op, '지점').status_code == 403 and ed(op, '본사').status_code == 200, ed(op, '본사').get_json())
        _, tok = storage.create_api_token(uid['ac_op'], 't', 'OPERATOR', None)
        tc = server.app.test_client()
        tput = lambda d: tc.put(f'/api/devices/{d}/maintenance', json={'enabled': False}, headers={'Authorization': 'Bearer ' + tok}).status_code
        check('AC9 API 토큰에도 같은 제한', (tput('d1'), tput('d2')) == (200, 403))
        admin.put('/api/groups/본사', json={'name': '본사2'}, headers=hdr)
        check('AC10 그룹 이름을 바꾸면 담당도 따라간다', maint(op, 'd1') == 200 and access.user_scope('ac_op')['groups'] == ['본사2'], access.user_scope('ac_op'))
        conn = storage.get_db()
        conn.execute("UPDATE users SET device_scope='깨진 값' WHERE username='ac_op'")
        conn.commit()
        conn.close()
        check('AC11 저장된 값이 깨지면 열지 않고 막는다', maint(op, 'd1') == 403)
        check('AC12 모든 장비로 되돌리기', setscope(admin, 'ac_op', None).status_code == 200 and maint(op, 'd2') == 200)
        acts = [(x['action'], x['details'] or '') for x in storage.load_audit_log(limit=200)]
        check('AC13 감사 로그', any(a == 'DEVICE_SCOPE_REFUSED' for a, _ in acts) and any('담당 장비: 그룹 본사, DB-1' in d for _, d in acts), acts[:5])
    finally:
        undo()


def test_temporary_elevation():
    from collector import access
    undo = _ac_env()
    try:
        _ac_devices()
        for u, r in (('el_admin', 'ADMIN'), ('el_op', 'OPERATOR'), ('el_view', 'VIEWER')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        admin, op, op2, view = (_zt_client(u, r, '10.3.0.1') for u, r in (('el_admin', 'ADMIN'), ('el_op', 'OPERATOR'), ('el_op', 'OPERATOR'), ('el_view', 'VIEWER')))
        ask = lambda c, role='ADMIN', minutes=30, reason='스위치 교체': c.post('/api/access/elevations', json={'role': role, 'minutes': minutes, 'reason': reason}, headers=hdr)
        act = lambda c, eid, a: c.post(f'/api/access/elevations/{eid}/{a}', headers=hdr)
        role = lambda c: c.get('/api/auth/me').get_json()['role']
        can_admin = lambda c: c.get('/api/audit-log/integrity').status_code == 200
        check('EL1 요청 값 검증', ask(op, 'OPERATOR').status_code == 400 and ask(op, minutes=999).status_code == 400 and ask(op, reason=' ').status_code == 400
              and ask(admin).status_code == 400)
        eid = ask(op).get_json()['id']
        check('EL2 요청만으로는 권한이 오르지 않고, 겹쳐서 요청할 수 없다', not can_admin(op) and role(op) == 'OPERATOR' and ask(op).status_code == 400 and ask(op2).status_code == 400)
        check('EL3 관리자에게만 대기 수를 알린다', admin.get('/api/state').get_json()['pendingElevations'] == 1 and 'pendingElevations' not in op.get('/api/state').get_json())
        check('EL4 본인이나 다른 운영자가 승인할 수 없다', act(op, eid, 'approve').status_code == 403 and act(view, eid, 'end').status_code == 404)
        nostep = _zt_client('el_admin', 'ADMIN', '10.3.0.1', stepped_up=False)
        check('EL5 승인에는 본인 확인이 필요하다', act(nostep, eid, 'approve').get_json().get('stepUp') and not can_admin(op))
        check('EL6 승인하면 요청한 그 로그인에만 권한이 생긴다', act(admin, eid, 'approve').status_code == 200 and can_admin(op) and role(op) == 'ADMIN'
              and not can_admin(op2) and role(op2) == 'OPERATOR' and act(admin, eid, 'approve').status_code == 404)
        st = op.get('/api/state').get_json()['me']
        check('EL7 화면에 남은 시간을 알린다', st['role'] == 'ADMIN' and 0 < st['elevation']['expiresAt'] - time.time() * 1000 <= 30 * 60000, st)
        r1 = op.post('/api/users', json={'username': 'x_admin', 'password': 'Unittest-Pass-123!', 'role': 'ADMIN'}, headers=hdr)
        r2 = op.put('/api/security/policy', json={'requireAdminTotp': False, 'adminAllowedNetworks': ''}, headers=hdr)
        vid = ask(view, 'OPERATOR').get_json()['id']
        check('EL8 임시 관리자는 관리자 계정을 만들거나 정책을 바꾸거나 남의 요청을 승인할 수 없다',
              (r1.status_code, r2.status_code, act(op, vid, 'approve').status_code) == (403, 403, 403) and not storage.get_user_by_username('x_admin'), (r1.get_json(), r2.status_code))
        op.put('/api/devices/d1/maintenance', json={'enabled': False}, headers=hdr)
        check('EL9 임시 권한으로 한 일은 감사 로그에 표시된다', any(x['action'] == 'SET_MAINTENANCE' and '[임시 ADMIN 권한]' in x['details'] for x in storage.load_audit_log(limit=50)))
        storage.set_security_policy(False, ['192.168.99.0/24'])
        moved = op.get('/api/auth/me')
        check('EL10 관리자 접속 위치가 아니면 원래 권한으로만 쓴다', moved.status_code == 200 and moved.get_json()['role'] == 'OPERATOR' and not can_admin(op))
        check('EL10a 그 위치에서는 관리자 권한을 요청할 수 없다', act(op, eid, 'end').status_code == 200 and ask(op).status_code == 400)
        storage.set_security_policy(False, [])
        check('EL11 먼저 끝내면 바로 돌아간다', role(op) == 'OPERATOR' and not can_admin(op))
        check('EL12 조회자도 운영자 권한을 잠깐 받을 수 있다', act(admin, vid, 'approve').status_code == 200 and role(view) == 'OPERATOR'
              and view.put('/api/devices/d2/maintenance', json={'enabled': False}, headers=hdr).status_code == 200)
        conn = storage.get_db()
        conn.execute('UPDATE elevations SET expires_at=? WHERE id=?', (int(time.time() * 1000) - 1, vid))
        conn.commit()
        conn.close()
        check('EL13 시간이 지나면 저절로 돌아간다', role(view) == 'VIEWER' and view.put('/api/devices/d2/maintenance', json={'enabled': False}, headers=hdr).status_code == 403)
        access.tick()
        check('EL14 만료가 기록된다', access.get_elevation(vid)['status'] == 'expired')
        eid = ask(op).get_json()['id']
        check('EL15 거절', act(admin, eid, 'deny').status_code == 200 and role(op) == 'OPERATOR' and act(admin, eid, 'approve').status_code == 404)
        eid = ask(op).get_json()['id']
        now = int(time.time() * 1000)
        check('EL16 오래된 요청은 승인할 수 없다', access.decide(eid, True, 'x', now + 31 * 60000) is None)
        storage.set_security_policy(True, [])
        check('EL17 2FA 의무화 중이면 2FA 없이 요청할 수 없다', '2FA' in ask(op).get_json()['error'])
        storage.set_security_policy(False, [])
        acts = {x['action'] for x in storage.load_audit_log(limit=200)}
        check('EL18 감사 로그', {'ELEVATION_REQUESTED', 'ELEVATION_APPROVED', 'ELEVATION_DENIED', 'ELEVATION_ENDED', 'ELEVATION_EXPIRED'} <= acts, acts)
        mine = op.get('/api/access/elevations').get_json()['items']
        check('EL19 본인 요청만 보인다', mine and {x['username'] for x in mine} == {'el_op'} and len(admin.get('/api/access/elevations').get_json()['items']) > len(mine))
    finally:
        undo()


def test_account_review():
    from collector import access
    undo = _ac_env()
    try:
        for u, r in (('rv_admin', 'ADMIN'), ('rv_admin2', 'ADMIN'), ('rv_old', 'VIEWER'), ('rv_busy', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        DAY = 86400000
        now = int(time.time() * 1000)
        uid = {u['username']: str(u['id']) for u in storage.list_users()}
        conn = storage.get_db()
        conn.execute('UPDATE users SET created_at=?, last_login_at=?', (now - 400 * DAY, now - 200 * DAY))
        conn.commit()
        conn.close()
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        admin, busy = _zt_client('rv_admin', 'ADMIN', '10.3.0.1'), _zt_client('rv_busy', 'OPERATOR', '10.3.0.1')
        acc = {a['username']: a for a in admin.get('/api/access/review').get_json()['accounts']}
        check('RV1 오래 로그인한 채 쓰는 계정은 안 쓰는 계정으로 보지 않는다', not acc['rv_busy']['idle'] and acc['rv_old']['idle'] and acc['rv_admin2']['idle']
              and '2단계 인증 없음' in acc['rv_busy']['notes'], acc)
        check('RV2 관리자만 볼 수 있다', busy.get('/api/access/review').status_code == 403)
        access.review_tick(now)
        check('RV3 처음에는 바로 알리지 않는다', not storage.has_open_incident('account-review', access.REVIEW_EVENT))
        access.review_tick(now + 91 * DAY)
        access.review_tick(now + 92 * DAY)
        conn = storage.get_db()
        n = conn.execute("SELECT COUNT(*) n FROM incidents WHERE event_type='ACCOUNT_REVIEW'").fetchone()['n']
        conn.close()
        check('RV4 점검할 때가 되면 한 번 알린다', n == 1 and storage.has_open_incident('account-review', access.REVIEW_EVENT), n)
        send = lambda d: admin.post('/api/access/review', json={'decisions': d}, headers=hdr)
        keep = {i: 'keep' for i in uid.values()}
        check('RV5 모든 계정을 정해야 하고 자기 계정은 중지할 수 없다', send({uid['rv_old']: 'keep'}).status_code == 400
              and send(dict(keep, **{uid['rv_admin']: 'disable'})).status_code == 400 and storage.get_user_by_username('rv_admin')['is_active'])
        r = send(dict(keep, **{uid['rv_old']: 'disable'}))
        check('RV6 점검을 마치면 고른 계정만 중지하고 알림을 닫는다', r.get_json().get('disabled') == ['rv_old'] and not storage.get_user_by_username('rv_old')['is_active']
              and storage.get_user_by_username('rv_admin2')['is_active'] and not storage.has_open_incident('account-review', access.REVIEW_EVENT)
              and admin.get('/api/access/review').get_json()['last']['by'] == 'rv_admin', r.get_json())
        storage.create_user('rv_idle', 'Unittest-Pass-123!', 'VIEWER')
        put = lambda **b: admin.put('/api/access/review/settings', json=b, headers=hdr)
        check('RV7 설정 검증', put(idleDays=3).status_code == 400 and put(idleDays=30, autoDisable=True).status_code == 200)
        access.review_tick(now + 31 * DAY)
        check('RV8 자동 중지를 켜면 안 쓰는 계정을 중지하되 관리자는 건드리지 않는다', not storage.get_user_by_username('rv_idle')['is_active']
              and storage.get_user_by_username('rv_admin2')['is_active'] and storage.get_user_by_username('rv_admin')['is_active'])
    finally:
        undo()


# ======================================================================
# VC/SI/ZS. 취약점 점검 · 보안 로그 외부 전송 · 제로 트러스트 현황 (3단계, 2026-12-20)
# ======================================================================
def test_vuln_check():
    from collector import vuln_check as vc
    undo = _ac_env()
    saved = (vc._http, vc.components, vc._RETRY_AT)
    sent = []
    storage._dispatch_alert = lambda sev, src, msg, force=False: sent.append((sev, msg))
    comps = [{'name': 'Pillow', 'version': '1.0', 'ecosystem': 'PyPI', 'purl': 'p1'}, {'name': 'flask', 'version': '2.0', 'ecosystem': 'PyPI', 'purl': 'p2'}]
    rng = lambda name, fixed: [{'package': {'name': name}, 'ranges': [{'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': fixed}]}]}]
    db = {'GHSA-1': {'aliases': ['CVE-1'], 'database_specific': {'severity': 'HIGH'}, 'summary': '넘침', 'affected': rng('pillow', '1.10')},
          'PYSEC-1': {'aliases': ['CVE-1', 'GHSA-1'], 'details': 'x', 'affected': rng('pillow', '1.9')},
          'GHSA-OLD': {'withdrawn': '2026-01-01', 'affected': []}}
    listed = {'Pillow': ['GHSA-1', 'PYSEC-1', 'GHSA-OLD']}
    calls = []

    def http(path, body=None):
        calls.append(path)
        if db.get('down'):
            raise vc.VulnError('연결하지 못했습니다')
        if path == '/querybatch':
            return {'results': [{'vulns': [{'id': i} for i in listed.get(q['package']['name'], [])]} if listed.get(q['package']['name']) else {} for q in body['queries']]}
        return db[path.split('/')[-1]]
    vc._http, vc.components = http, lambda: comps
    try:
        check('VC1 처음에는 자동으로 외부에 묻지 않는다', vc.tick() is False and not calls and vc.status()['auto'] is False)
        s = vc.run()
        v = s['vulns'][0]
        check('VC2 같은 취약점의 여러 번호는 하나로 묶고, 취소된 것은 뺀다', len(s['vulns']) == 1 and v['id'] == 'CVE-1' and v['level'] == 'HIGH'
              and v['fixed'] == ['1.9', '1.10'] and v['package'] == 'Pillow' and s['packages'] == 2, s['vulns'])
        check('VC3 새로 찾으면 한 번만 알린다', len(sent) == 1 and 'Pillow 1.0' in sent[0][1] and storage.has_open_incident('vuln-check', vc.EVENT_TYPE) and vc.run() and len(sent) == 1, sent)
        check('VC4 해당 없음으로 두면 알림이 닫힌다', vc.set_ignored('Pillow', 'a', '이미지를 읽지 않음') and vc.status()['open'] == 0
              and not storage.has_open_incident('vuln-check', vc.EVENT_TYPE) and not vc.set_ignored('없는것', 'a', 'x'))
        db['GHSA-2'] = {'aliases': ['CVE-2'], 'database_specific': {'severity': 'CRITICAL'}, 'summary': 's', 'affected': []}
        listed['Pillow'].append('GHSA-2')
        s = vc.run()
        check('VC5 같은 패키지라도 새로 나온 취약점은 다시 알린다', s['open'] == 1 and s['openHigh'] == 1 and len(sent) == 2 and sent[1][0] == 'crit', sent)
        db['down'] = True
        try:
            vc.run()
            failed = False
        except vc.VulnError:
            failed = True
        s = vc.status()
        check('VC6 연결에 실패하면 지난 결과를 지우지 않고 이유를 남긴다', failed and s['error'] and len(s['vulns']) == 2, s)
        vc.set_auto(True)
        now = int(time.time() * 1000)
        calls.clear()
        a = vc.tick(now + 8 * 86400000)
        n = len(calls)
        b = vc.tick(now + 8 * 86400000 + 60000)
        check('VC7 자동 점검은 1주일마다, 실패하면 바로 되풀이하지 않는다', a is False and n == 1 and b is False and len(calls) == 1, calls)
        db.pop('down')
        listed.clear()
        check('VC8 해결되면 알림을 닫는다', vc.tick(now + 9 * 86400000) and not vc.status()['vulns'] and not storage.has_open_incident('vuln-check', vc.EVENT_TYPE))
        vc._http, vc.components, vc._RETRY_AT = saved
        real = {c['name'].lower() for c in vc.components()}
        check('VC9 실제 설치된 패키지를 의존성까지 모은다(스위치 제어용 netmiko/paramiko 포함)', {'flask', 'werkzeug', 'pysnmp', 'netmiko', 'paramiko', 'pillow'} <= real
              and 'pytest' not in real, sorted(real))
        b = vc.sbom()
        check('VC10 구성 목록(SBOM) 형식', b['bomFormat'] == 'CycloneDX' and len({c['bom-ref'] for c in b['components']}) == len(b['components']) and all(c['version'] for c in b['components']))
    finally:
        vc._http, vc.components, vc._RETRY_AT = saved
        undo()


def test_siem_forward():
    import socket
    import threading
    from collector import siem
    undo = _ac_env()
    siem.reset_memory()
    saved_timeout, siem.TIMEOUT = siem.TIMEOUT, 1
    got = []
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            buf = b''
            with c:
                while True:
                    try:
                        d = c.recv(65536)
                    except OSError:
                        break
                    if not d:
                        break
                    buf += d
            while buf:
                n, _, rest = buf.partition(b' ')
                if not n.isdigit():       # SI14의 TLS 연결 시도
                    break
                got.append(rest[:int(n)].decode('utf-8'))
                buf = rest[int(n):]
    threading.Thread(target=serve, daemon=True).start()

    def wait(n):
        end = time.time() + 5
        while len(got) < n and time.time() < end:
            time.sleep(0.02)
        return len(got) == n
    try:
        storage.create_user('si_admin', 'Unittest-Pass-123!', 'ADMIN')
        storage.write_audit('old', 'LOGIN', source_ip='1.1.1.1')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        a = _zt_client('si_admin', 'ADMIN', '10.3.0.1')
        put = lambda **b: a.put('/api/security/siem', json=b, headers=hdr)
        check('SI1 설정 검증', put(enabled=True, host='').status_code == 400 and put(host='a b').status_code == 400 and put(port=0).status_code == 400
              and put(protocol='http').status_code == 400 and put(caPem='엉터리').status_code == 400)
        check('SI2 꺼져 있으면 보내지 않는다', siem.tick() == 0)
        r = put(enabled=True, host='127.0.0.1', port=port, protocol='tcp', format='json')
        check('SI3 켠 시점부터 보낸다(과거 로그는 보내지 않음)', r.status_code == 200 and siem.tick() == 0 and not got, r.get_json())
        storage.write_audit('kim|=\\', 'LOGIN_FAILED', target='x', details='줄\n바꿈 = 값', source_ip='9.9.9.9')
        storage.add_incident('crit', 's', 'SECURITY', '[보안] 시험 이벤트', device_id='mac:1', event_type='T1')
        storage.add_incident('crit', 's', 'SMS', 'CPU 높음', device_id='d', event_type='T2')
        n = siem.tick()
        check('SI4 감사 로그와 보안 이벤트만 보낸다', n == 2 and wait(2) and siem.tick() == 0, (n, got))
        body = json.loads(got[0].split(' - ', 1)[1])
        check('SI5 syslog 형식과 내용', got[0].startswith('<108>1 20') and body['event'] == 'LOGIN_FAILED' and body['user'] == 'kim|=\\' and body['src'] == '9.9.9.9'
              and got[1].startswith('<106>1 ') and '시험 이벤트' in got[1], got)
        put(format='cef')
        siem.tick()
        wait(3)
        got.clear()
        storage.write_audit('kim|=\\', 'LOGIN_FAILED', target='x', details='줄\n바꿈 = 값')
        siem.tick()
        check('SI6 CEF 특수문자 처리와 한 줄', wait(1) and '|LOGIN_FAILED|LOGIN_FAILED|6|' in got[0] and 'suser=kim|\\=\\\\' in got[0] and 'msg=줄 바꿈 \\= 값' in got[0] and '\n' not in got[0], got)
        # 받는 쪽이 꺼졌다 켜져도 빠짐없이
        siem.set_settings(dict(siem.get_settings(), port=1))
        got.clear()
        for i in range(3):
            storage.write_audit('u', f'EV{i}')
        now = int(time.time() * 1000)
        siem.tick(now)
        st = siem.status()
        check('SI7 받는 쪽이 꺼져 있으면 쌓아 둔다', st['waiting'] == 3 and st['error'] and not storage.has_open_incident('siem', siem.EVENT_TYPE), st)
        siem.tick(now + 11 * 60000)
        check('SI8 10분 넘게 못 보내면 알린다', storage.has_open_incident('siem', siem.EVENT_TYPE))
        storage.set_setting(siem.SETTING_KEY, json.dumps(dict(siem.get_settings(), port=port)))
        siem.tick()
        check('SI9 다시 연결되면 빠짐없이 이어서 보낸다', wait(4) and [f'EV{i}' in got[i] for i in range(3)] == [True] * 3 and not storage.has_open_incident('siem', siem.EVENT_TYPE), got)
        conn = storage.get_db()
        conn.executemany("INSERT INTO incidents(ts,severity,source,category,message,status) VALUES (?,'warn','s','SECURITY',?,'open')", [(i, f'm{i}') for i in range(1, 1201)])
        conn.commit()
        conn.close()
        siem.tick()
        got.clear()
        check('SI10 한 번에 많이 쌓여도 모두 보낸다', siem.status()['waiting'] == 0, siem.status())
        siem._save_cursor({'audit_log': 10 ** 9, 'incidents': 10 ** 9})
        siem.tick()
        storage.write_audit('u', 'AFTER_RESTORE')
        check('SI11 예전 백업으로 되돌려 번호가 줄어도 다시 이어진다', siem.tick() == 1)
        t = a.post('/api/security/siem/test', json={'host': '127.0.0.1', 'port': 1, 'protocol': 'tcp'}, headers=hdr)
        check('SI12 전송 시험은 실패 이유를 보여준다', t.status_code == 400 and '거부' in t.get_json()['error'] or '응답' in t.get_json()['error'], t.get_json())
        time.sleep(0.3)
        got.clear()
        put(enabled=False)
        end = time.time() + 5
        while not any('SIEM_SETTINGS_CHANGED' in g for g in got) and time.time() < end:
            time.sleep(0.02)
        check('SI13 끄는 순간의 기록까지 밖에 남는다', any('SIEM_SETTINGS_CHANGED' in g for g in got) and siem.tick() == 0, got)
        # TLS: 인증서를 확인하지 못하면 보내지 않는다
        err = ''
        try:
            siem.deliver(dict(siem.DEFAULTS, host='127.0.0.1', port=port, protocol='tls'), [b'x'])
        except siem.SiemError as e:
            err = str(e)
        check('SI14 암호화 연결이 안 되면 평문으로 보내지 않는다', bool(err), err)
    finally:
        srv.close()
        siem.TIMEOUT = saved_timeout
        siem.reset_memory()
        undo()


CFG_SAMPLES = {
    'cisco': """Building configuration...
Current configuration : 900 bytes
version 15.2
no service password-encryption
hostname SW
enable password PlainSecret1
username ops password 0 PlainSecret2
ip http server
snmp-server community TopSecretRW RW
line con 0
line vty 0 4
 exec-timeout 0 0
 login local
 transport input telnet
line vty 5 15
 access-class 10 in
 login local
 transport input ssh
end
""",
    'cisco-ok': """Current configuration : 900 bytes
version 15.2
service password-encryption
hostname SW
enable secret 5 $1$abcd$xyz
username ops secret 5 $1$abcd$xyz
no ip http server
snmp-server community TopSecretRO RO
logging host 10.0.0.9
ntp server 10.0.0.8
line vty 0 15
 access-class 10 in
 password 7 0822455D0A16
 login local
 transport input ssh
end
""",
    'hp-comware': """#
 version 7.1.070, Release 1
 sysname HPC
 telnet server enable
 snmp-agent
 snmp-agent community write TopSecretRW
 snmp-agent community read TopSecretRO
user-interface vty 0 15
 authentication-mode none
#
return
""",
    'hp': """Running configuration:
; J9776A Configuration Editor; Created on release #YA.16.06.0006
hostname "Aruba"
snmp-server community "public" unrestricted
no web-management
no telnet-server
password manager
ip authorized-managers 10.0.0.9 255.255.255.255 access manager
sntp server priority 1 10.0.0.8
logging 10.0.0.9
""",
    'juniper': """## Last commit: 2026-01-01 00:00:00 UTC by ops
version 11.4R5.5;
system {
    services {
        ssh {
            root-login deny;
        }
        telnet;
        web-management {
            http;
        }
    }
    syslog {
        host 10.0.0.9 {
            any notice;
        }
    }
}
snmp {
    community TopSecretRO {
        authorization read-only;
    }
}
""",
    'cisco-nxos': """!Command: show running-config
version 9.3(5)
feature telnet
feature lldp
snmp-server community TopSecretRO group network-operator
ntp server 10.0.0.8
logging server 10.0.0.9
line vty
  access-class MGMT in
""",
}


def test_config_audit():
    from collector import config_audit, device_control, state
    undo = _ac_env()
    saved = dict(device_control.LAST_ACCESS)
    try:
        keys = {}
        for name, text in CFG_SAMPLES.items():
            kind, findings, passed = config_audit.audit_text(text, 'generic')
            keys[name] = {f['key'] for f in findings}
            check(f'CA1 {name}: 설정 내용만으로 장비 종류를 안다', kind == name.replace('-ok', ''), kind)
        check('CA2 Cisco의 위험한 설정을 모두 찾는다(vty 여러 묶음 중 하나만 문제여도)',
              keys['cisco'] == {'telnet', 'snmprw', 'acl', 'web', 'plainpw', 'idle', 'ntp', 'syslog'}, keys['cisco'])
        check('CA3 안전하게 설정한 Cisco는 문제가 없다', keys['cisco-ok'] == set(), keys['cisco-ok'])
        check('CA4 Comware/ArubaOS-Switch/Junos/NX-OS', keys['hp-comware'] == {'telnet', 'snmprw', 'noauth', 'acl', 'ntp', 'syslog'} and keys['hp'] == {'snmprw', 'defcomm'}
              and keys['juniper'] == {'telnet', 'web', 'ntp'} and keys['cisco-nxos'] == {'telnet'}, keys)
        check('CA5 ArubaOS-Switch는 no telnet-server가 없으면 Telnet이 켜진 것이다',
              'telnet' in {f['key'] for f in config_audit.audit_text(CFG_SAMPLES['hp'].replace('no telnet-server\n', ''))[1]})
        check('CA6 문제마다 고치는 명령이 있다', all(f['fix'] for t in CFG_SAMPLES.values() for f in config_audit.audit_text(t)[1]))

        storage.create_user('ca_view', 'Unittest-Pass-123!', 'VIEWER')
        now = int(time.time() * 1000)
        conn = storage.get_db()
        for did, name in (('c1', 'SW-A'), ('c2', 'SW-B'), ('c3', 'SW-C'), ('c4', 'SW-D')):
            conn.execute("INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES (?,'net',?,'ping','10.9.0.1',NULL,'{}',0)", (did, name))
        rows = [('c1', now - 20 * 86400000, 1, 1, CFG_SAMPLES['cisco-ok']), ('c1', now - 1000, 1, 0, None),
                ('c2', now - 20 * 86400000, 1, 1, CFG_SAMPLES['cisco-ok']), ('c2', now - 1000, 0, 0, None), ('c3', now - 1000, 1, 1, CFG_SAMPLES['cisco'])]
        conn.executemany('INSERT INTO device_config_backups(device_id,captured_at,success,changed,content) VALUES (?,?,?,?,?)', rows)
        conn.commit()
        conn.close()
        device_control.LAST_ACCESS['c3'] = {'protocol': 'telnet', 'sshError': '장비의 SSH가 응답하지 않음'}
        r = _zt_client('ca_view', 'VIEWER', '10.3.0.1').get('/api/netsec/config-audit')
        d = {x['name']: x for x in r.get_json()['devices']}
        check('CA7 바뀐 것이 없어도 최근에 확인했으면 오래된 것이 아니다', d['SW-A']['status'] == 'good' and [f['key'] for f in d['SW-B']['findings']] == ['stale'], d)
        check('CA8 받아 둔 설정이 없으면 양호가 아니라 확인 안 됨', d['SW-D']['status'] == 'unknown' and d['SW-D']['note'], d['SW-D'])
        check('CA9 InfraSight가 Telnet으로 접속 중이고 SSH가 안 되면 알려준다', '백업이 멈춥니다' in d['SW-C']['findings'][0]['detail'], d['SW-C']['findings'][0])
        check('CA10 비밀번호와 community는 결과에 나오지 않는다', not re.search('Secret|xyz|0822455', r.get_data(as_text=True)))
        conn = storage.get_db()
        conn.execute('INSERT INTO device_config_backups(device_id,captured_at,success,changed,content) VALUES (?,?,1,1,?)', ('c3', now + 5, CFG_SAMPLES['cisco-ok']))
        conn.commit()
        conn.close()
        check('CA11 새 설정을 받으면 결과가 바뀐다', {x['name']: x for x in config_audit.overview()['devices']}['SW-C']['status'] == 'good')
    finally:
        device_control.LAST_ACCESS.clear()
        device_control.LAST_ACCESS.update(saved)
        undo()


def test_server_check():
    from collector import server_check as sc, zt_status
    undo = _ac_env()
    saved = (sc.collect, sc.start, sc._RETRY_AT)
    try:
        now = int(time.time() * 1000)
        exe = r'C:\ERP\app.exe'
        rules = [sc.parse_rule(r) for r in (r'v2.32|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Private|LPort=8000|Name=ERP|',
                                            r'v2.32|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort2_10=5050-5060|Name=IS|',
                                            r'v2.32|Action=Allow|Active=FALSE|Dir=In|Protocol=6|LPort=9000|Name=OFF|',
                                            r'v2.32|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|RA4=10.0.0.5|Name=RDP|')]
        check('SC1 방화벽 규칙: 프로필, 포트 범위, 꺼진 규칙', sc.rule_allows(rules[0], 8000, exe, 'Private') and not sc.rule_allows(rules[0], 8000, exe, 'Public')
              and sc.rule_allows(rules[1], 5057, exe, 'Public') and not sc.rule_allows(rules[1], 5061, exe, 'Public') and not sc.rule_allows(rules[2], 9000, exe, 'Public'))
        good = {'posture': {'av': [{'name': 'Defender', 'enabled': True, 'upToDate': True}], 'firewall': [{'name': 'Public', 'enabled': True}], 'bitlocker': 1, 'programs': ['7-Zip'],
                            'lastUpdate': time.strftime('%Y-%m-%d'), 'os': {'product': 'Windows 11 Pro', 'edition': 'Professional', 'build': 99999}},
                'firewall': {'active': [4], 'off': []}, 'account': 'PC\\svc', 'rules': rules, 'rdp': {'deny': 0, 'nla': 1, 'port': 3389}, 'lockout': 10, 'minLen': 10,
                'noPwAdmins': [], 'ports': [(8000, 'app.exe', exe), (5057, 'python.exe', exe)], 'running': ['python.exe'], 'programDir': ('C:\\InfraSight', []),
                'backup': {'enabled': True, 'dest': '\\\\nas\\b', 'unc': True, 'writable': None}}
        r = {i['key']: i for i in sc.judge(good, now)}
        check('SC2 모두 안전하면 모두 양호(IP를 제한한 원격 데스크톱 포함)', all(i['status'] == 'good' for i in r.values()) and len(r) == 12, {k: (v['status'], v['text']) for k, v in r.items() if v['status'] != 'good'})
        bad = dict(good, firewall={'active': [4], 'off': [2, 4]}, lockout=0, minLen=0, noPwAdmins=['kim'], running=['uTorrent.exe', 'tailscaled.exe'],
                   posture=dict(good['posture'], programs=['µTorrent', 'AnyDesk'], bitlocker=2),
                   backup={'enabled': True, 'dest': 'E:\\B', 'unc': False, 'writable': ['로그인한 사용자']})
        r = {i['key']: i for i in sc.judge(bad, now)}
        check('SC3 위험한 상태를 위험으로 본다', all(r[k]['status'] == 'crit' for k in ('firewall', 'lockout', 'programs', 'backupdir'))
              and all(r[k]['status'] == 'warn' for k in ('rdp', 'nopw', 'remote', 'bitlocker')), {k: v['status'] for k, v in r.items()})
        check('SC4 방화벽을 켜면 막힐 포트를 미리 알려준다(이미 허용된 포트는 빼고)', '8000 (app.exe)' in r['firewall']['fix'][0] and '5057' not in r['firewall']['fix'][0], r['firewall'])
        check('SC5 백업 폴더 권한은 서버 계정을 먼저 허용하는 순서로 안내한다', [l for l in r['backupdir']['fix'] if l.startswith('icacls')] ==
              ['icacls "E:\\B" /grant "PC\\svc:(OI)(CI)M"', 'icacls "E:\\B" /inheritance:d', 'icacls "E:\\B" /remove:g *S-1-5-11'], r['backupdir'])
        r = {i['key']: i for i in sc.judge(dict(good, firewall={'active': [4], 'off': [1]}), now)}
        check('SC6 지금 쓰지 않는 네트워크만 꺼졌으면 주의', r['firewall']['status'] == 'warn' and r['rdp']['status'] == 'good', r['firewall'])
        none = dict(good, posture={'error': 'x'}, firewall=None, rules=None, rdp={'deny': None, 'nla': None, 'port': 3389}, lockout=None, minLen=None, noPwAdmins=None, programDir=('C:\\I', None))
        r = {i['key']: i for i in sc.judge(none, now)}
        check('SC7 읽지 못한 것은 양호가 아니라 확인 안 됨', all(r[k]['status'] == 'unknown' for k in ('firewall', 'rdp', 'lockout', 'nopw', 'appdir', 'av', 'update', 'os', 'bitlocker')), {k: v['status'] for k, v in r.items()})
        sc.collect = lambda: bad
        sc.run(now)
        zt = {i['key']: i for i in zt_status.overview()['items']}
        check('SC8 제로 트러스트 현황에 나온다', os.name != 'nt' or (zt['serverpc']['status'] == 'crit' and 'Windows 방화벽' in zt['serverpc']['text']), zt.get('serverpc'))
        calls = []
        sc.start = lambda: calls.append(1) or True
        sc._RETRY_AT = 0
        check('SC9 6시간에 한 번만 점검하고, 실패해도 바로 되풀이하지 않는다', [sc.tick(now + 3600000), sc.tick(now + 7 * 3600000), sc.tick(now + 7 * 3600000 + 600000)] == [False, True, False] and len(calls) == 1, calls)
        for u, role in (('sc_a', 'ADMIN'), ('sc_o', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', role)
        a, o = _zt_client('sc_a', 'ADMIN', '10.3.0.1'), _zt_client('sc_o', 'OPERATOR', '10.3.0.1')
        check('SC10 관리자만 보고 실행한다', a.get('/api/security/server-check').get_json()['total'] == 12 and a.post('/api/security/server-check/run', json={}, headers={'X-CSRF-Token': 'unittest-csrf'}).status_code == 200
              and o.get('/api/security/server-check').status_code == 403 and o.post('/api/security/server-check/run', json={}, headers={'X-CSRF-Token': 'unittest-csrf'}).status_code == 403)
    finally:
        sc.collect, sc.start, sc._RETRY_AT = saved
        undo()


def test_threat_ip():
    from collector import flow_listener, threat_ip as ti, zt_status
    undo = _ac_env()
    saved = (ti._download, ti.start, ti.check_server, ti._RETRY_AT, dict(flow_listener._device_ip_cache))
    now = int(time.time() * 1000)
    H = {'headers': {'X-CSRF-Token': 'unittest-csrf'}}
    try:
        ti.start = lambda: True
        ti.check_server = lambda n: None
        ti._PENDING.clear()
        for u, r in (('ti_a', 'ADMIN'), ('ti_v', 'VIEWER')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        a, v = _zt_client('ti_a', 'ADMIN', '10.3.0.1'), _zt_client('ti_v', 'VIEWER', '10.3.0.1')
        drop = '\n'.join(['{"cidr":"45.0.%d.0/24","sblid":"SBL1"}' % i for i in range(250)] + ['{"cidr":"10.0.0.0/8"}', '{"cidr":"0.0.0.0/0"}', '{"type":"metadata"}', 'broken'])
        ipsum = '\n'.join('46.1.1.%d' % i for i in range(1, 251)) + '\n45.0.1.7\n192.168.0.1\n'
        check('TI1 목록 해석: 사설 IP, 전체 대역, 깨진 줄은 버린다', len(ti.parse_public('drop', drop)) == 250 and len(ti.parse_public('ipsum', ipsum)) == 251)

        ti._download = lambda s: {'drop': drop, 'ipsum': ipsum}[s]
        ti.reload()
        ti.tick(now)
        check('TI2 켜기 전에는 내려받지 않고 아무것도 비교하지 않는다', ti.status()['total'] == 0 and not ti._INDEX)
        r = a.put('/api/netsec/threats/settings', json={'public': True, 'alert': True}, **H)
        ti.update(now)
        st = ti.status(now)
        check('TI3 켜면 목록을 받는다', r.status_code == 200 and {x['key']: x['count'] for x in st['lists']} == {'manual': 0, 'drop': 250, 'ipsum': 251}, st['lists'])
        ti._download = lambda s: '<html>blocked</html>'
        ti.update(now + 2 * 3600000)
        st = ti.status(now)
        check('TI4 이상한 내용이 오면 예전 목록을 계속 쓰고 이유를 보여준다', st['total'] == 501 and all(x['error'] for x in st['lists'] if x['key'] != 'manual'), st['lists'])
        calls = []
        ti._download = lambda s: calls.append(s) or drop
        ti.update(now + 60000)
        check('TI5 받은 지 1시간이 안 됐으면 다시 받지 않는다', calls == [], calls)

        bad = [a.put('/api/netsec/threats/manual', json={'text': t}, **H) for t in ('192.168.1.5', '1.2.3.4\nabc', '0.0.0.0/0', '2001:db8::1')]
        check('TI6 직접 입력: 사설 IP·잘못된 줄은 몇 번째 줄인지 알려주고 저장하지 않는다', all(r.status_code == 400 for r in bad) and '2번째 줄' in bad[1].get_json()['error'] and ti.status()['total'] == 501,
              [r.get_json() for r in bad])
        r = a.put('/api/netsec/threats/manual', json={'text': '# KISA\n47.5.5.0/24  # 메모\n46.1.1.1\n'}, **H).get_json()
        check('TI7 직접 입력한 목록이 공개 목록보다 먼저다', r['manual'].startswith('# KISA') and ti._match('47.5.5.200') == 'manual' and ti._match('46.1.1.1') == 'manual' and ti._match('46.1.1.2') == 'ipsum'
              and ti._match('45.0.1.7') == 'drop' and ti._match('8.8.8.8') is None and ti._match('fe80::1') is None)

        conn = storage.get_db()
        conn.execute("INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES ('sw1','net','SW-1','snmp','10.3.0.9',NULL,'{}',0)")
        conn.commit()
        conn.close()
        storage.enroll_pc_agent('ti-mid', 'SALES-PC', 'aa:bb:cc:00:00:02', 'Windows 11', 'ti-token')
        conn = storage.get_db()
        conn.execute("UPDATE pc_agents SET ip='10.3.0.50'")
        conn.commit()
        conn.close()
        flow_listener._refresh_device_cache()

        def flow(src, dst, n=100):
            flow_listener._record_flow({'exporter_ip': '10.3.0.9', 'src_ip': src, 'dst_ip': dst, 'bytes': n, 'packets': 1, 'protocol': 'TCP', 'ts': 5}, 'sflow')
        flow('10.3.0.50', '45.0.3.3')
        flow('45.0.3.3', '10.3.0.50', 900)
        flow('46.1.1.9', '10.3.0.60')
        flow('10.3.0.50', '8.8.8.8')
        ti.flush(now)
        st = v.get('/api/netsec/threats').get_json()
        h = {x['remote']: x for x in st['hits']}
        check('TI8 Flow에서 찾고, PC 이름과 본 장비를 붙인다', set(h) == {'45.0.3.3', '46.1.1.9'} and h['45.0.3.3']['name'] == 'SALES-PC' and h['45.0.3.3']['detail'] == 'SW-1'
              and h['45.0.3.3']['bytes'] == 1000 and h['45.0.3.3']['status'] == 'crit', h)
        inc = [i for i in storage.load_open_incidents() if i['event_type'] == ti.EVENT_TYPE]
        check('TI9 우리 쪽에서 보낸 것만 알리고, 들어오기만 한 것은 기록만 한다', h['46.1.1.9']['status'] == 'in' and st['recent'] == 1 and len(inc) == 1 and 'SALES-PC' in inc[0]['message'] and inc[0]['severity'] == 'crit', inc)
        check('TI10 조회 권한에는 직접 입력한 목록 원문을 주지 않고, 바꾸는 것은 관리자만', 'manual' not in st and [v.put('/api/netsec/threats/' + p, json={}, **H).status_code for p in ('settings', 'manual', 'ignore/45.0.3.3')] == [403] * 3
              and v.post('/api/netsec/threats/update', json={}, **H).status_code == 403)

        conn = storage.get_db()
        conn.execute("UPDATE incidents SET status='resolved' WHERE event_type=?", (ti.EVENT_TYPE,))
        conn.commit()
        conn.close()
        flow('10.3.0.50', '45.0.3.3')
        ti.flush(now + 60000)
        check('TI11 사람이 닫은 알림을 1분마다 다시 열지 않는다', not storage.has_open_incident('threat:10.3.0.50', ti.EVENT_TYPE))
        flow('10.3.0.60', '46.1.1.9')
        ti.flush(now + 120000)
        check('TI12 들어오기만 하던 상대에게 처음 보내면 그때 알린다', storage.has_open_incident('threat:10.3.0.60', ti.EVENT_TYPE))
        a.put('/api/netsec/threats/ignore/46.1.1.9', json={'reason': '확인함'}, **H)
        flow('10.3.0.60', '46.1.1.9')
        ti.flush(now + 180000)
        st = {x['remote']: x for x in ti.status(now)['hits']}
        check('TI13 예외로 표시하면 알림이 닫히고 다시 알리지 않는다', not storage.has_open_incident('threat:10.3.0.60', ti.EVENT_TYPE) and st['46.1.1.9']['status'] == 'ignored', st)
        for i in range(8):
            flow(f'10.3.1.{i}', '45.0.9.9')
        ti.flush(now + 240000)
        opened = [i['device_id'] for i in storage.load_open_incidents() if i['event_type'] == ti.EVENT_TYPE]
        check('TI14 여러 대가 한꺼번에 걸리면 한 건으로 묶는다', opened == ['threat:many'], opened)
        ti._close_quiet(now + 3 * 86400000)
        check('TI15 하루 넘게 보이지 않으면 알림이 닫힌다', not storage.has_open_incident('threat:many', ti.EVENT_TYPE))
        z = {i['key']: i for i in zt_status.overview()['items']}['threat']
        check('TI16 제로 트러스트 현황: 하루 안에 통신이 있으면 위험', z['status'] == 'crit' and z['view'] == 'netsec', z)

        class C:
            def __init__(s, status, l, r=None, pid=0):
                s.status, s.laddr, s.raddr, s.pid = status, type('A', (), {'ip': l[0], 'port': l[1]}), r and type('A', (), {'ip': r[0], 'port': r[1]}), pid
        import psutil
        real, ti.check_server = psutil.net_connections, saved[2]
        try:
            psutil.net_connections = lambda k: [C('LISTEN', ('0.0.0.0', 443)), C('ESTABLISHED', ('10.3.0.2', 50000), ('45.0.20.1', 443), os.getpid()), C('ESTABLISHED', ('10.3.0.2', 443), ('45.0.21.1', 55555)),
                                                C('ESTABLISHED', ('10.3.0.2', 50001), ('8.8.8.8', 443)), C('TIME_WAIT', ('10.3.0.2', 50002), ('45.0.22.1', 443))]
            ti.check_server(now + 300000)
        finally:
            psutil.net_connections = real
        ti.flush(now + 300000)
        st = {x['remote']: x for x in ti.status(now)['hits']}
        check('TI17 이 서버의 연결: 프로그램 이름과 방향을 구분한다', st['45.0.20.1']['status'] == 'crit' and 'python' in st['45.0.20.1']['detail'].lower() and st['45.0.21.1']['status'] == 'in' and '45.0.22.1' not in st, st)
        a.put('/api/netsec/threats/settings', json={'public': False, 'alert': True}, **H)
        check('TI18 끄면 공개 목록을 지우고 직접 입력한 목록만 쓴다', ti.status()['total'] == 2 and ti._match('45.0.3.3') is None and ti._match('47.5.5.1') == 'manual')
    finally:
        ti._download, ti.start, ti.check_server, ti._RETRY_AT = saved[:4]
        flow_listener._device_ip_cache.clear()
        flow_listener._device_ip_cache.update(saved[4])
        ti._PENDING.clear()
        ti._INDEX, ti._IGNORED = None, frozenset()
        ti._match.cache_clear()
        undo()


def test_pc_watch():
    import agent
    import tempfile
    from collector import pc_agents, pc_security, pc_watch, threat_ip as ti, zt_status
    undo = _ac_env()
    now = int(time.time() * 1000)
    H = {'headers': {'X-CSRF-Token': 'unittest-csrf'}}
    saved = (agent.autorun_items, agent.file_signatures, agent.antivirus_health, agent._http_post_json, agent.psutil.net_connections)
    ev_xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{i}</EventID><TimeCreated SystemTime='2026-12-31T04:34:15.0201518Z'/>"
              "<EventRecordID>{r}</EventRecordID></System><EventData>{d}</EventData></Event>")

    def xml(i, r, **d):
        return ev_xml.format(i=i, r=r, d=''.join(f"<Data Name='{k.replace('_', ' ')}'>{v}</Data>" for k, v in d.items()))
    try:
        pc_security.reset_alert_limiter()
        # ---- 에이전트
        mal = dict(Threat_Name='Trojan:Win32/Test', Path='file:_C:\\tmp\\a.exe', Detection_ID='{D1}', Category_Name='트로이 목마')
        evs = agent.parse_defender_events(xml(1117, 12, Action_Name='격리', Error_Code='0x00000000', **mal) + xml(1116, 11, **mal) + '<Event broken</Event>'
                                          + xml(5007, 13, New_Value='HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\UX Configuration\\X = 0x0')
                                          + xml(5007, 14, New_Value='HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp = 0x0'))
        out = [agent.defender_watch_event(e) for e in evs]
        check('PW1 Defender 기록 읽기: 순서대로, 탐지와 치료는 같은 이름표, 평소 설정 변경은 보내지 않는다', [e['rec'] for e in evs] == [11, 12, 13, 14] and out[0]['key'] == out[1]['key'] and out[2] is None
              and out[3]['data']['what'] == 'Paths\\C:\\Temp', out)
        k = agent.autorun_key
        check('PW2 업데이트로 버전·GUID만 바뀐 자동 실행은 같은 항목이다', k('run', 'A', r'C:\App\1.2.3\a.exe') == k('run', 'A', r'C:\App\1.10.0\a.exe') and k('run', 'A', r'C:\a.exe') != k('run', 'A', r'C:\b.exe')
              and k('task', r'\U{11111111-2222-3333-4444-555555555555}', 'x') == k('task', r'\U{99999999-2222-3333-4444-555555555555}', 'x') and k('service', 'CDPUserSvc_5f3a1', 'x') == k('service', 'CDPUserSvc_77aa2', 'x'))
        check('PW3 명령에서 파일 경로만 꺼낸다', [agent.autorun_exe(c) for c in (r'"C:\Program Files\A\a.exe" -x', r'C:\Program Files\A B\a.exe /s', r'C:\x\y.vbs')] == [r'C:\Program Files\A\a.exe', r'C:\Program Files\A B\a.exe', r'C:\x\y.vbs'])

        d = tempfile.mkdtemp()
        path = os.path.join(d, 'watch.json')
        changed = []
        w = agent.SecurityWatch('http://x', 'tok', on_av_change=lambda: changed.append(1), path=path)
        w.step()
        check('PW4 서버가 감시를 켜 주기 전에는 아무것도 하지 않는다', not w.queue and not os.path.exists(path))
        items = [('run', 'A', r'C:\a.exe'), ('task', r'\T', r'C:\t.exe')]
        agent.autorun_items = lambda tasks=True: list(items) if tasks else items[:1]
        agent.file_signatures = lambda p: {x: {'path': x, 'target': x, 'exists': True, 'sig': 'NotSigned'} for x in p}
        w.check_autoruns(1000)
        items.append(('startup', 'evil.vbs', r'C:\Users\u\evil.vbs'))
        w.check_autoruns(1000 + agent.WATCH_AUTORUN_SEC)
        w.check_autoruns(1000 + 2 * agent.WATCH_AUTORUN_SEC)
        check('PW5 자동 실행: 처음에는 기준만 잡고, 새 항목은 한 번만 보낸다', [e['kind'] for e in w.queue] == ['baseline', 'autorun'] and w.queue[1]['data']['name'] == 'evil.vbs', w.queue)
        w2 = agent.SecurityWatch('http://x', 'tok', path=path)
        n = len(w2.pending())
        w2.sent(1)
        check('PW6 보내지 못한 것은 PC를 껐다 켜도 남아 있고, 받았다고 한 것만 지운다', n == 2 and len(agent.SecurityWatch('http://x', 'tok', path=path).pending()) == 1)
        w.queue.clear()
        for h in ('good', 'good', 'good', 'poor', 'good', 'good', 'good', 'poor', 'poor', 'poor', 'poor'):
            agent.antivirus_health = lambda h=h: h
            w.check_av(time.time())
        check('PW7 백신 상태: 잠깐 바뀐 것은 넘기고, 계속 꺼져 있으면 한 번 알리고 보안 점검을 다시 한다', [e['data']['health'] for e in w.queue] == ['poor'] and changed == [1], (w.queue, changed))
        w.queue.clear()
        me = agent.psutil.Process().name().lower().rsplit('.', 1)[0]
        w.check_forbidden([me], 5000)
        w.check_forbidden([me], 5020)
        check('PW8 금지 프로그램 실행: 켜져 있는 동안 한 번만, 목록이 비면 확인하지 않는다', len(w.queue) >= 1 and len({e['key'] for e in w.queue}) == len(w.queue) and w.queue[0]['data']['word'] == me, w.queue)
        w.queue.clear()

        class C:
            def __init__(s, st, l, r=None):
                s.status, s.laddr, s.raddr, s.pid = st, type('A', (), {'ip': l[0], 'port': l[1]}), r and type('A', (), {'ip': r[0], 'port': r[1]}), os.getpid()
        agent.psutil.net_connections = lambda kind: [C('LISTEN', ('0.0.0.0', 80)), C('ESTABLISHED', ('10.4.0.5', 5000), ('45.0.1.9', 443)), C('ESTABLISHED', ('10.4.0.5', 5001), ('8.8.8.8', 443)), C('ESTABLISHED', ('10.4.0.5', 80), ('46.1.1.1', 999))]
        agent._http_post_json = lambda s, p, b, timeout=0: {'rev': 'r1', 'nets': ['45.0.1.0/24', '46.1.1.1']}
        w.check_threats('r1', 6000)
        w.check_threats('r1', 6020)
        check('PW9 악성 IP는 PC 안에서 비교해 걸린 것만 보낸다', [(e['data']['remote'], e['data']['inbound']) for e in w.queue] == [('45.0.1.9', False), ('46.1.1.1', True)], w.queue)

        # ---- 서버
        for u, r in (('pw_a', 'ADMIN'), ('pw_o', 'OPERATOR'), ('pw_v', 'VIEWER')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        a, o, v = [_zt_client(u, r, '10.4.0.1') for u, r in (('pw_a', 'ADMIN'), ('pw_o', 'OPERATOR'), ('pw_v', 'VIEWER'))]
        import server
        pc = storage.enroll_pc_agent('pw-mid', 'SALES-PC', 'aa:bb:cc:00:00:09', 'Windows 11', 'pw-token')
        pc_id = storage.find_pc_by_token('pw-token')['id']
        storage.set_setting('pc_agent_auto_update', '0')
        pc_security.set_policy(dict(pc_security.get_policy(), forbiddenPrograms=['uTorrent']))
        storage.threat_list_save('manual', ['45.0.1.0/24', '46.1.1.1/32'], '', now)
        ti._PENDING.clear()
        ti.reload()
        cl = server.app.test_client()

        def report(events=None, ver='1.10.0'):
            report_ts = int(time.time() * 1000) + report.n
            report.n += 1
            return cl.post('/api/pc-agent/report', json={'token': 'pw-token', 'ts': report_ts, 'agentVersion': ver, 'hostname': 'SALES-PC', 'net': {'ip': '10.4.0.5'}, **({'watchEvents': events} if events else {})}).get_json()
        report.n = 0
        r0, r1 = report(ver='1.9.2'), report()
        tl = cl.post('/api/pc-agent/threat-list', json={'token': 'pw-token'}).get_json()
        check('PW10 새 에이전트에만 감시 설정을 주고, 목록은 등록된 PC만 받는다', 'watch' not in r0 and r1['watch']['forbidden'] == ['uTorrent'] and r1['watch']['threatRev'] == tl['rev'] and tl['nets'] == ['45.0.1.0/24', '46.1.1.1']
              and cl.post('/api/pc-agent/threat-list', json={'token': 'no'}).status_code == 404, (r0, r1, tl))

        def ev(kind, key, ts=None, **data):
            return {'kind': kind, 'key': key, 'ts': ts or now, 'data': data}
        inc = lambda: {i['message'].split('감시: ')[-1][:18]: i['severity'] for i in storage.load_open_incidents() if str(i['event_type']).startswith(pc_watch.EVENT_PREFIX)}
        ok = report([ev('malware', 'malware:D1', now - 5000, eventId=1116, threat='Trojan:X', path='C:\\a.exe'), ev('autorun', 'autorun:ok', where='run', name='Chat', command='C:\\c.exe', file='C:\\c.exe', sig='Valid', signer='Good Inc', exists=True),
                     ev('autorun', 'autorun:ps', where='run', name='Upd', command='powershell -enc AAAA', file='C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', sig='Valid', signer='Microsoft Windows', exists=True),
                     ev('autorun', 'autorun:un', where='task', name='X', command='C:\\Temp\\x.exe', file='C:\\Temp\\x.exe', sig='NotSigned', exists=True), ev('forbidden', 'forbidden:u', process='uTorrent.exe'),
                     ev('av', 'av:health', health='poor'), {'kind': ['x']}, 'x', ev('zzz', 'z')])
        st = v.get('/api/pc-watch').get_json()
        lv = {i['key']: i['level'] for i in st['items']}
        check('PW11 판정: 발견=위험, 서명된 자동 실행=기록만, 스크립트·서명 없음·금지 프로그램=주의', ok['ok'] and lv == {'malware:D1': 'crit', 'autorun:ok': 'info', 'autorun:ps': 'warn', 'autorun:un': 'warn', 'forbidden:u': 'warn', 'av:health': 'info'}
              and st['open'] == 4 and st['openCrit'] == 1 and st['supported'] == 1, st)
        check('PW12 위험·주의만 이벤트/장애에 한 건씩 남는다', len(inc()) == 4 and list(inc().values()).count('crit') == 1, inc())
        report([ev('malware', 'malware:D1', now - 4000, eventId=1117, threat='Trojan:X', action='격리', error='0x00000000'), ev('malware', 'malware:D1', now - 4500, eventId=1116, threat='Trojan:X')])
        m = next(i for i in v.get('/api/pc-watch').get_json()['items'] if i['key'] == 'malware:D1')
        check('PW13 백신이 치료하면 주의로 내려가고, 늦게 온 예전 기록이 되돌리지 않는다', m['level'] == 'warn' and '조치함' in m['title'] and m['count'] == 3, m)
        check('PW14 치료 실패는 위험', pc_watch.judge(ev('malware', 'x', eventId=1117, threat='T', error='0x80508023'))[0] == 'crit' and pc_watch.judge(ev('malware', 'x', eventId=1119, threat='T'))[0] == 'crit')
        rc = [c.post('/api/pc-watch/ack', json={'pcId': pc_id, 'key': 'malware:D1'}, **H).status_code for c in (v, o)]
        m = next(i for i in v.get('/api/pc-watch').get_json()['items'] if i['key'] == 'malware:D1')
        check('PW15 운영자부터 확인 처리할 수 있고, 확인하면 장애가 닫힌다', rc == [403, 200] and m['ackBy'] == 'pw_o' and len(inc()) == 3, (rc, m, inc()))
        report([ev('malware', 'malware:D1', now - 3000, eventId=1116, threat='Trojan:X')])
        old = len(inc())
        report([ev('malware', 'malware:D1', int(time.time() * 1000) + 60000, eventId=1116, threat='Trojan:X')])
        check('PW16 확인한 뒤 늦게 온 예전 기록은 다시 알리지 않고, 새로 생기면 다시 알린다', old == 3 and len(inc()) == 4, (old, inc()))
        o.post('/api/pc-watch/ack', json={'all': True}, **H)
        check('PW17 모두 확인', not inc() and v.get('/api/pc-watch').get_json()['open'] == 0, inc())
        # 알약을 쓰는 PC
        check('PW18 다른 백신을 쓰는 PC에서 Defender가 꺼진 것은 위험이 아니다', pc_watch.judge(ev('avoff', 'a', eventId=5001), False)[0] == 'crit' and pc_watch.judge(ev('avoff', 'a', eventId=5001), True)[0] == 'info')
        report([ev('threat', 't', remote='45.0.1.9', local='10.4.0.5', process='bad.exe'), ev('threat', 't2', remote='8.8.8.8', local='10.4.0.5', process='a.exe'), ev('threat', 't3', remote='46.1.1.1', local='10.4.0.5', process='s.exe', inbound=True)])
        ti.flush(now)
        hits = {h['remote']: h for h in ti.status(now)['hits']}
        check('PW19 PC가 찾은 악성 IP는 악성 IP 통신 화면에 프로그램 이름과 함께 나오고, 목록에 없는 것은 버린다', set(hits) == {'45.0.1.9', '46.1.1.1'} and hits['45.0.1.9']['detail'] == 'bad.exe' and hits['45.0.1.9']['name'] == 'SALES-PC'
              and hits['45.0.1.9']['status'] == 'crit' and hits['46.1.1.1']['status'] == 'in' and ti.status(now)['agents'] == 1, hits)
        rc = [c.put('/api/pc-watch/settings', json={'av': True, 'forbidden': False, 'autorun': False, 'threat': False}, **H).status_code for c in (o, a)]
        r2 = report([ev('forbidden', 'forbidden:q', process='q.exe')])
        check('PW20 끈 감시는 PC에도 알려주고, 와도 저장하지 않는다', rc == [403, 200] and r2['watch'] == {'canary': False, 'av': True, 'autorun': False, 'forbidden': [], 'block': False, 'threatRev': None}
              and 'forbidden:q' not in [i['key'] for i in v.get('/api/pc-watch').get_json()['items']], r2)
        z = {i['key']: i for i in zt_status.overview()['items']}
        check('PW21 제로 트러스트 현황 항목', z['pcwatch']['status'] == 'good' and z['pcwatch']['view'] == 'pcsecurity', z.get('pcwatch'))
        f = pc_security.assess({'av': [{'name': 'Windows Defender', 'enabled': True, 'upToDate': True}], 'defender': {'rtp': True, 'sigAgeDays': 0}, 'protect': {'folder': 0, 'pua': 1, 'network': 2}})
        check('PW22 Defender 추가 보호 상태를 보여주되 점수는 깎지 않는다', '랜섬웨어 보호 꺼짐' in f['facts']['protect'] and '원치 않는 앱 차단 켜짐' in f['facts']['protect'] and not [x for x in f['findings'] if x['key'] == 'protect'], f)
        storage.delete_pc_agent(pc_id)
        check('PW23 PC를 지우면 감시 기록도 지운다', not storage.pc_watch_list(0))
        shutil.rmtree(d, ignore_errors=True)
    finally:
        agent.autorun_items, agent.file_signatures, agent.antivirus_health, agent._http_post_json, agent.psutil.net_connections = saved
        ti._PENDING.clear()
        ti._INDEX, ti._AGENT_LIST = None, None
        ti._match.cache_clear()
        pc_security.reset_alert_limiter()
        undo()


def test_pc_agent_rollout():
    from collector import pc_agents
    undo = _ac_env()
    saved = pc_agents.latest_build
    H = {'headers': {'X-CSRF-Token': 'unittest-csrf'}}
    try:
        build = {'version': '1.9.2', 'sha256': 'x', 'size': 1, 'sig': 's'}
        pc_agents.latest_build = lambda p: build
        for i in (1, 2, 3):
            storage.enroll_pc_agent(f'ro-{i}', f'PC{i}', f'aa:bb:cc:00:01:0{i}', 'Windows 11', f'ro-t{i}')
        ids = {p['hostname']: p['id'] for p in storage.list_pc_agents()}
        conn = storage.get_db()
        conn.execute("UPDATE pc_agents SET agent_version='1.9.2'")
        conn.commit()
        conn.close()
        build['version'] = '1.10.0'                 # 서버와 새 에이전트가 한꺼번에 올라온 경우
        offers = lambda now, ver='1.9.2': [h for h, i in sorted(ids.items()) if pc_agents.update_offer(i, ver, 'x', now)]
        check('RO1 새 버전은 시험 PC를 고르기 전에는 아무 PC에도 나가지 않는다', pc_agents.rollout('x')['approved'] == '1.9.2' and pc_agents.held_version('x') == '1.10.0' and offers(1000) == [], pc_agents.rollout('x'))
        for u, r in (('ro_a', 'ADMIN'), ('ro_o', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        a, o = _zt_client('ro_a', 'ADMIN', '10.5.0.1'), _zt_client('ro_o', 'OPERATOR', '10.5.0.1')
        rc = [c.put('/api/pc-agents/rollout', json={'pilotFirst': True, 'pilots': [ids['PC2'], 'nope']}, **H) for c in (o, a)]
        j = rc[1].get_json()
        check('RO2 시험 PC는 관리자가 고르고, 그 PC에만 나간다', [r.status_code for r in rc] == [403, 200] and j['held'] == '1.10.0' and [p['hostname'] for p in j['pcs'] if p['pilot']] == ['PC2'] and offers(3000) == ['PC2'], j)
        j = a.put('/api/pc-agents/rollout', json={'approve': True}, **H).get_json()
        check('RO3 모든 PC에 적용하면 나머지에도 나가고, 시험 PC 선택은 남는다', j['held'] is None and offers(5000) == ['PC1', 'PC2', 'PC3'] and [p['hostname'] for p in j['pcs'] if p['pilot']] == ['PC2'], j)
        build['version'] = '1.11.0'
        check('RO4 다음 새 버전도 다시 시험 PC부터', pc_agents.held_version('x') == '1.11.0' and offers(9000, '1.10.0') == ['PC2'])
        a.put('/api/pc-agents/rollout', json={'pilotFirst': False}, **H)
        check('RO5 끄면 예전처럼 모두에게 바로 나간다', pc_agents.held_version('x') is None and offers(12000, '1.10.0') == ['PC1', 'PC2', 'PC3'])
    finally:
        pc_agents.latest_build = saved
        pc_agents.reset_update_offers()
        undo()


def test_ransom_guard():
    import hashlib
    import threading
    import agent
    undo_dirs = tempfile.mkdtemp(prefix='infrasight_rg_')
    try:
        ps = open('uninstall-agent.ps1', encoding='utf-8-sig').read()
        check('RG1 제거 프로그램이 에이전트가 만드는 미끼 파일과 같은 이름·내용을 지운다', hashlib.sha256(agent.canary_content()).hexdigest().upper() in ps and agent.CANARY_FIRST in ps and agent.CANARY_LAST in ps)
        c = agent.RenameCounter()
        for i in range(30):
            c.feed('renamed', rf'C:\d\사진{i}.jpeg', rf'C:\d\사진{i}.jpg', now=100)
            c.feed('renamed', rf'C:\d\a{i}.docx', rf'C:\d\b{i}.docx', now=100)
            c.feed('renamed', rf'C:\d\a{i}.zip.crdownload', rf'C:\d\a{i}.zip', now=100)
            c.feed('removed', rf'C:\d\app{i}.js', now=100)
            c.feed('added', rf'C:\d\app{i}.js.map', now=100)
            c.feed('added', rf'C:\d\a{i}.docx.bak', now=100)
            c.feed('removed', rf'C:\d\a{i}.docx', now=100)
        check('RG2 이름 바꾸기, 사진 확장자 정리, 내려받기, 백업 파일은 의심하지 않는다', c.triggered(101) is None, c.hits)
        for i in range(19):
            c.feed('renamed', rf'C:\d\a{i}.hwp', rf'C:\d\a{i}.hwp.Locked', now=200)
        c.feed('renamed', r'C:\d\a0.hwp', r'C:\d\a0.hwp.Locked', now=200)
        few = c.triggered(201)
        c.feed('renamed', r'C:\d\z.xlsx', r'C:\d\z.xlsx.locked', now=202)
        check('RG3 1분 안에 문서 20개가 같은 낯선 확장자로 바뀌면 의심한다', few is None and c.triggered(203) == ('locked', 20))
        for i in range(40):
            c.feed('renamed', rf'C:\d\s{i}.pdf', rf'C:\d\s{i}.pdf.enc', now=1000 + i * 10)
        check('RG4 천천히 하나씩 바뀐 것은 세지 않는다', c.triggered(1400) is None)
        for i in range(20):
            c.feed('added', rf'C:\d\n{i}.pptx.wcry', now=2000)
            c.feed('removed', rf'C:\d\n{i}.pptx', now=2001)
        check('RG5 새 파일을 쓰고 원본을 지우는 방식도 잡는다', c.triggered(2002) == ('wcry', 20))

        dirs = {n: os.path.join(undo_dirs, n) for n in ('documents', 'desktop', 'pictures')}
        for d in dirs.values():
            os.makedirs(d)
        w = agent.SecurityWatch('http://x', 't', path=os.path.join(undo_dirs, 'watch.json'))
        g = w.guard = agent.RansomGuard(w, folders=dirs)
        writers, agent.top_writers = agent.top_writers, lambda s=1: [{'name': 'evil.exe', 'path': 'C:\\evil.exe', 'kb': 9}]
        g._watch = lambda d: None
        try:
            g.step(1000)
            check('RG6 서버가 켜 주기 전에는 파일을 만들지 않는다', not any(os.listdir(d) for d in dirs.values()))
            other = os.path.join(dirs['desktop'], agent.CANARY_FIRST)
            with open(other, 'w') as f:
                f.write('user file')
            w.configure({'canary': True})
            g.step(1000)
            files = [p for p in agent.canary_paths(dirs) if p != other]
            hidden = os.name != 'nt' or all(os.stat(p).st_file_attributes & 2 for p in files)
            check('RG7 숨김 미끼 파일을 만들고, 이미 있던 사용자 파일은 건드리지 않는다', len(files) == 3 and all(agent._is_canary(p) for p in files) and hidden and open(other).read() == 'user file'
                  and [e['kind'] for e in w.queue] == ['decoy'] and w.queue[0]['data']['count'] == 3, w.queue)
            os.utime(files[0], (1, 1))
            g.step(1005)
            check('RG8 시각만 바뀌고 내용이 같으면(동기화 등) 넘긴다', len(w.queue) == 1 and not w.urgent)
            with open(files[0], 'r+b') as f:
                f.write(os.urandom(4096))
            os.rename(files[1], files[1] + '.LOCKED')
            g.step(1010)
            e = w.queue[-1]
            check('RG9 내용이 바뀌거나 확장자가 붙으면 바로 보고하고, 많이 쓰던 프로그램을 함께 적는다', w.urgent and e['kind'] == 'ransomware' and e['data']['count'] == 2 and e['data']['ext'] == '.LOCKED'
                  and e['data']['writers'][0]['name'] == 'evil.exe' and len(w.queue) == 2, w.queue)
            g.step(1015)
            check('RG10 같은 일을 5초마다 다시 보내지 않는다', len(w.queue) == 2)
            os.remove(files[2])
            g.step(1020)
            check('RG11 지워진 것은 랜섬웨어로 보지 않고, 1시간 뒤 다시 만든다', w.queue[-1]['kind'] == 'decoygone' and not os.path.exists(files[2]) and (g.step(1020 + 3700), os.path.exists(files[2]))[1], w.queue[-1])
            gone = dirs['pictures'] + '_x'
            g.step(1020 + 90000)
            n = len(w.queue)
            os.rename(dirs['pictures'], gone)
            g.step(1020 + 90005)
            check('RG12 폴더 자체가 안 보이면(네트워크 끊김) 알리지 않는다', len(w.queue) == n, w.queue[n:])
            os.rename(gone, dirs['pictures'])
            w.configure({'canary': False})
            g.step(1020 + 90010)
            left = [os.path.join(d, f) for d in dirs.values() for f in os.listdir(d)]
            check('RG13 끄면 만든 미끼 파일만 지운다', sorted(map(os.path.basename, left)) == sorted([agent.CANARY_FIRST, os.path.basename(files[1]) + '.LOCKED']) and other in left and not w.state.get('canaries'), left)
        finally:
            agent.top_writers = writers

        if os.name == 'nt':        # 진짜 Windows 알림으로 끝까지
            d = os.path.join(undo_dirs, 'real')
            os.makedirs(os.path.join(d, '하위'))
            for i in range(25):
                open(os.path.join(d, '하위', f'문서{i}.docx'), 'w').close()
            rc, stop = agent.RenameCounter(), threading.Event()
            th = threading.Thread(target=agent.watch_folder, args=(d, rc.feed, stop), daemon=True)
            th.start()
            time.sleep(0.5)
            for i in range(25):
                p = os.path.join(d, '하위', f'문서{i}.docx')
                os.rename(p, p + '.encrypted')
            hit = None
            for _ in range(50):
                hit = rc.triggered()
                if hit:
                    break
                time.sleep(0.1)
            stop.set()
            open(os.path.join(d, 'end.tmp'), 'w').close()
            th.join(3)
            check('RG14 실제 폴더에서 문서 확장자가 한꺼번에 바뀌는 것을 잡는다', hit and hit[0] == 'encrypted' and hit[1] >= 20 and not th.is_alive(), hit)
    finally:
        shutil.rmtree(undo_dirs, ignore_errors=True)


def test_ransomware_alarm_and_proposal():
    from collector import netsec, pc_agents, pc_locator, pc_security, pc_watch, quarantine_proposals as qp
    undo = _ac_env()
    H = {'headers': {'X-CSRF-Token': 'unittest-csrf'}}
    saved = (netsec.server_macs, netsec.quarantine_plan, storage._dispatch_alert, pc_watch._propose_now, pc_agents._LATEST)
    sent = []
    try:
        pc_security.reset_alert_limiter()
        netsec.server_macs = lambda: set()
        netsec.quarantine_plan = lambda mac, ip=None: {'deviceId': 'sw', 'deviceName': 'SW', 'ifName': '1/1/1', 'vlan': 1, 'otherMacs': []}
        storage._dispatch_alert = lambda sev, src, msg, force=False: sent.append((sev, msg))
        ticks = []
        pc_watch._propose_now = lambda: ticks.append(qp.tick())
        pc_agents._LATEST = {}
        storage.set_setting('pc_agent_auto_update', '0')
        storage.set_setting(qp.SETTING_KEY, json.dumps({'enabled': False, 'graceHours': 4, 'kinds': ['av']}))
        check('RA1 예전에 저장한 격리 제안 설정: 꺼짐은 그대로, 랜섬웨어 항목은 추가된다', qp.get_settings() == {'enabled': False, 'graceHours': 4, 'kinds': ['ransom', 'av']})
        qp.set_settings(qp.normalize_settings({'kinds': ['av']}))
        check('RA2 관리자가 랜섬웨어 항목을 빼면 빠진 채로 남는다', qp.get_settings()['kinds'] == ['av'])
        for u, r in (('ra_a', 'ADMIN'), ('ra_o', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        a, o = _zt_client('ra_a', 'ADMIN', '10.6.0.1'), _zt_client('ra_o', 'OPERATOR', '10.6.0.1')
        storage.enroll_pc_agent('ra-1', 'SALES-9', 'aa:bb:cc:00:06:01', 'Windows 11', 'ra-token')
        pc_id = storage.find_pc_by_token('ra-token')['id']
        cl, seq = server.app.test_client(), [0]

        def report(*events):
            seq[0] += 1
            now = int(time.time() * 1000)
            return cl.post('/api/pc-agent/report', json={'token': 'ra-token', 'ts': now + seq[0], 'agentVersion': '1.11.0', 'hostname': 'SALES-9', 'net': {'ip': '10.6.0.9', 'mac': 'aa:bb:cc:00:06:01'},
                                                       'watchEvents': [dict(e, ts=now) for e in events]}).get_json()
        alarm = {'kind': 'ransomware', 'key': 'ransomware:canary', 'data': {'count': 2, 'how': 'renamed', 'ext': '.locked', 'folders': ['Documents'], 'writers': [{'name': 'evil.exe', 'path': 'C:\\evil.exe', 'kb': 9}, 'x']}}
        r = report(alarm)
        st = a.get('/api/pc-watch').get_json()
        i = st['items'][0]
        check('RA3 랜섬웨어 의심은 위험으로 바로 알린다', r['ok'] and r['watch']['canary'] is True and i['level'] == 'crit' and '미끼 파일 2개' in i['title'] and '랜선' in i['detail'] and 'evil.exe' in i['detail']
              and [s for s, m in sent if '랜섬웨어 의심' in m] == ['crit'] and st['canaryPcs'] == 1, (i, sent))
        check('RA4 격리 제안을 꺼 두었으면 제안하지 않고, 화면에 꺼져 있다고 알린다', not qp.overview()['items'] and st['proposals'] is False)
        qp.set_settings({'enabled': True, 'graceHours': 4, 'kinds': ['ransom', 'av']})
        report({**alarm, 'key': 'ransomware:rename', 'data': {'count': 25, 'ext': '.locked'}})
        items = qp.overview()['items']
        check('RA5 켜 두었으면 기다리지 않고 바로 제안한다(포트는 끄지 않음)', len(items) == 1 and len(items[0]['reasons']) == 2 and '확장자가 한꺼번에' in ' '.join(items[0]['reasons']) and items[0]['plan']['ifName'] == '1/1/1'
              and not storage.quarantine_active_for(mac='aa:bb:cc:00:06:01'), items)
        check('RA6 다른 알림이 많아 묶는 중이어도 랜섬웨어 의심은 따로 알린다', (lambda: ([pc_security._alert_slot() for _ in range(9)], sent.clear(), storage.pc_watch_ack(pc_id, 'x', 'x', 1),
              report({**alarm, 'key': 'ransomware:other'}), any('랜섬웨어 의심' in m for _, m in sent))[-1])(), sent)
        a.post(f"/api/netsec/proposals/{items[0]['id']}/dismiss", json={'period': '7d'}, **H)
        qp.tick()
        quiet = not qp.overview()['items']
        time.sleep(0.02)
        report(alarm)
        check('RA7 보류한 뒤에는 조용하지만, 의심이 또 생기면 다시 제안한다', quiet and len(qp.overview()['items']) == 1, qp.overview()['items'])
        o.post('/api/pc-watch/ack', json={'all': True}, **H)
        check('RA8 위험 감시에서 확인하면 제안도 바로 사라진다', not qp.overview()['items'] and not pc_watch.ransom_alarms() and not qp.current_dangers(pc_id), qp.overview()['items'])
        j = pc_watch.judge
        check('RA9 미끼 파일이 지워진 것: 한 폴더면 기록, 여러 폴더면 주의', j({'kind': 'decoygone', 'data': {'count': 1, 'folders': 1}})[0] == 'info' and j({'kind': 'decoygone', 'data': {'count': 3, 'folders': 3}})[0] == 'warn'
              and '막았을' in j({'kind': 'decoy', 'data': {'count': 1, 'blocked': 4}})[2])
    finally:
        netsec.server_macs, netsec.quarantine_plan, storage._dispatch_alert, pc_watch._propose_now, pc_agents._LATEST = saved
        pc_security.reset_alert_limiter()
        undo()


def test_block_forbidden():
    import subprocess
    import sys
    import agent
    from collector import pc_agents, pc_security, pc_watch
    d = tempfile.mkdtemp(prefix='infrasight_bl_')
    saved = (agent.show_block_notice, pc_agents._LATEST)
    notices, procs, undo = [], [], _ac_env()
    H = {'headers': {'X-CSRF-Token': 'unittest-csrf'}}
    try:
        for w, want in (('utorrent', True), ('곰플', True), ('pc', False), ('곰', False)):
            check(f'BL1 종료에 쓸 수 있는 단어인지 에이전트와 서버의 기준이 같다: {w}', agent.block_word_ok(w) is want and pc_watch.block_word_ok(w) is want)
        win = os.environ.get('SystemRoot', r'C:\Windows')
        check('BL2 Windows·Defender·InfraSight는 끄지 않는다', os.name != 'nt' or (agent.block_protected('notepad.exe', os.path.join(win, 'System32', 'notepad.exe')) and agent.block_protected('InfraSightAgent.exe', r'D:\x\InfraSightAgent.exe')
              and agent.block_protected('python.exe', r'C:\InfraSight\python\python.exe') and agent.block_protected('MsMpEng.exe', r'C:\ProgramData\Microsoft\Windows Defender\Platform\1\MsMpEng.exe')
              and not agent.block_protected('uTorrent.exe', r'C:\Users\u\AppData\Roaming\uTorrent\uTorrent.exe') and not agent.block_protected('x.exe', r'C:\Windows2\x.exe')))
        if os.name == 'nt':
            agent.show_block_notice = notices.append
            exe = os.path.join(d, 'itblockdemo.exe')           # 이 시험만 쓰는 이름의 복사본. 다른 프로그램은 맞을 수 없다
            shutil.copy(os.path.join(win, 'System32', 'PING.EXE'), exe)

            def run():
                p = subprocess.Popen([exe, '-n', '60', '127.0.0.1'], stdout=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
                procs.append(p)
                return p
            w = agent.SecurityWatch('http://x', 't', path=os.path.join(d, 'w.json'))
            words, T = ['itblockdemo'], 100000
            p1 = run()
            time.sleep(0.3)
            w.check_forbidden(words, T)
            check('BL3 자동 종료가 꺼져 있으면 알리기만 한다', [e['data'].get('result') for e in w.queue] == [None] and p1.poll() is None and not w.closing, w.queue)
            w.check_forbidden(words, T + 5, True)
            check('BL4 켜는 순간 이미 실행 중이던 것도 대상이고, 바로 끄지 않고 먼저 알린다', len(w.closing) == 1 and p1.poll() is None and (time.sleep(0.2), notices)[1] == ['itblockdemo.exe'], (w.closing, notices))
            w.check_forbidden(words, T + 10, False)
            w.check_forbidden(words, T + 30, False)
            check('BL5 기다리는 동안 관리자가 끄면 종료하지 않는다', p1.poll() is None and not w.closing)
            w.check_forbidden(words, T + 40, True)
            w.check_forbidden(words, T + 45, True)
            alive = p1.poll() is None
            w.check_forbidden(words, T + 51, True)
            check('BL6 10초가 지나면 종료하고 결과를 보낸다', alive and p1.poll() is not None and w.queue[-1]['data']['result'] == 'killed' and w.queue[-1]['key'] == 'forbidden:itblockdemo.exe', w.queue)
            n = len(w.queue)
            p2 = run()
            time.sleep(0.3)
            w.check_forbidden(words, T + 60, True)
            w.check_forbidden(words, T + 71, True)
            check('BL7 다시 실행해도 또 종료하고, 같은 알림은 한 시간에 한 번만', p2.poll() is not None and len(w.queue) == n)
            p3 = run()
            time.sleep(0.3)
            w.check_forbidden(['zzz-none'], T + 80, True)
            w.check_forbidden(['zzz-none'] + words, T + 85, True)
            w.check_forbidden(['zzz-none'] + words, T + 96, True)
            check('BL8 목록에 새로 넣은 프로그램은 이미 실행 중이어도 종료한다', p3.poll() is not None)

            class Denied:
                pid = 999999
                def is_running(self): return True
                def terminate(self): raise agent.psutil.AccessDenied(1)
            data = lambda word, path: {'process': 'x.exe', 'product': '', 'path': path, 'user': None, 'word': word}
            w.queue.clear()
            w._block(Denied(), (1, 1), data('xx', r'D:\x.exe'), T)
            w._block(Denied(), (2, 1), data('xxx', ''), T)
            w._block(Denied(), (3, 1), data('xxx', os.path.join(win, 'x.exe')), T)
            r1 = [e['data']['result'] for e in w.queue]
            w._block(Denied(), (4, 1), dict(data('xxx', r'D:\x.exe'), process='y.exe'), T)
            w._finish_closing(T + 11)
            check('BL9 짧은 단어·Windows 프로그램은 끄지 않고, 권한이 없어 못 끈 것은 알린다', r1 == ['weak', 'denied', 'protected'] and w.queue[-1]['data']['result'] == 'denied' and not w.closing, w.queue)
            w.configure({'forbidden': words, 'block': 'yes'})
            w.step_block(T + 200)
            check('BL10 서버가 분명하게 켜 준 경우(true)에만 종료한다', not w.blocking)

        # ---- 서버
        storage.set_setting('pc_agent_auto_update', '0')
        pc_agents._LATEST = {}
        for u, r in (('bl_a', 'ADMIN'), ('bl_o', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        a, o = _zt_client('bl_a', 'ADMIN', '10.7.0.1'), _zt_client('bl_o', 'OPERATOR', '10.7.0.1')
        nostep = _zt_client('bl_a', 'ADMIN', '10.7.0.1', stepped_up=False)
        ids = {}
        for i, h in enumerate(('BL-1', 'BL-2')):
            storage.enroll_pc_agent(f'bl-{i}', h, f'aa:bb:cc:00:07:0{i}', 'Windows 11', f'bl-token-{i}')
            ids[h] = storage.find_pc_by_token(f'bl-token-{i}')['id']
        pc_security.set_policy(dict(pc_security.get_policy(), forbiddenPrograms=['uTorrent', 'pc']))
        cl, seq = server.app.test_client(), [0]

        def report(i, events=(), **k):
            seq[0] += 1
            now = int(time.time() * 1000)
            return cl.post('/api/pc-agent/report', json={'token': f'bl-token-{i}', 'ts': now + seq[0], 'agentVersion': '1.12.0', 'hostname': f'BL-{i + 1}', 'net': {'ip': f'10.7.0.{i + 5}'},
                                                       'watchEvents': [dict(e, ts=now) for e in events], **k}).get_json()['watch']
        on = {'av': True, 'forbidden': True, 'autorun': True, 'threat': True, 'canary': True, 'block': True}
        put = lambda c, b: c.put('/api/pc-watch/settings', json=b, **H)
        check('BL11 처음에는 꺼져 있다', report(0)['block'] is False and a.get('/api/pc-watch').get_json()['settings']['block'] is False)
        rc = [put(o, on).status_code, bool(put(nostep, on).get_json().get('stepUp')), report(0)['block']]
        check('BL12 관리자가 본인 확인을 해야만 켤 수 있다', rc == [403, True, False], rc)
        report(0, posture={'av': [{'name': 'Defender', 'enabled': True, 'upToDate': True}], 'programs': ['uTorrent 3.6', 'uTorrent Web', 'Google Chrome', 'PC Manager']})
        pv = lambda c, **b: c.post('/api/pc-watch/block-preview', json=b, **H)
        r = {x['word']: x for x in pv(a).get_json()['words']}
        r2 = pv(a, words=['chrome', 'nothing-here']).get_json()['words']
        check('BL13 켜기 전에 종료될 프로그램을 보여준다', sorted(r['uTorrent']['programs']) == ['uTorrent 3.6', 'uTorrent Web'] and r['uTorrent']['pcs'] == 1 and r['pc']['usable'] is False
              and [(x['total'], x['pcs']) for x in r2] == [(1, 1), (0, 0)] and pv(o).status_code == 403 and pc_security.get_policy()['forbiddenPrograms'] == ['uTorrent', 'pc'], (r, r2))
        report(1)
        s = put(a, {**on, 'blockExempt': [ids['BL-2'], 'pc-unknown', 5]}).get_json()
        check('BL14 켜면 예외 PC만 빼고 적용되고, 예외 PC도 알림은 계속된다', s['settings']['block'] and s['settings']['blockExempt'] == [ids['BL-2']] and s['blockPcs'] == 2 and report(0)['block'] is True
              and (lambda c: (c['block'], c['forbidden']))(report(1)) == (False, ['uTorrent', 'pc']), s['settings'])
        ev = lambda name, res: {'kind': 'forbidden', 'key': 'forbidden:' + name, 'data': {'process': name, 'result': res, 'path': 'D:\\' + name}}
        report(0, [ev('a.exe', 'killed'), ev('b.exe', 'denied'), ev('c.exe', 'protected'), ev('d.exe', 'weak'), ev('e.exe', 'bogus')])
        t = {i['key'][-5:]: (i['title'], i['detail']) for i in a.get('/api/pc-watch').get_json()['items'] if i['kind'] == 'forbidden'}
        check('BL15 종료한 것과 못 한 것을 이유와 함께 보여준다', '종료함' in t['a.exe'][0] and '종료하지 못함' in t['b.exe'][0] and '관리자 권한' in t['b.exe'][1] and '종료하지 않음' in t['c.exe'][0] and '짧아' in t['d.exe'][1] and '실행' in t['e.exe'][0], t)
        put(a, {**on, 'forbidden': False})
        c1 = report(0)
        put(a, on)
        check('BL16 실행 감시를 끄면 자동 종료도 꺼지고, 예외 목록은 남는다', c1['block'] is False and c1['forbidden'] == [] and pc_watch.get_settings()['blockExempt'] == [ids['BL-2']])
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
            p.wait(5)
        agent.show_block_notice, pc_agents._LATEST = saved
        pc_security.reset_alert_limiter()
        undo()
        shutil.rmtree(d, ignore_errors=True)


def test_zero_trust_status():
    from collector import zt_status
    undo = _ac_env()
    saved = (zt_status._network,)
    try:
        for u, r in (('zs_admin', 'ADMIN'), ('zs_op', 'OPERATOR')):
            storage.create_user(u, 'Unittest-Pass-123!', r)
        a, op = _zt_client('zs_admin', 'ADMIN', '10.3.0.1'), _zt_client('zs_op', 'OPERATOR', '10.3.0.1')
        r = a.get('/api/security/zero-trust')
        d = r.get_json()
        it = {i['key']: i for i in d['items']}
        check('ZS1 다섯 분야를 모두 확인하고 오류가 없다', {i['pillar'] for i in d['items']} == set(zt_status.PILLARS) and not [k for k in it if k.startswith('error-')]
              and sum(d['counts'].values()) == d['total'] == len(it), [k for k in it if k.startswith('error-')])
        check('ZS2 꺼진 것은 적용됨으로 보이지 않는다', it['admin2fa']['status'] == 'crit' and it['backup']['status'] == 'crit' and it['siem']['status'] == 'warn'
              and it['scope']['status'] == 'warn' and 'zs_op' in it['scope']['text'] and it['audit']['status'] == 'good', it)
        storage.set_security_policy(True, ['10.3.0.0/24'])
        it = {i['key']: i for i in zt_status.overview()['items']}
        check('ZS3 의무화해도 등록하지 않은 관리자가 있으면 주의', it['admin2fa']['status'] == 'warn' and 'zs_admin' in it['admin2fa']['text'] and it['adminip']['status'] == 'good', it['admin2fa'])
        storage.set_security_policy(False, [])
        # 실제 자료가 있을 때: 기기/장비/PC가 하나도 없는 DB에서는 드러나지 않는 오류가 있었다(2026-12-20)
        now = int(time.time() * 1000)
        conn = storage.get_db()
        conn.execute("INSERT INTO devices(id,category,name,mode,ip,token,fields,created_at) VALUES ('sw1','net','SW-1','snmp','10.3.0.9',NULL,'{}',0)")
        conn.commit()
        conn.close()
        storage.nac_observe([{'mac': 'aa:bb:cc:00:00:01', 'status': 'new', 'new': True, 'device_id': 'sw1', 'if_name': 'Gi1/0/1'}], now)
        storage.enroll_pc_agent('zs-mid', 'ZS-PC', 'aa:bb:cc:00:00:02', 'Windows 11', 'zs-token')
        d = zt_status.overview()
        it = {i['key']: i for i in d['items']}
        check('ZS3a 기기·장비·PC가 있어도 모든 분야가 나온다', not [k for k in it if k.startswith('error-')] and '1대' in it['nac']['text'] and it['nac']['status'] == 'warn'
              and it['snmp']['status'] != 'good' and '전체 1대' in it['posture']['text'], {k: v['text'] for k, v in it.items()})
        check('ZS4 관리자만 볼 수 있다', op.get('/api/security/zero-trust').status_code == 403)

        def boom(now):
            raise RuntimeError('x')
            yield
        zt_status._network = boom
        d = zt_status.overview()
        check('ZS5 한 분야에서 오류가 나도 나머지는 보인다', any(i['key'] == 'error-네트워크' and i['status'] == 'unknown' for i in d['items']) and len(d['items']) > 5)
        views = set(re.findall(r"^  (\w+): \{skeleton:", open('index.html', encoding='utf-8').read(), re.M))
        check('ZS6 안내하는 화면이 실제로 있다', all(i['view'] in views for i in d['items'] if i['view']), views)
    finally:
        zt_status._network, = saved
        undo()


def test_topology_compute_links():
    """토플로지 1단계(2026-12-21): 이미 모은 MAC 표/ARP/LLDP만으로 실제 연결을 찾는지.
    가짜 자료(장비 IP·MAC은 예시값)로만 확인 -- 실제 장비에 묻지 않음."""
    from collector import topology
    now = 1_800_000_000_000
    old = now - 2 * 24 * 3600 * 1000
    devices = [
        {'id': 'core', 'category': 'net', 'name': 'core', 'ip': '10.0.0.1'},
        {'id': 'sw2', 'category': 'net', 'name': 'sw2', 'ip': '10.0.0.2'},
        {'id': 'sw3', 'category': 'net', 'name': 'sw3', 'ip': '10.0.0.3'},
        {'id': 'fw', 'category': 'net', 'name': 'fw', 'ip': '10.0.0.9'},
        {'id': 'srv', 'category': 'server', 'name': 'srv', 'ip': '10.0.0.50'},
        {'id': 'hubsrv', 'category': 'server', 'name': 'hubsrv', 'ip': '10.0.0.60'},
    ]
    identities = {'core': {'chassis_mac': '00:1a:2b:01:00:00'}, 'sw2': {'chassis_mac': '00:1A:2B:02:00:00'}}
    arps = [{'ip': '10.0.0.3', 'mac': '00:1a:2b:03:00:05', 'last_seen': now},
            {'ip': '10.0.0.50', 'mac': 'aa:bb:cc:00:00:50', 'last_seen': now},
            {'ip': '10.0.0.60', 'mac': 'aa:bb:cc:00:00:60', 'last_seen': now}]

    def m(dev, port, mac, seen=now):
        return {'device_id': dev, 'if_name': port, 'mac': mac, 'last_seen': seen}
    macs = [
        # core <-> sw2: 서로의 MAC을 봄(양쪽 확인), 하루 넘게 다시 안 보임
        m('core', 'Gi1/0/2', '00:1a:2b:02:00:01', old), m('sw2', 'Gi1/0/48', '00:1a:2b:01:00:02', old),
        # sw3 MAC이 core Gi1/0/3(MAC 1개)과 sw2 Gi1/0/48(MAC 여러 개) 둘 다에 보임 -> 가까운 core 쪽만
        m('core', 'Gi1/0/3', '00:1a:2b:03:00:07'), m('sw2', 'Gi1/0/48', '00:1a:2b:03:00:07'),
        m('sw2', 'Gi1/0/48', 'aa:00:00:00:00:01'), m('sw2', 'Gi1/0/48', 'aa:00:00:00:00:02'),
        # 서버: sw2 Gi1/0/10에 혼자 -> 연결 / hubsrv: sw3 포트에 MAC 6개 -> 미등록 허브 너머라 잇지 않음
        m('sw2', 'Gi1/0/10', 'aa:bb:cc:00:00:50'),
        m('sw3', 'Gi0/5', 'aa:bb:cc:00:00:60'),
    ] + [m('sw3', 'Gi0/5', f'bb:00:00:00:00:0{i}') for i in range(5)]
    lldp = [
        {'from_device_id': 'core', 'to_device_id': 'fw', 'local_port': 'Gi1/0/1', 'remote_port': 'port1', 'discovered_at': now},
        # sw3이 LLDP로 core를 봄 -> 같은 쌍의 MAC 추정보다 우선
        {'from_device_id': 'sw3', 'to_device_id': 'core', 'local_port': '49', 'remote_port': 'Gi1/0/3', 'discovered_at': now},
        {'from_device_id': 'core', 'to_device_id': 'ghost', 'local_port': '1', 'remote_port': '1', 'discovered_at': now},
    ]
    links = topology.compute_links(devices, macs, arps, lldp, identities, now_ms=now)
    by = {frozenset((l['a'], l['b'])): l for l in links}

    l = by.get(frozenset(('core', 'sw2')))
    check('TP1 MAC table: both switches saw each other -> confirmed link with both ports, stale after a day',
          l and l['source'] == 'mac' and l['confirmed'] and l['aPort'] == 'Gi1/0/2' and l['bPort'] == 'Gi1/0/48'
          and l['stale'] is True, l)
    check('TP2 same MAC on two switches -> only the closest (fewest MACs on the port) is linked',
          frozenset(('sw2', 'sw3')) not in by, sorted(map(sorted, by)))
    l = by.get(frozenset(('core', 'sw3')))
    check('TP3 LLDP beats the MAC guess for the same pair; each side keeps its own port name',
          l and l['source'] == 'lldp' and l['aPort'] == 'Gi1/0/3' and l['bPort'] == '49' and not l['confirmed']
          and l['stale'] is False, l)
    l = by.get(frozenset(('core', 'fw')))
    check('TP4 one-sided LLDP link is drawn but not "confirmed"',
          l and l['source'] == 'lldp' and l['aPort'] == 'Gi1/0/1' and l['bPort'] == 'port1' and not l['confirmed'], l)
    l = by.get(frozenset(('srv', 'sw2')))
    check('TP5 server alone on a switch port is attached to that switch (endpoint)',
          l and l['endpoint'] and l['a'] == 'sw2' and l['aPort'] == 'Gi1/0/10', l)
    check('TP6 server behind a port with many MACs (unregistered switch/hub) is NOT attached',
          not any('hubsrv' in k for k in by), sorted(map(sorted, by)))
    check('TP7 LLDP neighbor that is not a registered device is ignored', not any('ghost' in k for k in by))
    check('TP8 no links from empty data', topology.compute_links([], [], [], [], {}, now_ms=now) == [])


def test_topology_own_macs_without_lldp():
    """2026-12-27: LLDP가 꺼진 현장 -- LLDP chassis MAC도, 장비 IP의 ARP도 없을 때 표준 SNMP로 읽은
    자기 MAC(브리지 MAC + 인터페이스 MAC)만으로 스위치끼리 연결을 찾는지. 예시값만 씀."""
    from collector import topology, snmp_collector
    from pysnmp.proto.rfc1902 import OctetString
    now = 1_800_000_000_000
    devices = [{'id': 'a', 'category': 'net', 'name': 'a', 'ip': '10.9.0.1'},
               {'id': 'b', 'category': 'net', 'name': 'b', 'ip': '10.9.0.2'}]
    m = lambda dev, port, mac: {'device_id': dev, 'if_name': port, 'mac': mac, 'last_seen': now}
    # b의 VLAN 인터페이스 MAC이 a의 Gi1/0/24에, a의 포트 MAC이 b의 25번에 보임
    macs = [m('a', 'Gi1/0/24', '00:aa:bb:02:10:41'), m('a', 'Gi1/0/5', 'cc:00:00:00:00:01'),
            m('b', '25', '00:aa:bb:01:20:18')]
    check('OM1 LLDP·ARP 없이 chassis MAC만 없으면 예전엔 연결을 못 찾음',
          topology.compute_links(devices, macs, [], [], {}, now_ms=now) == [])
    ids = {'a': {'chassis_mac': None, 'own_macs': '00:aa:bb:01:20:00,00:aa:bb:01:20:18'},
           'b': {'own_macs': '00:aa:bb:02:10:41'}}
    links = topology.compute_links(devices, macs, [], [], ids, now_ms=now)
    l = links[0] if len(links) == 1 else None
    check('OM2 표준 SNMP 자기 MAC으로 양쪽 확인 연결 + 양쪽 포트',
          l and l['source'] == 'mac' and l['confirmed'] and l['aPort'] == 'Gi1/0/24' and l['bPort'] == '25', links)
    vals = [OctetString(hexValue='00aabb012000'), OctetString(hexValue='000000000000'),
            OctetString(hexValue='0180c2000000'), OctetString(''), OctetString(hexValue='00aabb012000'),
            OctetString(hexValue='00aabb012018')]
    check('OM3 SNMP 값 -> 자기 MAC: 0·멀티캐스트·빈 값 빼고 중복 없이',
          snmp_collector._own_macs_from(vals) == {'00:aa:bb:01:20:00', '00:aa:bb:01:20:18'})
    # 이중화: 스택 1번·2번 포트에서 하나씩(STP가 한쪽을 막아도 LLDP는 둘 다 알려 줌)
    lldp2 = [{'from_device_id': 'a', 'to_device_id': 'b', 'local_port': 'Gi1/0/48', 'remote_port': '25', 'discovered_at': now},
             {'from_device_id': 'a', 'to_device_id': 'b', 'local_port': 'Gi2/0/48', 'remote_port': '26', 'discovered_at': now},
             {'from_device_id': 'b', 'to_device_id': 'a', 'local_port': '25', 'remote_port': 'GigabitEthernet1/0/48', 'discovered_at': now}]
    links = topology.compute_links(devices, macs, [], lldp2, ids, now_ms=now)
    l = links[0] if len(links) == 1 else {}
    check('OM5 이중화: 두 장비 사이 선은 하나, pairs에 대기 포트까지 모든 포트 짝',
          l.get('source') == 'lldp' and l.get('confirmed') and l.get('aPort') == 'Gi1/0/48'
          and {'aPort': 'Gi2/0/48', 'bPort': '26'} in l.get('pairs', []) and {'aPort': 'Gi1/0/48', 'bPort': '25'} in l.get('pairs', [])
          and {'aPort': 'GigabitEthernet1/0/48', 'bPort': '25'} in l.get('pairs', []), links)
    owners = topology.net_mac_owners(
        [{'id': 'a', 'ip': '10.9.0.1'}, {'id': 'b', 'ip': '10.9.0.2'}, {'id': 'c', 'ip': '10.9.0.3'}],
        {'00:aa:bb:03:00:01': '10.9.0.3', '00:aa:bb:02:10:41': '192.168.41.252'},
        {'a': {'own_macs': '00:aa:bb:01:20:18,00:00:0c:07:ac:05'}, 'b': {'own_macs': '00:aa:bb:02:10:41,00:aa:bb:01:20:18'}})
    check('OM6 MAC -> 네트워크 장비: 자기 MAC·관리 IP의 ARP MAC, 두 장비가 같이 가진 MAC과 게이트웨이 가상 MAC은 제외',
          owners == {'00:aa:bb:02:10:41': 'b', '00:aa:bb:03:00:01': 'c'}, owners)
    check('OM7 게이트웨이 가상 MAC 종류(HSRP v1/v2, VRRP, GLBP)',
          [topology.virtual_gateway_kind(x) for x in ('00:00:0C:07:AC:05', '0000.0c9f.f001', '00:00:5e:00:01:0a', '00:07:b4:00:01:02', '00:aa:bb:00:00:01')]
          == ['HSRP', 'HSRP', 'VRRP', 'GLBP', None])
    # OM8 (2026-12-28 현장): cisco 23 - HPE 1, HPE 3 - Arbua 1 구성에서 HPE가 cisco LLDP를 넘겨줘 Arbua 1번에
    # cisco도 보였다 -> Arbua-cisco 직결로 그리지 않는다. HPE 포트 이름 " Interface" 꼬리, Junos ".0" 단위 정리.
    devs = [{'id': i, 'category': 'net', 'name': i, 'ip': ''} for i in ('cs', 'hp', 'ar', 'jn')]
    lldp = [{'from_device_id': 'hp', 'to_device_id': 'ar', 'local_port': 'GigabitEthernet1/0/3 Interface', 'remote_port': '1'},
            {'from_device_id': 'ar', 'to_device_id': 'hp', 'local_port': '1', 'remote_port': 'GigabitEthernet1/0/3 Interface'},
            {'from_device_id': 'ar', 'to_device_id': 'cs', 'local_port': '1', 'remote_port': 'GigabitEthernet1/0/23'}]
    idents = {'cs': {'own_macs': '00:cc:00:00:00:17'}, 'jn': {'own_macs': '00:dd:00:00:00:41'}}
    macs = [{'device_id': 'jn', 'mac': '00:cc:00:00:00:17', 'if_name': 'ge-0/0/0.0', 'last_seen': 1},
            {'device_id': 'cs', 'mac': '00:dd:00:00:00:41', 'if_name': 'GigabitEthernet1/0/15', 'last_seen': 1}]
    got = {(l['a'], l['aPort'], l['b'], l['bPort']) for l in topology.compute_links(devs, macs, [], lldp, idents) if not l['endpoint']}
    check('OM8 넘겨받은 LLDP 이웃 제외 + HPE "Interface" 꼬리·Junos 논리 단위 이름 정리',
          got == {('ar', '1', 'hp', 'GigabitEthernet1/0/3'), ('cs', 'GigabitEthernet1/0/15', 'jn', 'ge-0/0/0')}, got)
    # PM1~PM5 (2026-12-29 포트맵 "직접 연결만"): cisco 23 - HPE 1, HPE 3 - Arbua 1(LLDP 양쪽), cisco 24에 PC 5대,
    # Aruba 47은 PC들이 지나가는(더 먼) 포트, Aruba 48/cisco 2는 MAC 수가 같아 어느 쪽인지 모르는 포트.
    devs = [{'id': i, 'category': 'net', 'name': i, 'ip': ''} for i in ('cs', 'hp', 'ar', 'ab')]
    idents = {'cs': {'own_macs': '00:cc:00:00:00:17'}, 'hp': {'own_macs': '00:ee:00:00:00:01'}, 'ar': {'own_macs': '00:ab:00:00:00:01'}}
    lldp = [{'from_device_id': 'hp', 'to_device_id': 'ar', 'local_port': 'GigabitEthernet1/0/3', 'remote_port': '1'},
            {'from_device_id': 'ar', 'to_device_id': 'hp', 'local_port': '1', 'remote_port': 'GigabitEthernet1/0/3'}]
    CS, HP, AR = '00:cc:00:00:00:17', '00:ee:00:00:00:01', '00:ab:00:00:00:01'
    pc = ['00:11:00:00:00:%02x' % i for i in range(10)]
    place = {('cs', 'GigabitEthernet1/0/23'): [HP, pc[9]], ('cs', 'GigabitEthernet1/0/24'): pc[1:6],
             ('hp', 'GigabitEthernet1/0/1'): [CS] + pc[1:6], ('hp', 'GigabitEthernet1/0/3'): [AR], ('hp', 'GigabitEthernet1/0/5'): [pc[9]],
             ('ar', '1'): [HP, CS, pc[1], pc[2], pc[9]], ('ab', '47'): pc[1:7], ('ab', '48'): pc[7:9], ('cs', 'GigabitEthernet1/0/2'): pc[7:9]}
    macs = [{'device_id': d, 'mac': m, 'if_name': p, 'last_seen': 1} for (d, p), L in place.items() for m in L]
    links = topology.compute_links(devs, macs, [], lldp, idents)
    got = {(l['a'], l['aPort'], l['b'], l['bPort']) for l in links if not l['endpoint']}
    check('PM1 LLDP 양쪽 확인 포트(Arbua 1)에 보인 다른 스위치 MAC으로는 직결을 추정하지 않는다',
          got == {('ar', '1', 'hp', 'GigabitEthernet1/0/3'), ('cs', 'GigabitEthernet1/0/23', 'hp', 'GigabitEthernet1/0/1')}, got)
    owners = topology.net_mac_owners(devs, {}, idents)
    def cls(did):
        ents = [{'mac': m, 'if_name': p} for (d, p), L in place.items() if d == did for m in L]
        topology.classify_port_macs(did, ents, devs, macs, links, owners)
        return {(e['if_name'], e['mac']): e.get('beyond') for e in ents}
    ar, hp, cs, ab = cls('ar'), cls('hp'), cls('cs'), cls('ab')
    check('PM2 스위치끼리 잇는 포트: 상대 스위치 자신만 직접, 나머지는 상대 너머',
          ar[('1', HP)] is None and ar[('1', CS)] == {'via': ['hp']} and ar[('1', pc[1])] == {'via': ['hp']}
          and cs[('GigabitEthernet1/0/23', HP)] is None and cs[('GigabitEthernet1/0/23', pc[9])] == {'via': ['hp']}
          and hp[('GigabitEthernet1/0/1', CS)] is None and hp[('GigabitEthernet1/0/1', pc[2])] == {'via': ['cs']}, (ar, cs, hp))
    check('PM3 PC 쪽 포트: 그 MAC이 가장 가깝게 보이는 포트에서는 직접',
          all(cs[('GigabitEthernet1/0/24', m)] is None for m in pc[1:6]) and hp[('GigabitEthernet1/0/5', pc[9])] is None, cs)
    check('PM4 더 가까운 포트가 다른 스위치에 있으면 너머(어디인지 함께), 그곳에만 보이는 MAC은 직접',
          ab[('47', pc[1])] == {'dev': 'cs', 'port': 'GigabitEthernet1/0/24'} and ab[('47', pc[6])] is None, ab)
    check('PM5 MAC 수가 같아 어느 쪽인지 모르면 숨기지 않는다',
          ab[('48', pc[7])] is None and cs[('GigabitEthernet1/0/2', pc[7])] is None, (ab, cs))
    storage.save_device_identity('om-dev', own_macs=['00:AA:BB:01:20:18', '00:aa:bb:01:20:00'])
    storage.save_device_identity('om-dev', sys_name='sw-om')
    got = storage.load_device_identities().get('om-dev') or {}
    check('OM4 자기 MAC 저장(소문자·정렬), 이름만 다시 저장해도 MAC 목록 유지',
          got.get('own_macs') == '00:aa:bb:01:20:00,00:aa:bb:01:20:18' and got.get('sys_name') == 'sw-om', got)


def test_password_policy_and_session_max():
    """제로 트러스트 가이드라인 2.0 (2026-12-29): 비밀번호 규칙(4.2.2) + 로그인 유지 최대 시간(1.2.2)."""
    import password_policy as pp
    from collector import login_guard as lg, login_watch
    ok = ['Unittest-Pass-123!', 'Demo-Only-2026!', 'k7#Rm2qX', 'blue-river-ocean']
    bad = {'Ab1!x': '8자', 'abcdefghij': '3가지', 'abcdef12': '3가지', 'Password1!': '흔한', 'P@ssw0rd!': '흔한',
           'Admin2026!': '흔한', '1Q2w3e4r!': '흔한', 'Qwer1234!': '연속', 'Xaaaa#91k': '같은 문자', 'pp_user-K9x!': '아이디'}
    got_ok = {p: pp.check(p, 'pp_user') for p in ok}
    got_bad = {p: pp.check(p, 'pp_user') for p in bad}
    check('PP1 비밀번호 규칙: 조합·길이·아이디·반복·연속·흔한 단어(변형 포함)',
          all(v is None for v in got_ok.values()) and all(got_bad[p] and bad[p] in got_bad[p] for p in bad), (got_ok, got_bad))
    test_dir = tempfile.mkdtemp(prefix='infrasight_pp_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'pp.db')
    login_watch.reset_dedup()
    lg.reset_memory()
    try:
        storage.init_db()
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        storage.create_user('pp_admin', 'Unittest-Pass-123!', 'ADMIN')
        a = _zt_client('pp_admin', 'ADMIN', '127.0.0.1')
        r1 = a.post('/api/users', json={'username': 'pp_user', 'password': 'password12', 'role': 'VIEWER'}, headers=hdr)
        r2 = a.post('/api/users', json={'username': 'pp_user', 'password': 'Green#Tree42', 'role': 'VIEWER'}, headers=hdr)
        uid = next(u['id'] for u in storage.list_users() if u['username'] == 'pp_user')
        r3 = a.put(f'/api/users/{uid}', json={'password': 'pp_user!Strong9'}, headers=hdr)
        check('PP2 계정 추가·관리자 재설정에도 규칙 적용', r1.status_code == 400 and r2.status_code == 200 and r3.status_code == 400
              and '아이디' in r3.get_json()['error'], (r1.get_json(), r2.get_json(), r3.get_json()))

        def change(cur, new):
            c = _zt_client('pp_user', 'VIEWER', '127.0.0.1')
            return c.post('/api/auth/change-password', json={'currentPassword': cur, 'newPassword': new}, headers=hdr)
        seq = [('Green#Tree42', 'Blue#Lake73'), ('Blue#Lake73', 'Green#Tree42'), ('Blue#Lake73', 'Red#Hill58'),
               ('Red#Hill58', 'Gold#Sand61'), ('Gold#Sand61', 'Mint#Cave29'), ('Mint#Cave29', 'Green#Tree42')]
        codes = [change(c, n).status_code for c, n in seq]
        check('PP3 최근 비밀번호(지금 것 + 이전 3개)는 다시 쓸 수 없고, 그보다 오래된 것은 된다',
              codes == [200, 400, 200, 200, 200, 200], codes)
        check('PP4 지금 비밀번호가 틀리면 401', change('Wrong#Pass11', 'Pink#Rock35').status_code == 401)

        storage.create_user('pp_old', 'password12', 'VIEWER')          # 규칙 전에 만든 계정(약한 비밀번호)
        c = server.app.test_client()
        c.environ_base['REMOTE_ADDR'] = '127.0.0.1'
        j = c.post('/api/auth/login', json={'username': 'pp_old', 'password': 'password12'}).get_json()
        weak_listed = [u['username'] for u in storage.list_users() if u['password_weak']]
        r = c.post('/api/auth/change-password', json={'currentPassword': 'password12', 'newPassword': 'Fresh#Start84'},
                   headers={'X-CSRF-Token': j.get('csrfToken', '')})
        j2 = server.app.test_client().post('/api/auth/login', json={'username': 'pp_old', 'password': 'Fresh#Start84'},
                                           environ_base={'REMOTE_ADDR': '127.0.0.1'}).get_json()
        check('PP5 기존 약한 비밀번호도 로그인은 되고 바꾸기를 권한다, 바꾸면 표시가 사라진다',
              j.get('weakPassword') is True and weak_listed == ['pp_old'] and r.status_code == 200 and j2.get('weakPassword') is False,
              (j, weak_listed, r.get_json(), j2))

        p = storage.get_security_policy()
        put = lambda **k: a.put('/api/security/policy', json=dict({'requireAdminTotp': False, 'adminAllowedNetworks': ''}, **k), headers=hdr)
        r_bad, r_ok = put(sessionMaxHours=5), put(sessionMaxHours=4)
        check('SM1 기본 12시간, 정해진 값(0/4/8/12/24)만 저장', p['sessionMaxHours'] == 12 and r_bad.status_code == 400
              and r_ok.status_code == 200 and storage.get_security_policy()['sessionMaxHours'] == 4, (p, r_bad.get_json()))
        v = _zt_client('pp_user', 'VIEWER', '10.0.0.5')
        with v.session_transaction() as s:
            sid = s['sid']
        fresh = v.get('/api/auth/me').status_code
        conn = storage.get_db()
        conn.execute('UPDATE login_sessions SET created_at=? WHERE sid=?', (int(time.time() * 1000) - 5 * 3600 * 1000, sid))
        conn.commit()
        conn.close()
        lg.reset_memory()
        listed = [s['id'] for s in a.get('/api/security/logins').get_json()['sessions']]
        r = v.get('/api/auth/me')
        conn = storage.get_db()
        n_audit = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='SESSION_MAX_AGE' AND username='pp_user'").fetchone()[0]
        conn.close()
        check('SM2 로그인하고 최대 시간이 지나면 쓰는 중이어도 끊고 감사 로그를 남긴다(세션 목록에서도 빠짐)',
              fresh == 200 and sid not in listed and r.status_code == 401 and r.get_json()['error'] == 'session_max_age'
              and v.get('/api/auth/me').status_code == 401 and n_audit == 1, (fresh, r.get_json(), n_audit))
        put(sessionMaxHours=0)
        v2 = _zt_client('pp_user', 'VIEWER', '10.0.0.5')
        with v2.session_transaction() as s:
            sid2 = s['sid']
        conn = storage.get_db()
        conn.execute('UPDATE login_sessions SET created_at=? WHERE sid=?', (int(time.time() * 1000) - 30 * 86400 * 1000, sid2))
        conn.commit()
        conn.close()
        lg.reset_memory()
        check('SM3 "제한 없음"이면 오래된 세션도 그대로', v2.get('/api/auth/me').status_code == 200)
    finally:
        storage.DB_PATH = orig_path
        lg.reset_memory()


def test_topology_neighbor_matching():
    """토플로지 1단계: LLDP/CDP 이웃을 등록 장비와 IP -> MAC -> 이름(도메인·대소문자 무시) 순으로 맞추는지."""
    from collector import lldp as lldp_mod
    test_dir = tempfile.mkdtemp(prefix='infrasight_topo_match_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'topo.db')
    try:
        storage.init_db()
        now_ms = int(time.time() * 1000)
        conn = storage.get_db()
        conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at) VALUES ('core','net','cisco','snmp','10.0.0.1','{}',?)", (now_ms,))
        conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at) VALUES ('sw2','net','HPE','snmp','10.0.0.2','{}',?)", (now_ms,))
        conn.execute("INSERT INTO devices(id,category,name,mode,ip,fields,created_at) VALUES ('sw3','net','4층','snmp','10.0.0.3','{}',?)", (now_ms,))
        conn.commit()
        conn.close()
        storage.save_device_identity('sw2', chassis_mac='44:31:92:6d:03:9f', sys_name='HPE-5500.corp.local')
        storage.save_device_identity('sw2', sys_name='HPE-5500.corp.local')   # MAC 없이 다시 저장해도 MAC 유지
        storage.save_device_identity('sw3', sys_name=None)                    # 값이 없으면 아무것도 안 만듦
        ids = storage.load_device_identities()
        check('TM1 device identity keeps the earlier MAC when only the name is saved again',
              ids.get('sw2', {}).get('chassis_mac') == '44:31:92:6d:03:9f' and 'sw3' not in ids, ids)
        f = storage.match_neighbor_device
        check('TM2 match by management IP', f(ip='10.0.0.2', exclude_id='core') == 'sw2')
        check('TM3 match by chassis MAC (case-insensitive)', f(chassis_mac='44:31:92:6D:03:9F', exclude_id='core') == 'sw2')
        check('TM4 match by the name the device reports, domain/case ignored', f(name='hpe-5500', exclude_id='core') == 'sw2')
        check('TM5 match by registered name, CDP serial in parentheses ignored', f(name='CISCO(FOC1234X)', exclude_id='sw2') == 'core')
        check('TM6 never matches the reporting device itself', f(ip='10.0.0.2', exclude_id='sw2') is None)
        check('TM7 unknown neighbor -> no match (no new device invented)', f(name='unknown-sw', ip='10.9.9.9') is None)
        lldp_mod.apply_discovered_links('core', [{'sysName': 'HPE-5500', 'portId': 'Gi1/0/1', 'localPort': 'Gi1/0/23'},
                                                 {'sysName': 'nobody', 'portId': '1', 'localPort': 'Gi1/0/24'}])
        rows = [(r['from_device_id'], r['to_device_id'], r['local_port'], r['remote_port'])
                for r in storage.load_device_links() if r['link_type'] == 'lldp']
        check('TM8 discovered neighbor saved with port names, unknown one skipped',
              rows == [('core', 'sw2', 'Gi1/0/23', 'Gi1/0/1')], rows)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_lldp_walk_reads_ports_ips_and_cdp():
    """토플로지 1단계: LLDP 이웃의 관리 IP·MAC·포트 이름과 Cisco CDP 이웃까지 읽는지(가짜 SNMP 응답)."""
    from collector import lldp as L
    tables = {
        L.OID_LLDP_REM_SYS_NAME: {'0.23.1': 'HPE'},
        L.OID_LLDP_REM_PORT_ID: {'0.23.1': b'\x44\x31\x92\x6d\x03\xa0'},   # 포트 ID가 MAC인 장비 -> 포트 설명을 쓴다
        L.OID_LLDP_REM_PORT_DESC: {'0.23.1': 'GigabitEthernet1/0/1'},
        L.OID_LLDP_LOC_CHASSIS_ID: {'0': b'\x34\xbd\xc8\xcc\x8c\x00'},
        L.OID_LLDP_REM_CHASSIS_ID: {'0.23.1': b'\x44\x31\x92\x6d\x03\x9f'},
        L.OID_LLDP_LOC_PORT_DESC: {'23': 'Gi1/0/23'},
        L.OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE: {'0.23.1.1.4.10.0.0.2': 2},
        L.OID_CDP_CACHE_DEVICE_ID: {'10101.1': 'SW-X.corp(FOC1)'},
        L.OID_CDP_CACHE_DEVICE_PORT: {'10101.1': 'GigabitEthernet0/1'},
        L.OID_CDP_CACHE_ADDRESS: {'10101.1': b'\x0a\x00\x00\x07'},
    }

    async def fake_walk(engine, ip, auth_data, port, oid, timeout, return_status=False):
        t = dict(tables.get(oid, {}))
        return (t, True) if return_status else t

    orig = sc._snmp_walk
    try:
        sc._snmp_walk = fake_walk
        r = asyncio.run(L.walk_lldp_neighbors(None, '0.0.0.0', None, 161, if_descr={'10101': 'Gi1/0/48'}))
    finally:
        sc._snmp_walk = orig
    n = sorted(r['neighbors'], key=lambda x: x['sysName'])
    check('TW1 own chassis MAC read (used to recognise this switch in other switches\' MAC tables)',
          r['localChassisMac'] == '34:bd:c8:cc:8c:00' and r['confirmed'] is True, r)
    check('TW2 LLDP neighbor: name, MAC, management IP, local port NAME, remote port desc when port ID is a MAC',
          len(n) == 2 and n[0] == {'sysName': 'HPE', 'portId': 'GigabitEthernet1/0/1', 'localPort': 'Gi1/0/23',
                                   'chassisMac': '44:31:92:6d:03:9f', 'mgmtIp': '10.0.0.2'}, n)
    check('TW3 CDP neighbor read with its IP and our port name from ifDescr',
          len(n) == 2 and n[1].get('cdp') and n[1]['mgmtIp'] == '10.0.0.7' and n[1]['localPort'] == 'Gi1/0/48'
          and n[1]['portId'] == 'GigabitEthernet0/1', n)


def test_topology_state_api():
    """토플로지 1단계: 지도 편집(위치·크기·추가 아이콘·직접 그린 선·숨김)을 서버에 저장 -- 권한과 값 검사."""
    test_dir = tempfile.mkdtemp(prefix='infrasight_topo_api_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'topo.db')
    try:
        storage.init_db()
        storage.create_user('ut_topo_viewer', 'Unittest-Pass-123!', 'VIEWER')
        storage.create_user('ut_topo_oper', 'Unittest-Pass-123!', 'OPERATOR')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        check('TS1 login required', server.app.test_client().get('/api/topology/state').status_code == 401)
        v = _zt_client('ut_topo_viewer', 'VIEWER', '192.168.30.36')
        j = v.get('/api/topology/state').get_json()
        check('TS2 nothing saved yet -> saved=False with empty fields (screen then uploads its local copy once)',
              j == {'layout': {}, 'saved': False, 'sizes': {}, 'customNodes': [], 'customLinks': [],
                    'hiddenLinks': [], 'hiddenNodes': []}, j)
        body = {'layout': {'core': {'x': 10, 'y': 20.5}, 'bad': {'x': 'abc', 'y': 1}, '': {'x': 1, 'y': 1}},
                'sizes': {'core': 500, 'sw2': 5, 'srv': 60},
                'customNodes': [{'id': 'custom-1', 'label': 'X' * 100, 'icon': 'cloud', 'x': 1, 'y': 2},
                                {'id': 'custom-2', 'label': 'evil', 'icon': '<script>', 'x': 0, 'y': 0}, 'junk'],
                'customLinks': [['custom-1', 'core'], ['only-one'], ['a', 5], 'junk'],
                'hiddenLinks': ['core::sw2', 7], 'hiddenNodes': ['srv']}
        check('TS3 VIEWER cannot change the map', v.put('/api/topology/state', json=body, headers=hdr).status_code == 403)
        o = _zt_client('ut_topo_oper', 'OPERATOR', '192.168.30.36')
        r = o.put('/api/topology/state', json=body, headers=hdr)
        check('TS4 OPERATOR saves the map', r.status_code == 200, r.get_data(as_text=True)[:200])
        j = v.get('/api/topology/state').get_json()
        check('TS5 positions saved, broken ones dropped', j['saved'] is True and j['layout'] == {'core': {'x': 10, 'y': 20.5}}, j['layout'])
        check('TS6 icon sizes kept within 28-96', j['sizes'] == {'core': 96, 'sw2': 28, 'srv': 60}, j['sizes'])
        check('TS7 added icons: label cut to 60, unknown icon -> question, junk dropped',
              [(c['id'], len(c['label']), c['icon']) for c in j['customNodes']] == [('custom-1', 60, 'cloud'), ('custom-2', 4, 'question')],
              j['customNodes'])
        check('TS8 drawn links / hidden lists keep only well-formed entries',
              j['customLinks'] == [['custom-1', 'core']] and j['hiddenLinks'] == ['core::sw2'] and j['hiddenNodes'] == ['srv'], j)
        check('TS9 non-object body rejected', o.put('/api/topology/state', json=[1, 2], headers=hdr).status_code == 400)
        r = o.put('/api/topology/state', json={'layout': {f'n{i}': {'x': 0, 'y': 0} for i in range(2001)}}, headers=hdr)
        check('TS10 too many positions rejected', r.status_code == 400)
        r = v.get('/api/topology/links').get_json()
        check('TS11 /api/topology/links also returns the discovered links', isinstance(r.get('discovered'), list), r)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_topology_plans_api():
    """토플로지 도면(2026-12-21): 도면 그림 올리기·위치 저장·이름 바꾸기·삭제 -- 권한, 그림 형식 검사, 위치 범위."""
    import io, struct, zlib
    test_dir = tempfile.mkdtemp(prefix='infrasight_topo_plan_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'plan.db')

    def png(w, h):
        ihdr = struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)
        raw = b''.join(b'\x00' + b'\xff' * (w * 3) for _ in range(h))
        chunk = lambda t, d: struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d))
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')

    def up(c, data, name='3F', group='', fname='a.png'):
        return c.post('/api/topology/plans', data={'file': (io.BytesIO(data), fname), 'name': name, 'group': group},
                      headers={'X-CSRF-Token': 'unittest-csrf'}, content_type='multipart/form-data')
    try:
        storage.init_db()
        storage.create_user('ut_plan_viewer', 'Unittest-Pass-123!', 'VIEWER')
        storage.create_user('ut_plan_oper', 'Unittest-Pass-123!', 'OPERATOR')
        hdr = {'X-CSRF-Token': 'unittest-csrf'}
        check('TP-P1 login required', server.app.test_client().get('/api/topology/plans').status_code == 401)
        v = _zt_client('ut_plan_viewer', 'VIEWER', '192.168.30.36')
        o = _zt_client('ut_plan_oper', 'OPERATOR', '192.168.30.36')
        check('TP-P2 no plans yet', v.get('/api/topology/plans').get_json() == {'plans': []})
        check('TP-P3 VIEWER cannot upload', up(v, png(40, 30)).status_code == 403)
        r = up(o, png(40, 30), name='  본사   3층  ', group='본사 3층')
        j = r.get_json() or {}
        plan = j.get('plan') or {}
        check('TP-P4 OPERATOR uploads a PNG; size read from the file, name tidied',
              r.status_code == 200 and (plan.get('width'), plan.get('height'), plan.get('mime'), plan.get('name'), plan.get('group')) == (40, 30, 'image/png', '본사 3층', '본사 3층'), j)
        pid = plan.get('id')
        img = v.get(f'/api/topology/plans/{pid}/image')
        check('TP-P5 VIEWER gets the image with the stored type and nosniff',
              img.status_code == 200 and img.mimetype == 'image/png' and img.headers.get('X-Content-Type-Options') == 'nosniff' and img.data[:4] == b'\x89PNG',
              (img.status_code, img.mimetype))
        svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' + b' ' * 40
        bad = [up(o, svg, fname='x.png'), up(o, b'%PDF-1.7' + b'0' * 100, fname='x.pdf'), up(o, b'GIF89a' + b'0' * 100, fname='x.gif'), up(o, png(8, 8))]
        check('TP-P6 SVG / PDF / GIF / tiny images refused (type checked from the bytes, not the name)',
              [b.status_code for b in bad] == [400, 400, 400, 400], [b.status_code for b in bad])
        check('TP-P7 file over 1.9MB refused', up(o, png(40, 30) + b'0' * 1_900_000).status_code in (400, 413))
        jpeg = (b'\xff\xd8\xff\xe0' + struct.pack('>H', 16) + b'JFIF\x00' + b'\x00' * 9
                + b'\xff\xc0' + struct.pack('>HBHHB', 11, 8, 600, 800, 1) + b'\x01\x11\x00' + b'\x00' * 20)
        r = up(o, jpeg, name='2F', fname='b.jpg')
        p2 = (r.get_json() or {}).get('plan') or {}
        check('TP-P8 JPEG size read from the SOF header (800 x 600)', (p2.get('width'), p2.get('height'), p2.get('mime')) == (800, 600, 'image/jpeg'), r.get_json())
        webp = b'RIFF' + struct.pack('<I', 30) + b'WEBPVP8X' + struct.pack('<I', 10) + b'\x00' * 4 + (1199).to_bytes(3, 'little') + (899).to_bytes(3, 'little') + b'\x00' * 8
        r = up(o, webp, name='1F', fname='c.webp')
        p3 = (r.get_json() or {}).get('plan') or {}
        check('TP-P9 WebP size read (1200 x 900)', (p3.get('width'), p3.get('height'), p3.get('mime')) == (1200, 900, 'image/webp'), r.get_json())
        body = {'positions': {'sw1': {'x': 10, 'y': 5}, 'sw2': {'x': 999, 'y': -4}, 'bad': {'x': 'a', 'y': 1}, '': {'x': 1, 'y': 1}, 'x' * 300: {'x': 1, 'y': 1}}}
        check('TP-P10 VIEWER cannot move devices on a plan', v.put(f'/api/topology/plans/{pid}', json=body, headers=hdr).status_code == 403)
        r = o.put(f'/api/topology/plans/{pid}', json=body, headers=hdr)
        pos = ((r.get_json() or {}).get('plan') or {}).get('positions')
        check('TP-P11 positions kept inside the image, broken ids dropped',
              r.status_code == 200 and pos == {'sw1': {'x': 10, 'y': 5}, 'sw2': {'x': 40, 'y': 0}}, pos)
        r = o.put(f'/api/topology/plans/{pid}', json={'positions': {f'n{i}': {'x': 0, 'y': 0} for i in range(2001)}}, headers=hdr)
        check('TP-P12 too many positions rejected', r.status_code == 400)
        check('TP-P13 empty name rejected', o.put(f'/api/topology/plans/{pid}', json={'name': '   '}, headers=hdr).status_code == 400)
        r = o.put(f'/api/topology/plans/{pid}', json={'name': '본사 3층 (신관)'}, headers=hdr)
        lst = v.get('/api/topology/plans').get_json()['plans']
        check('TP-P14 rename keeps positions; list has no image bytes',
              r.status_code == 200 and lst[0]['name'] == '본사 3층 (신관)' and lst[0]['positions'].get('sw1') == {'x': 10, 'y': 5}
              and 'image' not in lst[0] and len(lst) == 3, lst)
        acts = [a for (a,) in storage.get_db().execute("SELECT action FROM audit_log WHERE action LIKE 'TOPO_PLAN%' ORDER BY id").fetchall()]
        check('TP-P15 upload and rename recorded in the audit log (moves are not)',
              acts == ['TOPO_PLAN_ADD', 'TOPO_PLAN_ADD', 'TOPO_PLAN_ADD', 'TOPO_PLAN_RENAME'], acts)
        check('TP-P16 VIEWER cannot delete', v.delete(f'/api/topology/plans/{pid}', headers=hdr).status_code == 403)
        r = o.delete(f'/api/topology/plans/{pid}', headers=hdr)
        check('TP-P17 OPERATOR deletes; image then 404',
              r.status_code == 200 and v.get(f'/api/topology/plans/{pid}/image').status_code == 404
              and o.delete(f'/api/topology/plans/{pid}', headers=hdr).status_code == 404)
        for i in range(server.TOPO_PLAN_MAX - 2):
            storage.topo_plan_add(f'p{i}', '', 'image/png', b'x', 20, 20)
        check('TP-P18 plan count limited', up(o, png(40, 30)).status_code == 400)
    finally:
        storage.DB_PATH = orig_path
        shutil.rmtree(test_dir, ignore_errors=True)


def test_topology_switch_pcs():
    """토플로지 2단계(2026-12-21): 스위치마다 그 아래 단말 수와 PC 에이전트 보안 요약을 세는지(가짜 자료)."""
    from collector import topology
    now = 1_800_000_000_000
    old = now - 2 * 24 * 3600 * 1000
    devices = [{'id': 'core', 'category': 'net', 'name': 'core', 'ip': '10.0.0.1'},
               {'id': 'sw2', 'category': 'net', 'name': 'sw2', 'ip': '10.0.0.2'},
               {'id': 'srv', 'category': 'server', 'name': 'srv', 'ip': '10.0.0.50'}]
    identities = {'core': {'chassis_mac': '00:1a:2b:01:00:00'}, 'sw2': {'chassis_mac': '00:1a:2b:02:00:00'}}
    arps = [{'ip': '10.0.0.50', 'mac': 'aa:bb:cc:00:00:50', 'last_seen': now},
            {'ip': '10.0.1.7', 'mac': 'dd:00:00:00:00:07', 'last_seen': now}]

    def m(dev, port, mac, seen=now):
        return {'device_id': dev, 'if_name': port, 'mac': mac, 'last_seen': seen}
    macs = [m('core', 'Gi1/0/2', '00:1a:2b:02:00:01'), m('sw2', 'Gi1/0/48', '00:1a:2b:01:00:02'),   # core<->sw2
            # PC 3대가 sw2 포트에 있고, 위쪽 core 업링크 포트에도 같은 MAC이 보임 -> sw2에만 센다
            m('sw2', 'Gi1/0/5', 'dd:00:00:00:00:05'), m('sw2', 'Gi1/0/6', 'dd:00:00:00:00:06'), m('sw2', 'Gi1/0/7', 'dd:00:00:00:00:07'),
            m('core', 'Gi1/0/2', 'dd:00:00:00:00:05'), m('core', 'Gi1/0/2', 'dd:00:00:00:00:06'),
            m('sw2', 'Gi1/0/8', 'dd:00:00:00:00:08', old),            # 하루 넘게 안 보임 -> 안 셈
            m('core', 'Gi1/0/10', 'aa:bb:cc:00:00:50'),               # 등록된 서버 -> 단말로 안 셈
            m('core', 'Gi1/0/20', 'ee:00:00:00:00:01')]               # core 아래 프린터 1대
    links = topology.compute_links(devices, macs, arps, [], identities, now_ms=now)
    pcs = [{'id': 'p5', 'mac': 'DD-00-00-00-00-05', 'ip': '10.0.1.5', 'online': True},
           {'id': 'p7', 'mac': None, 'ip': '10.0.1.7', 'online': False},            # MAC 모름 -> ARP로 IP의 MAC
           {'id': 'px', 'mac': 'ff:00:00:00:00:01', 'ip': '10.9.9.9', 'online': True}]  # 어디에도 안 보임
    r = topology.compute_switch_pcs(devices, macs, arps, links, identities, pcs, {'p5': 'crit', 'p7': 'warn'}, now_ms=now)
    check('TC1 PCs counted once, under the closest switch (not the uplink above), stale/registered MACs skipped',
          r.get('sw2', {}).get('endpoints') == 3 and r.get('sw2', {}).get('ports') == 3
          and r.get('core', {}).get('endpoints') == 1, r)
    check('TC2 agent PCs matched by MAC (any format) or by IP->MAC, with online and security counts',
          {k: r['sw2'][k] for k in ('agents', 'online', 'crit', 'warn')} == {'agents': 2, 'online': 1, 'crit': 1, 'warn': 1}
          and r['core']['agents'] == 0, r)
    check('TC3 no data -> empty summary', topology.compute_switch_pcs([], [], [], [], {}, [], {}, now_ms=now) == {})
    test_dir = tempfile.mkdtemp(prefix='infrasight_topo_pcs_')
    orig_path = storage.DB_PATH
    storage.DB_PATH = os.path.join(test_dir, 'topo.db')
    try:
        storage.init_db()
        storage.create_user('ut_topo_pcs', 'Unittest-Pass-123!', 'VIEWER')
        topology.summary(force=True)
        j = _zt_client('ut_topo_pcs', 'VIEWER', '192.168.30.36').get('/api/state').get_json()
        check('TC4 /api/state carries the per-switch summary for the map', isinstance(j.get('topoPcs'), dict) and isinstance(j.get('topoLinks'), list),
              {k: j.get(k) for k in ('topoPcs', 'topoLinks')})
    finally:
        storage.DB_PATH = orig_path
        topology.summary(force=True)
        shutil.rmtree(test_dir, ignore_errors=True)


def main():
    for fn in (
        test_mac_from_oid_suffix, test_collect_mac_vlan_table,
        test_mac_vlan_from_dot1q_oid_suffix, test_collect_mac_vlan_table_prefers_dot1q_when_available, test_collect_mac_cisco_per_vlan,
        test_lag_members,
        test_replace_mac_table,
        test_top_level_module_indices, test_replace_lldp_links,
        test_lldp_bidirectional_confirmation, test_lldp_walk_distinguishes_failure_from_confirmed_empty,
        test_sample_snmp_lldp_gate_respects_confirmed_flag, test_snmp_cpu_budget_and_if_cache, test_loadstats_summary, test_topology_layout_persistence,
        test_topology_compute_links, test_topology_own_macs_without_lldp, test_topology_neighbor_matching, test_lldp_walk_reads_ports_ips_and_cdp,
        test_topology_state_api, test_topology_switch_pcs, test_topology_plans_api, test_pc_install_code, test_agent_check_ui_rows, test_private_python,
        test_device_delete_cleans_links,
        test_hp_icfsensor_env, test_h3c_entity_env, test_entity_sensor_env, test_cisco_fru_env, test_foundry_chassis_env,
        test_vendor_profile_resolution, test_mib_standard_vs_vendor_separation, test_server_category_module_filter,
        test_compute_counter_delta, test_hc_counter_fallback_full_coverage, test_hc_counter_fallback_partial_coverage,
        test_sample_snmp_flags_low_confidence_traffic, test_poe_port_mapping, test_error_recent_increase, test_config_backup_diff, test_config_backup_content_admin_only, test_config_backup_files, test_prevent_idle_sleep, test_config_backup_check_history, test_prune_backups, test_agent_startup_task_check, test_pc_locator, test_arp_storage, test_pc_agents, test_pc_stage3, test_report_clock,
        test_related_network_failure_correlation,
        test_ack_then_recovery, test_ack_then_escalate_reopens, test_agent_mode_escalation,
        test_maintenance_suppresses_and_renotifies, test_escalation_tier_order_stable_across_enable_disable,
        test_alert_retry_queue,
        test_agent_token_not_in_argv,
        test_classify_snmp_error, test_snmp_get_returns_tuple_on_unreachable,
        test_sflow_classic_sample_captures_version_and_direction, test_sflow_expanded_sample_offset_fixed,
        test_netflow_v5_captures_version_and_direction, test_flow_parse_error_tracking_and_status_merge,
        test_cisco_syslog_login_success, test_cisco_syslog_login_failed, test_cisco_syslog_logout,
        test_cisco_syslog_ignores_unrelated_messages, test_device_access_log_merges_with_audit_log_history,
        test_device_access_log_unmatched_ip_falls_back_to_ip,
        test_junos_syslog_login_success, test_junos_syslog_login_failed, test_junos_syslog_ignores_unrelated_messages,
        test_syslog_listener_tries_multiple_vendor_parsers, test_nxos_syslog, test_switch_link_ports,
        test_cisco_syslog_config_changed_with_username, test_cisco_syslog_config_changed_without_username,
        test_comware_syslog_login_failed, test_comware_syslog_logout, test_comware_syslog_config_changed,
        test_comware_syslog_login_success, test_comware_syslog_logout_with_username,
        test_cisco_syslog_config_logged_command,
        test_infer_session_source_ip,
        test_arubaswitch_syslog_login_success,
        test_db_concurrent_writes_no_lock_errors, test_metrics_aggregation_idempotent_on_rerun,
        test_scheduler_job_survives_disk_full_write_failure, test_backup_integrity_check_rejects_corrupt_file,
        test_backup_failure_triggers_incident_and_health_log, test_restore_verifies_separate_copy_before_touching_live_db,
        test_sla_insufficient_data_distinguished_from_healthy,
        test_cert_check_detects_expiry_and_ip_mismatch, test_sanitize_excel_cell_blocks_formula_injection,
        test_escape_pdf_text_blocks_markup_injection, test_network_export_sanitizes_community_against_formula_injection,
        test_agent_report_rejects_stale_replayed_requests,
        test_health_subsystems_do_not_cross_contaminate, test_health_record_tick_error_backward_compatible_single_arg,
        test_health_disk_check_reports_real_free_space, test_escalation_and_alert_retry_ticks_report_to_alerts_subsystem,
        test_check_remote_ports_does_not_live_probe_telnet_for_comware_and_aruba,
        test_check_remote_ports_live_probes_telnet_when_hp_device_is_down,
        test_validate_service_ports, test_tcp_check_detailed_distinguishes_refused_from_success,
        test_check_service_ports_end_to_end,
        test_scheduler_resolves_vendor_via_sysdescr_when_db_column_is_generic,
        test_check_remote_ports_still_live_probes_other_vendors,
        test_metrics_retention_per_device_commits, test_public_rate_limiter_is_thread_safe,
        test_health_public_tolerates_short_collector_gap, test_collection_error_incident_closed_after_restart,
        test_config_backup_reports_snmp_unknown_vendor_reason,
        test_allowed_networks_parsing_and_matching,
        test_security_policy_admin_ip_and_totp_enforcement,
        test_pc_security_assessment_rules,
        test_pc_security_ingest_and_incident_lifecycle,
        test_agent_version_file_matches_agent_version,
        test_linux_agent_install,
        test_step_up_reconfirmation_for_sensitive_actions,
        test_login_watch_alerts,
        test_netsec_unknown_devices_quarantine_snmp,
        test_pc_security_scale_alert_grouping,
        test_pc_agent_auto_update,
        test_pc_agent_silent_install,
        test_pc_agent_version_persisted_immediately,
        test_pc_groups,
        test_agent_tray,
        test_pc_tray,
        test_agent_uninstaller_matches_agent,
        test_audit_log_pages,
        test_overview_pc_card,
        test_audit_chain_detects_tampering,
        test_agent_tls_transport,
        test_agent_tls_server_side,
        test_agent_update_signature,
        test_security_policy_operator_totp_and_hours,
        test_backup_vault_file_format,
        test_backup_vault_server,
        test_backup_vault_new_pc_restore,
        test_login_guard,
        test_device_trust,
        test_quarantine_proposals,
        test_menu_search,
        test_bulk_device_group,
        test_mac_search,
        test_device_scope,
        test_temporary_elevation,
        test_account_review,
        test_vuln_check,
        test_siem_forward,
        test_zero_trust_status,
        test_config_audit,
        test_server_check,
        test_threat_ip,
        test_pc_watch,
        test_pc_agent_rollout,
        test_ransom_guard,
        test_block_forbidden,
        test_ransomware_alarm_and_proposal,
        test_reset_admin_2fa_tool,
        test_password_policy_and_session_max,
    ):
        try:
            fn()
        except Exception as e:
            check(fn.__name__, False, f'raised {type(e).__name__}: {e}')

    passed = sum(1 for _, s, _ in results if s == 'PASS')
    failed = sum(1 for _, s, _ in results if s == 'FAIL')
    print(f"\n=== {passed} passed, {failed} failed (of {len(results)}) ===")
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
