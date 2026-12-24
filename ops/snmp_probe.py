"""등록된 SNMP 장비별 수집 진단 (읽기 전용) -- ops/collect-diagnostics.ps1이 호출.

사용자 요청("다른 장소에서 신규 사이트 설치하고 Aruba 5412 등록했는데 cpu/메모리/
환경센서가 보이질 않아"): 현장 PC에 원격 접속하지 않고도 원인을 볼 수 있게, 진단
zip에 장비마다 아래를 남긴다.
  - sysDescr와 자동 인식된 벤더 프로필(수동 지정값 포함)
  - 그 프로필로 실제 수집기(_snmp_poll)를 한 번 돌린 결과: CPU/메모리/환경센서가
    무엇으로 왔는지(빈 값이면 왜 화면에 안 나오는지 바로 보임), 걸린 시간
  - 모든 벤더 프로필의 CPU/메모리 OID를 하나씩 걸어 본 결과 -- "어느 프로필이면
    값이 나오는지"(= 인식 규칙을 어떻게 고치면 되는지)
  - 환경센서 후보 테이블(HP hpicfSensor / 표준 ENTITY-SENSOR / Cisco ENVMON) 행 수
SNMP 커뮤니티/v3 비밀번호는 절대 출력하지 않는다. 장비에는 수집기와 같은 등록
설정으로 GET/WALK만 한다(설정 변경 없음).

사용: python snmp_probe.py <InfraSight 설치 폴더>
"""
import asyncio
import os
import sys
import time

# 진단 파일에 그대로 저장되므로 콘솔 코드페이지(cp949)와 무관하게 UTF-8로 출력.
try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

install_dir = sys.argv[1] if len(sys.argv) > 1 else os.getcwd()
os.chdir(install_dir)
sys.path.insert(0, install_dir)

import storage  # noqa: E402
from collector import snmp_collector as sc, snmp_profiles as sp  # noqa: E402

try:
    from pysnmp.hlapi.asyncio import SnmpEngine  # noqa: E402
except Exception as e:  # pragma: no cover
    print(f'pysnmp를 불러오지 못했습니다: {e}')
    sys.exit(0)

PER_DEVICE_TIMEOUT_SEC = 90


def short(v, n=8):
    """dict/값을 짧게 -- 행이 많으면 앞 n개 + 총 개수."""
    if v is None:
        return 'None'
    if isinstance(v, dict):
        items = list(v.items())
        body = ', '.join(f'{k}={(x.prettyPrint() if hasattr(x, "prettyPrint") else x)}'[:60] for k, x in items[:n])
        more = f' ...(총 {len(items)}개)' if len(items) > n else ''
        return '{' + body + more + '}' if items else '{} (응답 없음)'
    return str(v.prettyPrint() if hasattr(v, 'prettyPrint') else v)[:200]


async def walk_count(eng, ip, auth, port, oid):
    try:
        r = await sc._snmp_walk(eng, ip, auth, port, oid, timeout=2.0, max_rows=64)
        return r
    except Exception as e:
        return f'오류 {e}'


async def probe(dev):
    fields = dev.get('fields') or {}
    version = fields.get('snmpVersion', 'v2c')
    port = int(fields.get('snmpPort') or 161)
    community = storage.get_credential(dev['id'], 'snmp_community')
    auth = sc.build_auth_data(dev['id'], version, community)
    out = []
    t0 = time.time()
    r = await sc._snmp_poll(dev['ip'], auth, port, dev.get('category') or 'net', 2.0,
                            dev.get('vendor_profile'), False, True)
    out.append(f"  실제 수집기 1회 실행: {time.time() - t0:.1f}초, 응답={r.get('reachable')} 실패사유={r.get('failureReason')}")
    descr = r.get('sysDescr')
    out.append(f'  sysDescr: {descr}')
    out.append(f"  벤더 프로필: 저장값={dev.get('vendor_profile')!r} -> 자동 인식={sp.resolve_profile_name(dev.get('vendor_profile'), descr)}")
    if not r.get('reachable'):
        return out
    out.append(f"  인터페이스 수: {len(r.get('ifDescr') or {})}, 카운터 {r.get('ifCounterBits')}비트")
    for k in ('loads', 'memUsed', 'memFree', 'memPct', 'hrMemSize', 'hrMemUsed', 'entModel',
              'envTempDescr', 'envTempValue', 'envTempState', 'envFanState', 'envSupplyState'):
        if k in r:
            out.append(f'  {k}: {short(r.get(k))}')

    eng = SnmpEngine()
    out.append('  [프로필별 CPU/메모리 OID 응답] -- 값이 나오는 프로필이 이 장비에 맞는 것')
    seen = set()
    for name, prof in sp.PROFILES.items():
        for key in ('cpu_oid', 'cpu_fallback_oid', 'mem_used_oid', 'mem_free_oid', 'mem_pct_oid'):
            oid = prof.get(key)
            if not oid or oid in seen:
                continue
            seen.add(oid)
            res = await walk_count(eng, dev['ip'], auth, port, oid)
            if isinstance(res, dict) and res:
                out.append(f'    {name}.{key} {oid}: {short(res, 4)}')
    if len(out) and not out[-1].startswith('    '):
        out.append('    (어느 프로필의 CPU/메모리 OID에도 응답 없음 -- SNMP view 제한이거나 미지원 MIB)')

    out.append('  [환경센서 후보 테이블]')
    ent_sensor = None
    for label, oid in (('HP hpicfSensor 종류', sp.OID_HP_ICF_SENSOR_TYPE_REF),
                       ('HP hpicfSensor 상태', sp.OID_HP_ICF_SENSOR_STATUS),
                       ('HP hpicfSensor 이름', sp.OID_HP_ICF_SENSOR_DESCR),
                       # HP/Aruba 섀시(5400R 등)는 팬/전원을 아래 전용 테이블로 줄 수 있다
                       # (HP-ICF-POWER-SUPPLY-MIB hpicfPsTable, HP-ICF-FAN-MIB hpicfFanTable)
                       # -- 열 의미를 실측으로 확인하려고 테이블 전체를 남긴다.
                       ('HP 전원 hpicfPsTable', '1.3.6.1.4.1.11.2.14.11.5.1.55.1.1.1'),
                       ('HP 팬 hpicfFanTable', '1.3.6.1.4.1.11.2.14.11.5.1.54.2.1.1'),
                       ('ENTITY-SENSOR 종류', sp.OID_ENT_PHY_SENSOR_TYPE),
                       ('ENTITY-SENSOR 배율', sp.OID_ENT_PHY_SENSOR_SCALE),
                       ('ENTITY-SENSOR 값', sp.OID_ENT_PHY_SENSOR_VALUE),
                       ('ENTITY-SENSOR 상태', sp.OID_ENT_PHY_SENSOR_OPER_STATUS),
                       ('Comware 온도 임계값', sp.OID_H3C_TEMPERATURE_THRESHOLD),
                       ('Cisco ENVMON 온도', sp.OID_CISCO_ENVMON_TEMP_DESCR),
                       # Ruckus ICX (FOUNDRY-SN-AGENT-MIB) -- 2026-12-12 추가, 현장 실측 확인용
                       ('Ruckus CPU 1분', sp.OID_RUCKUS_CPU_1MIN),
                       ('Ruckus 메모리 %', sp.OID_RUCKUS_MEM_PCT),
                       ('Ruckus 온도2 이름', sp.OID_RUCKUS_TEMP2_DESCR),
                       ('Ruckus 온도2 값(0.5도)', sp.OID_RUCKUS_TEMP2_VALUE),
                       ('Ruckus 온도 이름', sp.OID_RUCKUS_TEMP_DESCR),
                       ('Ruckus 온도 값(0.5도)', sp.OID_RUCKUS_TEMP_VALUE),
                       ('Ruckus 경고 온도', sp.OID_RUCKUS_TEMP_WARN),
                       ('Ruckus 차단 온도', sp.OID_RUCKUS_TEMP_SHUTDOWN),
                       ('Ruckus 팬2 이름', sp.OID_RUCKUS_FAN2_DESCR),
                       ('Ruckus 팬2 상태', sp.OID_RUCKUS_FAN2_STATUS),
                       ('Ruckus 팬 상태', sp.OID_RUCKUS_FAN_STATUS),
                       ('Ruckus 전원2 이름', sp.OID_RUCKUS_PSU2_DESCR),
                       ('Ruckus 전원2 상태', sp.OID_RUCKUS_PSU2_STATUS),
                       ('Ruckus 전원 상태', sp.OID_RUCKUS_PSU_STATUS)):
        res = await walk_count(eng, dev['ip'], auth, port, oid)
        if label == 'ENTITY-SENSOR 종류' and isinstance(res, dict):
            ent_sensor = res
        n = 40 if label.startswith(('HP 전원', 'HP 팬')) else 12
        out.append(f'    {label}: {short(res, n)}')
    if ent_sensor:
        names = await walk_count(eng, dev['ip'], auth, port, '1.3.6.1.2.1.47.1.1.1.1.7')  # entPhysicalName
        if isinstance(names, dict):
            out.append('    ENTITY-SENSOR 행 이름: ' + ', '.join(f'{k}={names.get(k)}' for k in list(ent_sensor)[:15]))

    # MAC 주소 표 확인용 (2026-12-23, "새로 설치한 곳 스위치는 포트를 눌러도 MAC이 안 보임").
    # 수집기는 MAC 표 수집 실패를 조용히 넘기므로(화면엔 그냥 빈 칸), 여기서 실제 수집
    # 함수를 한 번 돌려 결과/오류/시간과, 어느 표준 테이블이 응답하는지를 남긴다.
    descr_map = r.get('ifDescr') or {}
    if (dev.get('category') or 'net') == 'net':
        out.append('  [MAC 주소 표]')
        try:
            saved = storage.load_mac_table(dev['id'])
            out.append(f'    서버에 저장된 MAC 수: {len(saved)}')
        except Exception as e:
            out.append(f'    서버에 저장된 MAC 수: 확인 실패 {e}')
        t1 = time.time()
        rows, lag, bridge_ifs, status_cnt = [], {}, set(), {}
        try:
            rows = await sc._collect_mac_vlan_table(eng, dev['ip'], auth, port, descr_map, timeout=2.0)
            vlans = sorted({x.get('vlanId') for x in rows if x.get('vlanId') is not None})
            no_port = sum(1 for x in rows if not x.get('ifName'))
            out.append(f'    수집기 MAC 수집 1회: {time.time() - t1:.1f}초, {len(rows)}개, VLAN {vlans[:20]}, 포트 이름 못 찾음 {no_port}개')
            # 2026-12-24: MAC이 어느 포트(이름)에 몰려 있는지 -- 묶음 포트(port-channel)로 학습되면
            # 포트맵의 실제 포트를 눌러도 안 보이던 원인 확인용
            per_port = {}
            for x in rows:
                per_port[x.get('ifName') or f"ifIndex {x.get('ifIndex')}"] = per_port.get(x.get('ifName') or f"ifIndex {x.get('ifIndex')}", 0) + 1
            top = sorted(per_port.items(), key=lambda kv: -kv[1])[:12]
            out.append(f'    MAC 많은 포트 {len(per_port)}곳 중 위 12곳: ' + ', '.join(f'{k}={v}' for k, v in top))
            per_vlan = {}
            for x in rows:
                per_vlan[x.get('vlanId')] = per_vlan.get(x.get('vlanId'), 0) + 1
            out.append('    VLAN별 MAC 수: ' + ', '.join(f'{k}={v}' for k, v in sorted(per_vlan.items(), key=lambda kv: (kv[0] is None, kv[0] or 0))))
        except Exception as e:
            out.append(f'    수집기 MAC 수집 1회: 오류 {type(e).__name__}: {e} ({time.time() - t1:.1f}초)')

        async def cnt(oid, rows=64):
            try:
                res = await sc._snmp_walk(eng, dev['ip'], auth, port, oid, timeout=2.0, max_rows=rows)
                return f'{len(res)}행' if res else '응답 없음'
            except Exception as e:
                return f'오류 {e}'
        for label, oid in (('Q-BRIDGE dot1qTpFdbPort (VLAN별 MAC)', sc.OID_DOT1Q_TP_FDB_PORT),
                           ('BRIDGE dot1dTpFdbPort (MAC, VLAN 없음)', sc.OID_DOT1D_TP_FDB_PORT),
                           ('BRIDGE dot1dBasePortIfIndex (브리지 포트 -> 인터페이스)', sc.OID_DOT1D_BASE_PORT_IFINDEX),
                           ('Q-BRIDGE dot1qPvid (포트 기본 VLAN)', sc.OID_DOT1Q_PVID)):
            out.append(f'    {label}: {await cnt(oid)}')
        # Cisco는 VLAN 목록을 CISCO-VTP-MIB로 준다(인덱스 "1.<VLAN>") -- MAC 표가 VLAN 1만
        # 보이는지 판단하려고 VLAN 목록만 남긴다(값은 읽기만).
        vtp = await walk_count(eng, dev['ip'], auth, port, '1.3.6.1.4.1.9.9.46.1.3.1.1.2')
        if isinstance(vtp, dict) and vtp:
            ids = sorted(int(k.split('.')[-1]) for k in vtp if k.split('.')[-1].isdigit())
            out.append(f'    Cisco VLAN 목록(vtpVlanState) {len(ids)}개: {ids[:40]}')
            # 2026-12-24 2차: VTP 표에 없는 VLAN(현장 Nexus의 VLAN 9)도 있어 출처별로 보여준다
            try:
                src = await sc._cisco_vlan_sources(eng, dev['ip'], auth, port, 2.0, descr_map)
                for label, key in (('Q-BRIDGE 정적 VLAN', 'qbridge'), ('포트 access VLAN', 'access'), ('VLAN 인터페이스(SVI)', 'svi')):
                    out.append(f'    {label} {len(src[key])}개: {sorted(src[key])[:40]}')
                out.append(f"    VLAN 표 읽기 비교: 한꺼번에(GETBULK) {src['vtpBulkRows']}줄 / 한 줄씩(GETNEXT) {src['vtpNextRows']}줄"
                           + (" -> 한꺼번에 읽으면 줄을 건너뜀: 이 장비의 MAC 표는 한 줄씩 읽습니다" if src['bulkSkips'] else " -> 같음(정상)"))
                merged = await sc._cisco_vlan_ids(eng, dev['ip'], auth, port, 2.0, descr_map) or []
                out.append(f'    수집기가 묻는 VLAN(합친 결과) {len(merged)}개: {merged[:60]}')
                ids = merged or ids
            except Exception as e:
                out.append(f'    VLAN 출처 확인 실패: {type(e).__name__}: {e}')
            # VLAN마다 "<커뮤니티>@<VLAN>"으로 물었을 때 응답(읽기만) -- 특정 VLAN만 무응답인지 확인
            if isinstance(auth, sc.CommunityData):
                parts = []
                compared = 0
                for vid in [v for v in ids if v != 1 and v not in sc.CISCO_RESERVED_VLANS][:24]:
                    ctx = sc.CommunityData(f'{auth.communityName}@{vid}', mpModel=auth.message_processing_model)
                    t2 = time.time()
                    try:
                        bp, ok = await sc._snmp_walk(eng, dev['ip'], ctx, port, sc.OID_DOT1D_BASE_PORT_IFINDEX, timeout=2.0, return_status=True)
                        fp = await sc._snmp_walk(eng, dev['ip'], ctx, port, sc.OID_DOT1D_TP_FDB_PORT, timeout=2.0) if bp else {}
                        nxt = ''
                        if fp and compared < 3:   # MAC이 있는 VLAN 3개까지 한 줄씩으로도 읽어 줄 수 비교
                            compared += 1
                            fpn = await sc._snmp_walk(eng, dev['ip'], ctx, port, sc.OID_DOT1D_TP_FDB_PORT, timeout=2.0,
                                                      max_rows=sc.GETNEXT_MAX_ROWS, bulk=False)
                            nxt = f'(한 줄씩 {len(fpn)})'
                            fp = dict(fpn, **fp)
                        bridge_ifs.update(str(v) for v in bp.values())
                        if fp:
                            for v in (await sc._snmp_walk(eng, dev['ip'], ctx, port, sc.OID_DOT1D_TP_FDB_STATUS, timeout=2.0)).values():
                                status_cnt[str(v)] = status_cnt.get(str(v), 0) + 1
                        parts.append(f"{vid}:포트{len(bp)}/MAC{len(fp)}{nxt}{'' if ok else '(무응답)'} {time.time() - t2:.1f}s")
                    except Exception as e:
                        parts.append(f'{vid}:오류 {type(e).__name__}')
                out.append('    VLAN별 응답(@VLAN, 포트/MAC 행): ' + ', '.join(parts))
        # 묶음 포트(포트채널) 구성 -- 실제 포트 -> 묶음 인터페이스
        try:
            lag = await sc._collect_lag_members(eng, dev['ip'], auth, port, descr_map, timeout=2.0)
            groups = {}
            for member, agg in lag.items():
                groups.setdefault(str(descr_map.get(agg) or agg), []).append(str(descr_map.get(member) or member))
            out.append(f'    묶음 포트 {len(groups)}개: ' + ('; '.join(f"{k} <- {', '.join(sorted(v)[:8])}{' ...' if len(v) > 8 else ''}" for k, v in sorted(groups.items())[:20]) or '없음(또는 응답 없음)'))
        except Exception as e:
            out.append(f'    묶음 포트: 확인 실패 {type(e).__name__}: {e}')
        # 2026-12-24 2차("패치했는데 아직도 MAC이 안 나오는 포트가 있다"): 연결(Up)된 실제 포트 중
        # MAC이 하나도 안 잡히는 포트와 그 이유 후보 -- 스위치의 브리지 표에 아예 없는 포트(라우티드/FEX 등),
        # 묶음 포트 소속인데 묶음에도 MAC이 없는 포트, 학습(3)이 아닌 상태로만 보이는 MAC(화면에 안 나옴).
        try:
            for v in (await sc._snmp_walk(eng, dev['ip'], auth, port, sc.OID_DOT1D_BASE_PORT_IFINDEX, timeout=2.0)).values():
                bridge_ifs.add(str(v))
            for v in (await sc._snmp_walk(eng, dev['ip'], auth, port, sc.OID_DOT1D_TP_FDB_STATUS, timeout=2.0)).values():
                status_cnt[str(v)] = status_cnt.get(str(v), 0) + 1
            if status_cnt:
                out.append('    MAC 상태별 행 수(3=학습만 화면에 표시, 1=기타, 4=자기 자신, 5=관리/고정): '
                           + ', '.join(f'{k}={v}' for k, v in sorted(status_cnt.items())))
            if_type_m = await sc._snmp_walk(eng, dev['ip'], auth, port, sc.OID_IF_TYPE, timeout=2.0)
            oper_m = await sc._snmp_walk(eng, dev['ip'], auth, port, sc.OID_IF_OPER_STATUS, timeout=2.0)
            with_mac = {str(x.get('ifIndex')) for x in rows}
            up = [k for k, t in if_type_m.items() if str(t) in ('6', '62', '117', '69') and str(oper_m.get(k)) == '1']
            empty = [k for k in up if k not in with_mac and lag.get(k) not in with_mac]

            def why(k):
                tags = []
                if k not in bridge_ifs:
                    tags.append('브리지 표에 없음')
                if k in lag:
                    tags.append(f'묶음 {descr_map.get(lag[k]) or lag[k]}')
                return f"{descr_map.get(k) or k}" + (f"({', '.join(tags)})" if tags else '')
            out.append(f'    연결(Up)된 실제 포트 {len(up)}개 중 MAC 없는 포트 {len(empty)}개'
                       + (': ' + ', '.join(why(k) for k in empty[:60]) + (' ...' if len(empty) > 60 else '') if empty else ''))
        except Exception as e:
            out.append(f'    MAC 없는 포트 확인 실패: {type(e).__name__}: {e}')

    # 포트맵(슬롯/모듈 배치) 확인용 -- 물리 포트로 판정된 인터페이스 이름.
    if_type = await walk_count(eng, dev['ip'], auth, port, sc.OID_IF_TYPE)
    if isinstance(if_type, dict):
        phys = [str(descr_map.get(k)) for k, t in if_type.items() if str(t) in ('6', '62', '117', '69')]
        out.append(f'  [물리 포트 이름 {len(phys)}개] ' + ', '.join(phys[:12]) + (' ... ' + ', '.join(phys[-6:]) if len(phys) > 18 else ''))
    return out


def main():
    devices = [d for d in storage.load_devices() if d.get('mode') == 'snmp']
    if not devices:
        print('SNMP로 등록된 장비가 없습니다.')
        return
    for d in devices:
        print(f"\n### {d['name']} ({d['ip']}, 분류={d.get('category')}, 수집={'켜짐' if d.get('monitoring_enabled') != 0 else '꺼짐'})")
        try:
            lines = asyncio.run(asyncio.wait_for(probe(d), PER_DEVICE_TIMEOUT_SEC))
        except asyncio.TimeoutError:
            lines = [f'  {PER_DEVICE_TIMEOUT_SEC}초 안에 끝나지 않아 중단(장비 응답이 매우 느림)']
        except Exception as e:
            lines = [f'  진단 중 오류: {type(e).__name__}: {e}']
        print('\n'.join(lines), flush=True)


if __name__ == '__main__':
    main()
