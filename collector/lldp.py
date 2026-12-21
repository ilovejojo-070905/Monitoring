"""Phase 7: best-effort LLDP neighbor discovery for 'net' category SNMP
devices, feeding storage.device_links (directive section 31 -- "prepare"
LLDP/CDP without changing the rendered topology yet).

This only ever links two devices InfraSight ALREADY has registered: a
neighbor's advertised sysName is looked up against existing devices, and if
nothing matches, nothing is stored. It never invents a new device/node from
LLDP data.
"""

OID_LLDP_REM_SYS_NAME = '1.0.8802.1.1.2.1.4.1.1.9'
OID_LLDP_REM_PORT_ID = '1.0.8802.1.1.2.1.4.1.1.7'
# 토플로지 1단계(2026-12-21): 이웃 이름만으로는 등록 이름("cisco")과 장비 이름
# ("CISCO-CORE.corp")이 달라 거의 안 맞았다 -- 이웃의 관리 IP와 MAC(chassis ID)도
# 같이 받아 맞추고, Cisco 장비끼리 쓰는 CDP 이웃 표도 같이 본다.
OID_LLDP_REM_CHASSIS_ID = '1.0.8802.1.1.2.1.4.1.1.5'
OID_LLDP_REM_PORT_DESC = '1.0.8802.1.1.2.1.4.1.1.8'
OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE = '1.0.8802.1.1.2.1.4.2.1.3'   # 인덱스 안에 관리 IP가 들어 있음
OID_LLDP_LOC_CHASSIS_ID = '1.0.8802.1.1.2.1.3.2'                # 이 장비 자신의 MAC
OID_LLDP_LOC_PORT_DESC = '1.0.8802.1.1.2.1.3.7.1.4'             # LLDP 포트 번호 -> 포트 이름
OID_CDP_CACHE_ADDRESS = '1.3.6.1.4.1.9.9.23.1.2.1.1.4'
OID_CDP_CACHE_DEVICE_ID = '1.3.6.1.4.1.9.9.23.1.2.1.1.6'
OID_CDP_CACHE_DEVICE_PORT = '1.3.6.1.4.1.9.9.23.1.2.1.1.7'

LLDP_INTERVAL_SEC = 300  # neighbor tables change rarely; no need to walk every poll


def _octets(v):
    if hasattr(v, 'asOctets'):
        try:
            return v.asOctets()
        except Exception:
            return None
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    return None


def _text(v):
    """SNMP 값 -> 읽을 수 있는 글자. 글자가 아닌 6바이트 값(MAC)은 aa:bb:.. 로."""
    raw = _octets(v)
    if raw is None:
        return str(v if v is not None else '').strip()
    if len(raw) == 6 and any(b < 32 or b > 126 for b in raw):
        return raw.hex(':')
    try:
        return raw.decode('utf-8').strip().strip('\x00')
    except Exception:
        return raw.hex(':')


def _mac6(v):
    raw = _octets(v)
    if raw is not None and len(raw) == 6:
        return raw.hex(':')
    s = str(v or '').strip().lower().replace('-', ':')
    return s if len(s) == 17 and s.count(':') == 5 else None


def _ip4(v):
    raw = _octets(v)
    if raw is not None and len(raw) == 4:
        return '.'.join(str(b) for b in raw)
    return None


async def walk_lldp_neighbors(engine, ip, auth_data, port, timeout=1.5, if_descr=None):
    from collector.snmp_collector import _snmp_walk  # local import: avoids a circular import at module load
    if_descr = if_descr or {}
    sys_names, names_ok = await _snmp_walk(engine, ip, auth_data, port, OID_LLDP_REM_SYS_NAME, timeout=timeout, return_status=True)
    port_ids, ports_ok = await _snmp_walk(engine, ip, auth_data, port, OID_LLDP_REM_PORT_ID, timeout=timeout, return_status=True)
    local_chassis = None
    try:
        loc = await _snmp_walk(engine, ip, auth_data, port, OID_LLDP_LOC_CHASSIS_ID, timeout=timeout)
        local_chassis = next((m for m in (_mac6(v) for v in loc.values()) if m), None)
    except Exception:
        pass
    chassis, man_ips, rem_desc, loc_desc = {}, {}, {}, {}
    if sys_names or port_ids:
        # 이웃이 있을 때만 더 걷는다(이웃 없는 장비에 요청을 늘리지 않게).
        try:
            chassis = await _snmp_walk(engine, ip, auth_data, port, OID_LLDP_REM_CHASSIS_ID, timeout=timeout)
            rem_desc = await _snmp_walk(engine, ip, auth_data, port, OID_LLDP_REM_PORT_DESC, timeout=timeout)
            loc_desc = await _snmp_walk(engine, ip, auth_data, port, OID_LLDP_LOC_PORT_DESC, timeout=timeout)
            man = await _snmp_walk(engine, ip, auth_data, port, OID_LLDP_REM_MAN_ADDR_IF_SUBTYPE, timeout=timeout)
            # 인덱스: <timeMark>.<localPort>.<remIndex>.<addrSubtype>.<addrLen>.<a>.<b>.<c>.<d>
            for key in man:
                p = key.split('.')
                if len(p) >= 9 and p[3] == '1' and p[4] == '4':
                    man_ips.setdefault('.'.join(p[:3]), '.'.join(p[5:9]))
        except Exception:
            pass
    neighbors = []
    for key in set(sys_names) | set(chassis):
        # lldpRemTable's own index is "<lldpRemTimeMark>.<lldpRemLocalPortNum>.
        # <lldpRemIndex>" -- the local port this specific neighbor was seen
        # on is already right there in the walk's own key, no extra OID
        # needed. Used (storage.replace_lldp_links) so the same neighbor
        # showing up on two different local ports keeps two separate link
        # rows instead of one overwriting the other.
        key_parts = key.split('.')
        local_port = key_parts[1] if len(key_parts) >= 2 else ''
        name_str = _text(sys_names.get(key, ''))
        mac = _mac6(chassis.get(key)) if key in chassis else None
        if not name_str and not mac:
            continue
        port_name = _text(loc_desc.get(local_port, '')) or _text(if_descr.get(local_port, '')) or local_port
        remote_port = _text(port_ids.get(key, ''))
        if (not remote_port or (len(remote_port) == 17 and remote_port.count(':') == 5)) and rem_desc.get(key) is not None:
            remote_port = _text(rem_desc.get(key)) or remote_port
        neighbors.append({'sysName': name_str, 'portId': remote_port, 'localPort': port_name,
                          'chassisMac': mac, 'mgmtIp': man_ips.get(key)})
    # CDP(Cisco 장비끼리): 인덱스 "<ifIndex>.<deviceIndex>". Cisco가 아니면 빈 표.
    cdp_ok = True
    try:
        cdp_ids, cdp_ok = await _snmp_walk(engine, ip, auth_data, port, OID_CDP_CACHE_DEVICE_ID, timeout=timeout, return_status=True)
        if cdp_ids:
            cdp_ports = await _snmp_walk(engine, ip, auth_data, port, OID_CDP_CACHE_DEVICE_PORT, timeout=timeout)
            cdp_addrs = await _snmp_walk(engine, ip, auth_data, port, OID_CDP_CACHE_ADDRESS, timeout=timeout)
            for key, dev in cdp_ids.items():
                if_index = key.split('.')[0]
                neighbors.append({'sysName': _text(dev), 'portId': _text(cdp_ports.get(key, '')),
                                  'localPort': _text(if_descr.get(if_index, '')) or if_index,
                                  'chassisMac': None, 'mgmtIp': _ip4(cdp_addrs.get(key)), 'cdp': True})
    except Exception:
        cdp_ok = False
    # 신규 기능(2026-10-16, "오래된 링크와 수집 실패를 실제 단절과 구별"):
    # confirmed=True + neighbors=[] 는 "이 장비가 LLDP 이웃이 하나도 없다고
    # 확인 응답함"(진짜 단절일 수 있음 -- apply_discovered_links가 기존
    # 링크를 지워도 됨), confirmed=False는 "이번 폴링에서 그 테이블을 못
    # 받았음"(장비 상태를 알 수 없으니 기존 링크를 그대로 둬야 함). 둘 다
    # neighbors가 똑같이 []였던 이전 방식은 이 둘을 구분할 방법이 아예
    # 없었음. CDP 표를 못 받은 경우도 같은 이유로 지우지 않는다.
    return {'neighbors': neighbors, 'confirmed': names_ok and ports_ok and cdp_ok, 'localChassisMac': local_chassis}


def apply_discovered_links(device_id, neighbors):
    import storage
    current_links = []
    for n in neighbors:
        matched_id = storage.match_neighbor_device(name=n.get('sysName'), ip=n.get('mgmtIp'),
                                                   chassis_mac=n.get('chassisMac'), exclude_id=device_id)
        if matched_id:
            current_links.append((matched_id, n.get('localPort') or '', n.get('portId')))
    storage.replace_lldp_links(device_id, current_links)
