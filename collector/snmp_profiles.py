"""SNMP vendor OID profiles (directive section 18).

Before Phase 7 the Cisco-specific CPU/memory OIDs were a hardcoded fallback
inside sample_snmp: try the standard HOST-RESOURCES-MIB OID, and if that
comes back empty, try the Cisco OID instead. That worked (it's how the real
Cisco switch registered in this project gets its CPU/memory today) but adding
a second vendor meant editing sample_snmp's control flow directly. This module
promotes that fallback into a lookup table instead: a new vendor is a new
dict entry, not a new branch in the poller.
"""
import re

OID_HR_PROCESSOR_LOAD = '1.3.6.1.2.1.25.3.3.1.2'
OID_UPS_BATTERY_CAPACITY = '1.3.6.1.2.1.33.1.2.4.0'
OID_CISCO_CPU_5MIN = '1.3.6.1.4.1.9.9.109.1.1.1.1.7'
OID_CISCO_MEM_USED = '1.3.6.1.4.1.9.9.48.1.1.1.5'
OID_CISCO_MEM_FREE = '1.3.6.1.4.1.9.9.48.1.1.1.6'

# Cisco NX-OS (Nexus) -- 'cisco' 위 OID들은 IOS 기준이라 NX-OS에선 메모리가
# 전혀 안 나온다는 실사용자 제보(2026-10-22, 실제 운영 중인 Nexus 9504,
# sysDescr: "Cisco NX-OS(tm) n9000, ... Version 7.0(3)I1(2)")로 진단 스크립트
# (nxos_oid_probe.py, 저장소 루트, git에는 안 올림)를 그 장비에 직접 돌려 확인함:
#   - ciscoMemoryPoolUsed/Free(OID_CISCO_MEM_*): 응답 없음 (블랭크 원인 확정)
#   - cpmCPUTotal5min(OID_CISCO_CPU_5MIN): 응답은 있었지만 모듈별 3행 테이블
#     (22/23/43 -> 11/8/4%) -- 어느 행이 "그 장비의 CPU"인지 불명확하고, NX-OS
#     전용 스칼라가 따로 있어 그걸 쓰는 게 더 안전함
#   - CISCO-SYSTEM-EXT-MIB cseSysCPUUtilization/cseSysMemoryUtilization: 둘 다
#     행 하나짜리 전체-시스템 스칼라로 응답(9%, 27%) -- CPU/MEM 모두 이걸로 통일
#   - CISCO-ENVMON-MIB(온도/팬), 표준 ENTITY-SENSOR-MIB: 셋 다 응답 없음 ->
#     env_mib는 'dell' 프로필과 같은 이유로 None (안전한 기본값이 없음, 추측 안 함)
# 주의: 아래 두 OID는 실제로는 스칼라(.0으로 끝나는 단일 값)이지만, 이
# 프로젝트의 cpu_oid/mem_pct_oid는 _snmp_walk()로 "테이블 trunk" 취급돼서
# base_oid+'.'로 시작하는 다음 OID들을 모은다 -- .0까지 포함한 전체 OID를
# 넣으면 walk가 그 바로 다음(엉뚱한) OID부터 찾아서 빈 결과가 나온다. 그래서
# 끝의 .0을 뺀 trunk만 저장해서, walk가 자식인 .0 인스턴스를 정상적으로
# 찾게 한다 (실제로 {'0': '9'}/{'0': '27'} 한 행짜리 dict가 나오고, 기존
# 평균 로직이 한 값 그대로를 cpu/mem에 쓰게 됨 -- 다른 벤더처럼 여러 행
# 평균이 필요 없는 경우에도 동일한 메커니즘이 그대로 맞물려 동작함).
OID_CISCO_NXOS_CPU = '1.3.6.1.4.1.9.9.305.1.1.1'
OID_CISCO_NXOS_MEM_PCT = '1.3.6.1.4.1.9.9.305.1.1.2'

# NX-OS 환경센서(2차 실측, 2026-10-22 -- 1차에서 CISCO-ENVMON-MIB/표준
# ENTITY-SENSOR-MIB 둘 다 응답 없다고 확인된 뒤, 사용자가 "환경센서 안
# 보임"으로 재문의해서 CISCO-ENTITY-FRU-CONTROL-MIB를 새로 테스트함):
# cefcFanTrayStatus/cefcFRUPowerOperStatus 둘 다 실제 장비(Nexus 9504)에서
# 응답 있음(각 3행, 전부 up(2)/on(2)). 온도는 이 MIB에 아예 없고, 다른 두
# 후보도 여전히 응답 없어서 온도 센서는 계속 미구현(env_mib 핸들러가
# envFanState/envSupplyState만 채우고 envTemp*는 비워둠, 추측 안 함).
# 다른 모든 env 핸들러(_hp_icfsensor_env/_h3c_entity_env/_entity_sensor_env
# 등)와 같은 원칙: 공식 MIB 문서상의 다른 상태 코드(down/failed/offAdmin
# 등)는 실제로 본 적이 없어 "정상"인지 확신할 수 없으므로, 실측으로
# 확인된 코드(up/on = '2') 하나만 '정상'으로 매핑하고 나머지는 전부
# '모름'으로 떨어지게 한다.
OID_CISCO_FRU_FAN_STATUS = '1.3.6.1.4.1.9.9.117.1.4.1.1.1'
OID_CISCO_FRU_POWER_STATUS = '1.3.6.1.4.1.9.9.117.1.1.2.1.2'
CISCO_FRU_FAN_STATUS_UP = '2'
CISCO_FRU_POWER_STATUS_ON = '2'

# HP/Aruba (classic ProCurve/ProVision switches), STATISTICS-MIB --
# hpSwitchCpuStat / hpGlobalMemAllocBytes / hpGlobalMemFreeBytes. These are
# TABLE columns like the Cisco ones above (not single scalar leaves), so
# they're walked the same way -- that also sidesteps the single biggest
# real-world headache with these OIDs: the final instance suffix (.0, .1,
# .9.1, ...) genuinely varies by model/firmware (confirmed against several
# independent HPE community threads while adding this), so walking the
# column prefix picks up whatever instance that specific device actually
# exposes instead of guessing one fixed suffix that only some models have.
# Caveat this project can't fully resolve without a real HP/Aruba device to
# test against: newer Aruba CX-series switches (2930F/6100/6300...) often
# don't expose this STATISTICS-MIB branch at all and use HOST-RESOURCES-MIB
# instead -- cpu_fallback_oid below covers that case the same way 'generic'
# already does for non-Cisco gear.
#
# column .5 자리 bug found live (실제 HP 2530-24G/J9776A에 붙여서 확인,
# 2026-10-13): 메모리가 63%에 고정된 채 안 변한다는 제보로 테이블 행 전체
# (.1~.7)를 직접 walk해서 확인함. .5는 "Total Used Memory"가 아니라 CLI의
# "System Total Memory"와 정확히 일치하는 총 메모리 크기였고(둘 다
# 67108864), 실제 할당량(used)은 그 다음 컬럼 .7에 있었음 (.6=free,
# .7=used, .6+.7=.5가 정확히 들어맞는 것도 직접 확인). 기존 .5를 그대로
# mem_used_oid에 넣으면 공식이 total/(total+free)*100이 되어 총 메모리가
# 안 변하는 한 결과도 거의 안 변하는, 63% 근처에 "고정된 것처럼 보이는"
# 틀린 값이 나왔던 것 -- Juniper/H3C 때와 같은 "테이블에서 엉뚱한 행/열을
# 고른 탓에 숫자가 그럴듯해 보이지만 실제로는 틀린" 종류의 버그.
OID_HP_CPU = '1.3.6.1.4.1.11.2.14.11.5.1.9.6.1'
OID_HP_MEM_USED = '1.3.6.1.4.1.11.2.14.11.5.1.1.2.1.1.1.7'
OID_HP_MEM_FREE = '1.3.6.1.4.1.11.2.14.11.5.1.1.2.1.1.1.6'

# Classic ProCurve/ProVision 환경센서: hpicfSensorTable (HP-ICF-CHASSIS),
# 실제 2530/J9776A로 확인 (예전엔 "조사 자료끼리 상태 코드가 어긋나고
# 테스트할 실장비가 없어서" 미구현으로 남겨뒀던 바로 그 테이블). 실측
# 결과 이 장비는 전원 센서 1개 + 팬 센서 1개, 딱 2행만 노출함 (온도 센서
# 행은 이 모델엔 없음 -- 커뮤니티 자료에도 "일부 구형 5300 계열은 온도
# 센서가 없다"는 언급이 있어, 아예 없는 모델도 있는 듯함. 그래서 이
# 프로필은 팬/전원만 다루고 온도는 비워둠, 추측 안 함). 컬럼 2는 어떤
# 센서인지 가리키는 참조 OID로, icfSensors 하위 노드를 그대로 가리킴
# (...3.1=전원, ...3.2=팬 -- 실측 확인). 컬럼 4가 상태인데, 실측으로
# 확인된 값은 정상 상태인 good(4) 하나뿐이라(두 센서 다 4로 나옴, 고장난
# 센서로는 테스트 못 해봄) 이전과 같은 안전 정책을 그대로 적용: good(4)만
# "정상"으로 변환하고, 그 외 모든 값(미확인 "불량" 코드 포함)은 전부
# "모름"으로 떨어지게 함 -- 틀리게 "정상"이라 하느니 "모른다"가 안전.
OID_HP_ICF_SENSOR_TYPE_REF = '1.3.6.1.4.1.11.2.14.11.1.2.6.1.2'
OID_HP_ICF_SENSOR_STATUS = '1.3.6.1.4.1.11.2.14.11.1.2.6.1.4'
OID_HP_ICF_SENSOR_DESCR = '1.3.6.1.4.1.11.2.14.11.1.2.6.1.7'
HP_ICF_SENSOR_STATUS_GOOD = '4'
HP_ICF_SENSOR_TYPE_POWER_SUFFIX = '.3.1'
HP_ICF_SENSOR_TYPE_FAN_SUFFIX = '.3.2'

# ArubaOS-CX (6100/6200/6300/... -- a completely different, Linux-based OS
# from the classic ArubaOS-Switch/ProVision line above, not a newer firmware
# of the same thing) doesn't answer the STATISTICS-MIB OIDs above at all, so
# 'hp' silently falls back to generic HOST-RESOURCES-MIB (cpu_fallback_oid,
# and the hrStorage walk in snmp_collector.py for memory). CPU via
# hrProcessorLoad turned out fine (community-confirmed, matches this
# project's own live test against a real 6100/JL675A). Memory did not:
# hrStorageTable's "Physical memory" used/size on this Linux-based device
# counts OS page cache/buffers as "used" the way `free`'s naive total-free
# does, landing at 34% while the switch's own `show system resource-
# utilization` says 26% -- the same cache-vs-available gap every Linux box
# has, not a wrong-OID bug like HP/H3C's were, and not reliably reversible
# from the generic cache/buffer rows alone (tried subtracting them off
# live: overshoots past zero, because this agent's "Cached"/"Shared" rows
# don't decompose "Physical memory"'s used value by simple arithmetic).
# arubaWiredSystemInfoMemory (ARUBAWIRED-SYSTEMINFO-MIB / renamed
# HPE_ANW-SYSTEMINFO-MIB, confirmed via HPE/Aruba community threads) is
# Aruba's own already-computed percentage for this -- walked and confirmed
# live against the same 6100: returns exactly 26, matching the CLI exactly.
# One row per subsystem (index is a string like "management_module/1/1",
# matching the module names `show environment` already uses) -- this
# project's one real CX device only has that single row, so averaging the
# walk (same pattern as every other profile's mem_pct_oid) is correct here;
# untested on a stacked/modular CX chassis that might expose more rows.
OID_ARUBA_CX_MEM_PCT = '1.3.6.1.4.1.47196.4.1.1.3.22.1.0.1.1.4'

# ArubaOS-CX 환경센서: 벤더 전용 MIB가 아니라 표준 ENTITY-SENSOR-MIB
# (1.3.6.1.2.1.99, RFC 3433) -- 실제 6100/JL675A로 확인. entPhySensorType이
# 바로 온도(celsius=8)/팬(rpm=10)/전원(watts=6)을 구분해주므로 H3C 때처럼
# 별도 entPhysicalClass 상관관계가 필요 없음. 값 변환도 실측으로 검증함:
# 온도 센서(엔티티 7001) raw=25750, scale=milli(8), precision=0 ->
# 25750 * 10^(-3) = 25.75°C, CLI의 "1/1-Inlet-Air ... 26.62 C"와 근접
# (완전히 같은 센서가 아니라 근처 값이라 오차는 있지만, 공식 자체가
# 맞다는 건 이 범위로 확인됨 -- MIB 스펙만 보고 추정한 게 아니라 실측
# 대조). entPhySensorOperStatus(ok=1/unavailable=2/nonoperational=3)는
# 이 프로젝트의 공용 5단계 어휘로 변환하는데, ok(1)만 "정상"으로 믿고
# 나머지는 전부 "모름"으로 떨어지게 함 -- 다른 벤더들과 같은 안전 정책.
# 표준 MIB라 이론적으로는 다른 벤더에도 재사용 가능하지만, 지금은 실제로
# 확인된 Aruba CX에만 명시적으로 켬 (다른 벤더가 이 MIB를 구현하면서
# 다르게 동작할 가능성까지 검증 안 했으므로).
OID_ENT_PHY_SENSOR_TYPE = '1.3.6.1.2.1.99.1.1.1.1'
OID_ENT_PHY_SENSOR_SCALE = '1.3.6.1.2.1.99.1.1.1.2'
OID_ENT_PHY_SENSOR_PRECISION = '1.3.6.1.2.1.99.1.1.1.3'
OID_ENT_PHY_SENSOR_VALUE = '1.3.6.1.2.1.99.1.1.1.4'
OID_ENT_PHY_SENSOR_OPER_STATUS = '1.3.6.1.2.1.99.1.1.1.5'
ENT_SENSOR_TYPE_CELSIUS = '8'
ENT_SENSOR_TYPE_RPM = '10'
ENT_SENSOR_TYPE_WATTS = '6'
ENT_SENSOR_STATUS_OK = '1'
ENT_SENSOR_SCALE_EXPONENT = {
    '1': -24, '2': -21, '3': -18, '4': -15, '5': -12, '6': -9, '7': -6,
    '8': -3, '9': 0, '10': 3, '11': 6, '12': 9, '13': 12, '14': 15,
    '15': 18, '16': 21, '17': 24,
}

# Juniper JUNIPER-MIB jnxOperatingTable -- one row per physical/logical
# component (Routing Engine, each FPC, each PIC, fan trays, PSUs...), not
# one row per device, so walking the whole column and averaging (same
# averaging snmp_collector.py already does for every profile's 'loads')
# mixes the Routing Engine's real CPU load in with mostly-irrelevant
# component rows -- a reasonable, directionally-useful approximation (the
# same simplification this project already accepts for Cisco, which
# usually only has one CPU row so it's rarely visible there), not a precise
# "RE-only" reading. Isolating just the Routing Engine row would need
# correlating against jnxOperatingDescr (column 5), which is the same class
# of table-correlation work the module docstring above already calls out
# as out of scope for this single-OID-per-vendor model.
OID_JUNIPER_CPU = '1.3.6.1.4.1.2636.3.1.13.1.8'
OID_JUNIPER_MEM_BUFFER = '1.3.6.1.4.1.2636.3.1.13.1.11'

# HP A-series/5500 등 Comware 펌웨어(H3C OEM) 장비는 'hp' 프로필(classic
# ProCurve/ProVision, enterprise-11 트리)과 완전히 다른 칩/트리를 쓴다 --
# sysDescr엔 "Hewlett-Packard"가 들어있어 'hp'로 오인식되지만 실제로는
# H3C의 HH3C-ENTITY-EXT-MIB(enterprise-25506)를 쓰는 별도 제품 계열이라
# enterprise-11 OID엔 아무것도 응답하지 않는다 (CPU/메모리 둘 다 안 보이는
# 실제 증상으로 확인됨). hh3cEntityExtCpuUsage/MemUsage는 물리 엔티티별
# 행을 갖는 테이블이지만, 둘 다 이미 0-100 "퍼센트" 값이다 (Cisco/HP처럼
# used/free 바이트 쌍이 아님) -- 그래서 mem_used_oid에 넣지 않고 아래
# PROFILES에 새로 추가한 mem_pct_oid 필드로 받는다 (Juniper의
# jnxOperatingBuffer를 mem_used_oid에 잘못 넣으면 공식이 늘 100%로
# 깨지는 문제를 피하려고 그때 미구현으로 남겨뒀던 것과 같은 함정 --
# 이번엔 "쓰지 않기"가 아니라 "퍼센트 전용 필드로 제대로 받기"로 해결).
#
# 그런데 실제 장비(HP A5500)에 붙여서 확인해보니 (display cpu-usage/display
# memory의 실측값: CPU 13%, 메모리 15%와 비교) CPU/메모리가 그보다 훨씬 낮게
# (0.2~0.3%) 떴다 -- 이 테이블이 CPU/메모리를 가진 보드뿐 아니라 전원/팬/
# 온도센서/포트 등 entPhysicalTable의 모든 행에 대해 똑같이 이 컬럼을
# 노출하면서, 해당 안 되는 행은 전부 0으로 채워놓기 때문 (실측: 40행 중
# 진짜 값이 있는 건 "Board"(entPhysicalClass=module) 행 1개뿐, 나머지
# 39개는 전부 0 -- 그대로 평균 내면 실제 값이 40분의 1 가까이로 희석됨).
# Juniper 쪽에서 이미 "구성요소 여러 개를 평균 내면 섞인다"는 걸 알고도
# 받아들인 단순화(허용 범위의 부정확함)와는 질적으로 다른 문제 -- 몇 배가
# 아니라 자릿수가 바뀌는 수준이라 그냥 받아들일 수 없었음. 그래서 H3C만은
# ENTITY-MIB(entPhysicalClass/entPhysicalContainedIn, 표준 MIB -- H3C
# 전용이 아님)로 "module(9)이면서 그 위 조상 중에 또 다른 module(9)이 없는"
# 행만 골라서(= 최상위 보드만, SubCard 같은 module 안에 또 들어있는
# module은 제외) 평균 내도록 함 -- 이미 이 코드베이스에 있는 HR-MIB
# 폴백(hrStorageType을 먼저 walk해서 RAM 행만 골라 쓰는 패턴, 위쪽
# OID_HR_STORAGE_* 주석 참고)과 같은 종류의 "분류 컬럼을 먼저 봐서 맞는
# 행만 쓰기" 방식이라 이 모듈의 "테이블 상관관계는 범위 밖" 원칙을 깨는
# 게 아니라 이미 있는 그 예외를 한 번 더 쓰는 것.
OID_H3C_CPU = '1.3.6.1.4.1.25506.2.6.1.1.1.1.6'
OID_H3C_MEM_PCT = '1.3.6.1.4.1.25506.2.6.1.1.1.1.8'
OID_ENT_PHYSICAL_CLASS = '1.3.6.1.2.1.47.1.1.1.1.5'
OID_ENT_PHYSICAL_CONTAINED_IN = '1.3.6.1.2.1.47.1.1.1.1.4'
ENT_PHYSICAL_CLASS_MODULE = '9'
ENT_PHYSICAL_CLASS_POWER_SUPPLY = '6'
ENT_PHYSICAL_CLASS_FAN = '7'

# H3C/Comware 환경센서: 같은 hh3cEntityExtStateTable(위 CPU/메모리와 같은
# entPhysicalIndex로 인덱싱)의 다른 컬럼들. 실제 A5500으로 확인:
# - hh3cEntityExtTemperature(컬럼 12)는 온도 없는 행(포트/컨테이너/PSU/
#   팬 등)엔 65535(= "해당 없음" sentinel, 실측으로 확인 -- 2바이트
#   정수의 흔한 null 관례)를 주고, 실제 온도 센서 행에만 진짜 값(Board=
#   37, Temp Sensor 1=30, Temp Sensor 2=37)을 줌 -- 65535인 행은 그냥
#   걸러내면 됨, CPU/메모리 때처럼 평균에 끼워 희석시킬 필요 없음.
# - hh3cEntityExtTemperatureThreshold(컬럼 13)도 같은 65535 sentinel 관례.
#   Temp Sensor 1/2엔 각각 67/77이라는 실제 임계값이 있어서 값<임계값이면
#   정상, 아니면 위험으로 판단 가능 -- 이 장비의 Board 행(37도)은 임계값이
#   없어서(65535) 상태 판단 불가, 그 경우는 '모름'으로 둠(값은 그대로
#   보여주되 상태만 모름).
# - hh3cEntityExtOperStatus(컬럼 3, 이미 CPU/모듈 필터용으로 import된
#   entPhysicalClass와 같이 써서 fan(7)/powerSupply(6) 행만 골라야 함 --
#   이 컬럼은 포트에도 값이 있어서 class로 안 걸러내면 섞임, 실측 확인)는
#   enum이 Cisco ENVMON과 전혀 다름(가동 상태 개념): notSupported(1)/
#   disabled(2)/enabled(3)/dangerous(4) -- 벤더 문서로 확인. enabled(3)만
#   "정상", dangerous(4)만 "위험"으로 확실히 변환하고(실측 장비는 전부
#   enabled라 dangerous는 직접 못 봤지만 벤더 문서가 명확해서 신뢰함),
#   notSupported/disabled는 "꺼져있거나 해당 없음"이라 안전하게 '모름'.
OID_H3C_TEMPERATURE = '1.3.6.1.4.1.25506.2.6.1.1.1.1.12'
OID_H3C_TEMPERATURE_THRESHOLD = '1.3.6.1.4.1.25506.2.6.1.1.1.1.13'
OID_H3C_OPER_STATUS = '1.3.6.1.4.1.25506.2.6.1.1.1.1.3'
H3C_NA_VALUE = '65535'
H3C_OPER_STATUS_ENABLED = '3'
H3C_OPER_STATUS_DANGEROUS = '4'

# CISCO-ENVMON-MIB (중간 난이도 항목: 온도/팬/전원 상태) -- Cisco 전용, 'generic'
# 프로필에서는 조회하지 않는다. 세 상태 OID 모두 같은 enum을 쓴다
# (1=normal, 2=warning, 3=critical, 4=shutdown, 5=notPresent). 이 5단계가
# InfraSight 전체(여기·snmp_collector.py·index.html)가 공유하는 "표준
# 환경센서 상태 어휘"다 -- 다른 벤더를 추가할 때도 그 벤더의 원래 enum을
# 그대로 노출하지 않고 반드시 이 5단계로 변환해서 맞춰야 한다 (아래 Juniper
# 항목 참고).
OID_CISCO_ENVMON_TEMP_DESCR = '1.3.6.1.4.1.9.9.13.1.3.1.2'
OID_CISCO_ENVMON_TEMP_VALUE = '1.3.6.1.4.1.9.9.13.1.3.1.3'
OID_CISCO_ENVMON_TEMP_STATE = '1.3.6.1.4.1.9.9.13.1.3.1.6'
OID_CISCO_ENVMON_FAN_STATE = '1.3.6.1.4.1.9.9.13.1.4.1.3'
OID_CISCO_ENVMON_SUPPLY_STATE = '1.3.6.1.4.1.9.9.13.1.5.1.3'

# Juniper 환경센서: 별도 MIB가 아니라 CPU에 이미 쓰고 있는 그 jnxOperatingTable
# 그대로 재사용한다 (장비당 한 행이 아니라 부품 하나당 한 행 -- Routing
# Engine/FPC/PIC/팬/전원 전부 같은 테이블에 섞여 있음). Cisco처럼 온도/팬/
# 전원이 각자 별도 테이블로 안 나뉘어 있어서, 행을 구분하려면 테이블
# 인덱스의 첫 번째 숫자(부품 종류 코드)로 걸러야 한다 -- 여러 출처에서
# 공통으로 확인된 값: 2=전원, 4=팬, 7=FPC, 8=PIC, 9=Routing Engine.
# (snmp_collector.py가 이 구분 로직을 실제로 수행한다 -- 여기는 OID만.)
OID_JUNIPER_OPER_DESCR = '1.3.6.1.4.1.2636.3.1.13.1.5'
OID_JUNIPER_OPER_STATE = '1.3.6.1.4.1.2636.3.1.13.1.6'
OID_JUNIPER_OPER_TEMP = '1.3.6.1.4.1.2636.3.1.13.1.7'
JUNIPER_CLASS_POWER_SUPPLY = '2'
JUNIPER_CLASS_FAN = '4'

# jnxOperatingState는 Cisco ENVMON과 전혀 다른 enum이라(부품의 "가동 상태"지
# "정상/주의/위험" 같은 등급이 아님), 코드 숫자를 그대로 넘기면 완전히 다른
# 뜻인 Cisco 쪽 '2'(warning)·'3'(critical) 라벨로 잘못 해석된다. 조사로
# 확실히 확인된 값만 "정상"(Cisco 쪽 '1')으로 변환하고, 나머지(= 확신 없는
# 값들)는 전부 "알수없음"으로 떨어지게 한다 -- 틀릴 바엔 "모른다"가 "고장난
# 걸 정상이라고 표시"보다 훨씬 안전하다는 판단.
JUNIPER_STATE_NORMAL_CODES = ('2', '5')  # running(2) / running at full speed(5)

# Axgate(국산 방화벽/UTM) -- 실제 등록된 장비(Axgate-80D, 192.168.30.254,
# sysDescr: "aos-2.1.2.1-octeon3-u(r68981-b28)", sysObjectID: 1.3.6.1.4.1.37288)
# 로 실측 확인(2026-11-06, 사용자가 "CPU/환경센서가 안 보인다"로 제보).
# 공식 MIB 문서를 못 구해서 enterprise 트리(1.3.6.1.4.1.37288) 전체를 직접
# walk(188개 OID)하고, 6초 간격으로 두 번 떠서 값이 바뀌는 OID만 추려
# 분석함:
#   - CPU 사용률: 표준 OID(HOST-RESOURCES-MIB hrProcessorLoad, UCD-SNMP-MIB
#     laLoad)도 응답 없고, enterprise 트리 전체에서도 사용자가 장비 자체
#     화면에서 본 9~10%에 대응하는, 오르내리는 게이지 값을 못 찾음(바뀌는
#     값은 전부 누적 카운터뿐 -- 타임스탬프, 패킷/바이트 카운터류). 이
#     장비는 SNMP로 CPU 사용률 자체를 안 주는 것으로 결론, cpu_oid는 추측
#     없이 None으로 둠.
#   - 메모리: 벤더 전용 OID 없이도 이미 HOST-RESOURCES-MIB hrStorageTable
#     로 정상 수집됨(generic 프로필과 동일하게 snmp_collector.py의 hrStorage
#     폴백 경로를 그대로 탐) -- 그래서 이 프로필도 mem_used_oid/mem_free_oid/
#     mem_pct_oid 전부 비워둠.
#   - 환경센서(온도): 1.1.5.2.1.{1,2}가 센서 이름("System"/"CPU"), 1.1.5.2.2.
#     {1,2}가 각각의 값(실측: 267/387)으로 같은 인덱스로 짝지어짐. 사용자가
#     장비 자체 화면에서 본 실제 값(System 27.3도, CPU 39도)과 267/10=26.7,
#     387/10=38.7을 대조해 거의 일치(몇 초 사이 자연스러운 드리프트 범위)
#     -- raw를 10으로 나눈 섭씨 온도로 확정.
#   - 팬: 1.1.5.3.1.1="Chassis"(이름) / 1.1.5.3.2.1=1(상태) 딱 한 행뿐인데,
#     이 "1"이 정상/비정상 중 무엇을 뜻하는지 확인할 공식 문서나 고장 상태
#     샘플이 없어(운영 중인 실장비라 고장을 재현해볼 수도 없음) 다른
#     벤더들과 같은 안전 정책대로 상태는 항상 '모름'으로 둔다(값 표시는
#     하되 정상이라 단정하지 않음) -- 온도 임계값이 없는 H3C의 Board 행과
#     같은 처리.
OID_AXGATE_TEMP_NAME = '1.3.6.1.4.1.37288.1.1.5.2.1'
OID_AXGATE_TEMP_VALUE = '1.3.6.1.4.1.37288.1.1.5.2.2'
OID_AXGATE_FAN_NAME = '1.3.6.1.4.1.37288.1.1.5.3.1'
OID_AXGATE_FAN_STATUS = '1.3.6.1.4.1.37288.1.1.5.3.2'

# Ruckus ICX (구 Brocade/Foundry FastIron, enterprise 1991) -- 사용자 요청
# (2026-12-12, "다른 장소에 오늘 설치했는데 루커스 장비 CPU/메모리/환경센서가
# 보이질 않아"): 루커스 전용 프로필이 아예 없어 generic으로 떨어졌고, ICX는
# HOST-RESOURCES-MIB/Cisco OID 어느 쪽에도 응답하지 않아 셋 다 빈 값이었다.
# 현장 장비 실측은 아직 못 했고 FOUNDRY-SN-AGENT-MIB / FOUNDRY-SN-ROOT-MIB
# 공개 정의 기준이다 -- 진단 zip(ops/snmp_probe.py)이 아래 OID 응답을 그대로
# 남기므로 값이 안 맞으면 그걸로 바로잡는다.
#   snAgGblCpuUtil1MinAvg (스칼라, %)      CPU
#   snAgGblDynMemUtil      (스칼라, %)      메모리
#   snAgentTemp2Table   unit.slot.sensor -- 4 설명, 5 값(0.5도 단위)  (스택 지원)
#   snAgentTempTable    slot.sensor      -- 3 설명, 4 값(0.5도 단위)  (구형 폴백)
#   snChasWarningTemperature / snChasShutdownTemperature (스칼라, 0.5도 단위)
#   snChasFan2Table / snChasPwrSupply2Table  -- 3 설명, 4 상태   (스택 지원)
#   snChasFanTable  / snChasPwrSupplyTable   -- 2 설명, 3 상태   (구형 폴백)
#   팬/전원 상태: other(1) / normal(2) / failure(3)
OID_RUCKUS_CPU_1MIN = '1.3.6.1.4.1.1991.1.1.2.1.52'
OID_RUCKUS_MEM_PCT = '1.3.6.1.4.1.1991.1.1.2.1.53'
OID_RUCKUS_TEMP2_DESCR = '1.3.6.1.4.1.1991.1.1.2.13.3.1.4'
OID_RUCKUS_TEMP2_VALUE = '1.3.6.1.4.1.1991.1.1.2.13.3.1.5'
OID_RUCKUS_TEMP_DESCR = '1.3.6.1.4.1.1991.1.1.2.13.1.1.3'
OID_RUCKUS_TEMP_VALUE = '1.3.6.1.4.1.1991.1.1.2.13.1.1.4'
OID_RUCKUS_TEMP_WARN = '1.3.6.1.4.1.1991.1.1.1.1.19'
OID_RUCKUS_TEMP_SHUTDOWN = '1.3.6.1.4.1.1991.1.1.1.1.20'
OID_RUCKUS_FAN2_DESCR = '1.3.6.1.4.1.1991.1.1.1.3.2.1.3'
OID_RUCKUS_FAN2_STATUS = '1.3.6.1.4.1.1991.1.1.1.3.2.1.4'
OID_RUCKUS_FAN_DESCR = '1.3.6.1.4.1.1991.1.1.1.3.1.1.2'
OID_RUCKUS_FAN_STATUS = '1.3.6.1.4.1.1991.1.1.1.3.1.1.3'
OID_RUCKUS_PSU2_DESCR = '1.3.6.1.4.1.1991.1.1.1.2.2.1.3'
OID_RUCKUS_PSU2_STATUS = '1.3.6.1.4.1.1991.1.1.1.2.2.1.4'
OID_RUCKUS_PSU_DESCR = '1.3.6.1.4.1.1991.1.1.1.2.1.1.2'
OID_RUCKUS_PSU_STATUS = '1.3.6.1.4.1.1991.1.1.1.2.1.1.3'

# 신규 기능(2026-10-16, "표준 MIB와 제조사별 확장 MIB를 분리"): 이전엔 이
# 구분이 소스 코드 주석에만 있었고(각 OID_* 상수 위의 설명), 실행 중에
# 쿼리 가능한 데이터가 전혀 아니었음 -- 어떤 OID가 표준 MIB(여러 벤더가
# 다 구현하길 기대할 수 있는 IETF MIB-II/HOST-RESOURCES-MIB/ENTITY-MIB류)
# 출신이고 어떤 게 제조사 전용 확장(enterprise OID 트리)인지, 코드를 읽지
# 않고는 알 방법이 없었음. 이 레지스트리가 그 구분을 실제 데이터로 승격:
# OID 문자열 -> (MIB 이름, 표준 여부). collector/snmp_collector.py 쪽
# OID(ifTable/BRIDGE-MIB/sysName 등, 전부 표준 MIB)도 여기 같이 등록함 --
# snmp_collector가 이 모듈을 import하는 순환 참조를 피하려고 그 상수들을
# re-import하지 않고 리터럴 OID 문자열을 그대로 다시 적음(두 파일 다
# 이미 이 정확한 문자열을 하드코딩하고 있어 값 자체는 새로 만든 게
# 아니라 복제일 뿐).
OID_MIB_INFO = {
    # collector/snmp_collector.py의 표준 MIB OID들 (MIB-II/IF-MIB/
    # BRIDGE-MIB/Q-BRIDGE-MIB/ENTITY-MIB/UPS-MIB -- 전부 RFC 표준, 벤더 무관)
    '1.3.6.1.2.1.1.5.0': ('SNMPv2-MIB', True),
    '1.3.6.1.2.1.1.1.0': ('SNMPv2-MIB', True),
    '1.3.6.1.2.1.1.3.0': ('SNMPv2-MIB', True),
    '1.3.6.1.2.1.2.2.1.2': ('IF-MIB', True),
    '1.3.6.1.2.1.31.1.1.1.18': ('IF-MIB', True),
    '1.3.6.1.2.1.2.2.1.8': ('IF-MIB', True),
    '1.3.6.1.2.1.2.2.1.7': ('IF-MIB', True),
    '1.3.6.1.2.1.2.2.1.10': ('IF-MIB', True),
    '1.3.6.1.2.1.2.2.1.16': ('IF-MIB', True),
    '1.3.6.1.2.1.2.2.1.14': ('IF-MIB', True),
    '1.3.6.1.2.1.2.2.1.20': ('IF-MIB', True),
    '1.3.6.1.2.1.2.2.1.13': ('IF-MIB', True),
    '1.3.6.1.2.1.2.2.1.19': ('IF-MIB', True),
    '1.3.6.1.2.1.31.1.1.1.15': ('IF-MIB', True),
    '1.3.6.1.2.1.33.1.2.4.0': ('UPS-MIB', True),
    '1.3.6.1.2.1.17.4.3.1.2': ('BRIDGE-MIB', True),
    '1.3.6.1.2.1.17.4.3.1.3': ('BRIDGE-MIB', True),
    '1.3.6.1.2.1.17.1.4.1.2': ('BRIDGE-MIB', True),
    '1.3.6.1.2.1.17.7.1.4.5.1.1': ('Q-BRIDGE-MIB', True),
    '1.3.6.1.2.1.25.2.3.1.2': ('HOST-RESOURCES-MIB', True),
    '1.3.6.1.2.1.25.2.3.1.5': ('HOST-RESOURCES-MIB', True),
    '1.3.6.1.2.1.25.2.3.1.6': ('HOST-RESOURCES-MIB', True),
    '1.3.6.1.2.1.25.2.3.1.4': ('HOST-RESOURCES-MIB', True),
    '1.3.6.1.2.1.47.1.1.1.1.2.1': ('ENTITY-MIB', True),
    '1.3.6.1.2.1.47.1.1.1.1.13.1': ('ENTITY-MIB', True),
    '1.3.6.1.2.1.47.1.1.1.1.11.1': ('ENTITY-MIB', True),
    '1.3.6.1.2.1.47.1.1.1.1.2': ('ENTITY-MIB', True),
    '1.3.6.1.2.1.47.1.1.1.1.7': ('ENTITY-MIB', True),
    # 이 모듈(snmp_profiles.py) 자체의 표준 MIB OID.
    OID_HR_PROCESSOR_LOAD: ('HOST-RESOURCES-MIB', True),
    OID_ENT_PHY_SENSOR_TYPE: ('ENTITY-SENSOR-MIB', True),
    OID_ENT_PHY_SENSOR_SCALE: ('ENTITY-SENSOR-MIB', True),
    OID_ENT_PHY_SENSOR_PRECISION: ('ENTITY-SENSOR-MIB', True),
    OID_ENT_PHY_SENSOR_VALUE: ('ENTITY-SENSOR-MIB', True),
    OID_ENT_PHY_SENSOR_OPER_STATUS: ('ENTITY-SENSOR-MIB', True),
    OID_ENT_PHYSICAL_CLASS: ('ENTITY-MIB', True),
    OID_ENT_PHYSICAL_CONTAINED_IN: ('ENTITY-MIB', True),
    # 제조사 전용 확장 MIB (enterprise OID 트리 -- 해당 벤더에서만 보장됨).
    OID_CISCO_CPU_5MIN: ('CISCO-PROCESS-MIB', False),
    OID_CISCO_MEM_USED: ('CISCO-MEMORY-POOL-MIB', False),
    OID_CISCO_MEM_FREE: ('CISCO-MEMORY-POOL-MIB', False),
    OID_CISCO_ENVMON_TEMP_DESCR: ('CISCO-ENVMON-MIB', False),
    OID_CISCO_ENVMON_TEMP_VALUE: ('CISCO-ENVMON-MIB', False),
    OID_CISCO_ENVMON_TEMP_STATE: ('CISCO-ENVMON-MIB', False),
    OID_CISCO_ENVMON_FAN_STATE: ('CISCO-ENVMON-MIB', False),
    OID_CISCO_ENVMON_SUPPLY_STATE: ('CISCO-ENVMON-MIB', False),
    OID_HP_CPU: ('STATISTICS-MIB (HP ProCurve)', False),
    OID_HP_MEM_USED: ('STATISTICS-MIB (HP ProCurve)', False),
    OID_HP_MEM_FREE: ('STATISTICS-MIB (HP ProCurve)', False),
    OID_HP_ICF_SENSOR_TYPE_REF: ('HP-ICF-CHASSIS', False),
    OID_HP_ICF_SENSOR_STATUS: ('HP-ICF-CHASSIS', False),
    OID_HP_ICF_SENSOR_DESCR: ('HP-ICF-CHASSIS', False),
    OID_ARUBA_CX_MEM_PCT: ('ARUBAWIRED-SYSTEMINFO-MIB', False),
    OID_JUNIPER_CPU: ('JUNIPER-MIB', False),
    OID_JUNIPER_MEM_BUFFER: ('JUNIPER-MIB', False),
    OID_JUNIPER_OPER_DESCR: ('JUNIPER-MIB', False),
    OID_JUNIPER_OPER_STATE: ('JUNIPER-MIB', False),
    OID_JUNIPER_OPER_TEMP: ('JUNIPER-MIB', False),
    OID_H3C_CPU: ('HH3C-ENTITY-EXT-MIB', False),
    OID_H3C_MEM_PCT: ('HH3C-ENTITY-EXT-MIB', False),
    OID_H3C_TEMPERATURE: ('HH3C-ENTITY-EXT-MIB', False),
    OID_H3C_TEMPERATURE_THRESHOLD: ('HH3C-ENTITY-EXT-MIB', False),
    OID_H3C_OPER_STATUS: ('HH3C-ENTITY-EXT-MIB', False),
    OID_CISCO_NXOS_CPU: ('CISCO-SYSTEM-EXT-MIB', False),
    OID_CISCO_NXOS_MEM_PCT: ('CISCO-SYSTEM-EXT-MIB', False),
    OID_CISCO_FRU_FAN_STATUS: ('CISCO-ENTITY-FRU-CONTROL-MIB', False),
    OID_CISCO_FRU_POWER_STATUS: ('CISCO-ENTITY-FRU-CONTROL-MIB', False),
    OID_AXGATE_TEMP_NAME: ('AXGATE-PRIVATE-MIB (추정, 공식 문서 없음)', False),
    OID_AXGATE_TEMP_VALUE: ('AXGATE-PRIVATE-MIB (추정, 공식 문서 없음)', False),
    OID_AXGATE_FAN_NAME: ('AXGATE-PRIVATE-MIB (추정, 공식 문서 없음)', False),
    OID_AXGATE_FAN_STATUS: ('AXGATE-PRIVATE-MIB (추정, 공식 문서 없음)', False),
    OID_RUCKUS_CPU_1MIN: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_MEM_PCT: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_TEMP2_DESCR: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_TEMP2_VALUE: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_TEMP_DESCR: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_TEMP_VALUE: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_TEMP_WARN: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_TEMP_SHUTDOWN: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_FAN2_STATUS: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_FAN_STATUS: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_PSU2_STATUS: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
    OID_RUCKUS_PSU_STATUS: ('FOUNDRY-SN-AGENT-MIB (Ruckus ICX)', False),
}


def mib_info(oid):
    """(mib_name, is_standard) -- 모르는 OID는 ('UNKNOWN', None)으로 솔직하게
    떨어짐(모르면서 표준/벤더 중 하나로 단정하지 않음, 이 프로젝트가 환경센서
    상태 변환 등에서 이미 쓰는 "모르면 모른다로" 정책과 같은 결)."""
    return OID_MIB_INFO.get(oid, ('UNKNOWN', None))


def profile_mib_summary(profile_name):
    """주어진 벤더 프로필이 실제로 쓰는 OID들을 표준/벤더 확장으로 나눠서
    돌려줌 -- /api/state가 각 장비에 붙여 노출해서 "이 장비의 이 수치는
    표준 MIB에서 왔다/제조사 전용 확장에서 왔다"를 화면에서 바로 구분할 수
    있게 한다 (이전엔 소스 코드 주석을 읽어야만 알 수 있던 정보)."""
    profile = PROFILES.get(profile_name)
    if not profile:
        return {'standard': [], 'vendor': []}
    standard, vendor = [], []
    seen = set()
    for field in ('cpu_oid', 'cpu_fallback_oid', 'mem_used_oid', 'mem_free_oid', 'mem_pct_oid'):
        oid = profile.get(field)
        if not oid or oid in seen:
            continue
        seen.add(oid)
        mib, is_std = mib_info(oid)
        entry = {'field': field, 'oid': oid, 'mib': mib}
        if is_std:
            standard.append(entry)
        else:
            vendor.append(entry)
    return {'standard': standard, 'vendor': vendor}


PROFILES = {
    # 'generic' preserves the exact pre-Phase-7 behavior: try the standard
    # OID first, fall back to the Cisco OID if the device doesn't answer it.
    # A device that answers neither (most non-Cisco gear) falls through to
    # the HOST-RESOURCES-MIB hrStorage walk in snmp_collector.py instead --
    # that one needs table correlation (type+size+used per row) so it can't
    # be expressed as a single OID string here.
    'generic': {
        'name': 'generic',
        'cpu_oid': OID_HR_PROCESSOR_LOAD,
        'cpu_fallback_oid': OID_CISCO_CPU_5MIN,
        'mem_used_oid': OID_CISCO_MEM_USED,
        'mem_free_oid': OID_CISCO_MEM_FREE,
    },
    'cisco': {
        'name': 'cisco',
        'cpu_oid': OID_CISCO_CPU_5MIN,
        'cpu_fallback_oid': None,
        'mem_used_oid': OID_CISCO_MEM_USED,
        'mem_free_oid': OID_CISCO_MEM_FREE,
        # env_mib: which environment-sensor (온도/팬/전원) parser
        # snmp_collector.py should use, if any -- None/absent means "this
        # vendor's env sensor OIDs aren't reliable enough to guess at" (see
        # the hp/dell/juniper entries below for why that's the honest answer
        # for some of them, not just an oversight).
        'env_mib': 'cisco_envmon',
    },
    # Cisco Nexus(NX-OS) -- 'cisco' 위 OID들(IOS 기준)은 메모리가 전혀 안
    # 나오는 것을 실제 운영 중인 Nexus 9504로 실측 확인했음(2026-10-22, OID_
    # CISCO_NXOS_CPU 위 주석 참고). CPU도 cpmCPUTotal5min 대신 같은 NX-OS 전용
    # MIB의 스칼라로 통일 -- 모듈별 테이블 평균보다 "전체 시스템 1개 값"이
    # 더 명확하고, 실측으로 응답이 확인된 값이기도 함.
    'cisco-nxos': {
        'name': 'cisco-nxos',
        'cpu_oid': OID_CISCO_NXOS_CPU,
        'cpu_fallback_oid': None,
        'mem_used_oid': None,
        'mem_free_oid': None,
        'mem_pct_oid': OID_CISCO_NXOS_MEM_PCT,
        # 온도(CISCO-ENVMON-MIB + 표준 ENTITY-SENSOR-MIB)는 이 장비에서 응답
        # 없음을 2차 실측까지 확인 -- 온도 센서는 여전히 미구현(추측 안 함).
        # 팬/전원은 CISCO-ENTITY-FRU-CONTROL-MIB로 2차 실측에서 응답 확인(OID_
        # CISCO_FRU_* 위 주석 참고) -- 'cisco_fru' 핸들러가 그 둘만 채움.
        'env_mib': 'cisco_fru',
    },
    'ups': {
        'name': 'ups',
        'cpu_oid': None,
        'cpu_fallback_oid': None,
        'mem_used_oid': None,
        'mem_free_oid': None,
    },
    'hp': {
        'name': 'hp',
        'cpu_oid': OID_HP_CPU,
        # Falls back to the standard MIB (not a second vendor OID, unlike
        # 'generic' falling back to Cisco's) -- newer Aruba CX switches
        # commonly answer HOST-RESOURCES-MIB instead of the classic
        # STATISTICS-MIB branch above (see the OID_HP_* comment).
        'cpu_fallback_oid': OID_HR_PROCESSOR_LOAD,
        'mem_used_oid': OID_HP_MEM_USED,
        'mem_free_oid': OID_HP_MEM_FREE,
        # hpicfSensorTable, confirmed live against a real 2530/J9776A (see
        # the OID_HP_ICF_* comment above) -- fan/power only, no temperature
        # row on this device/model, and only the confirmed good(4) status
        # code is trusted (every other code, known or not, falls to
        # 'unknown' rather than risking a wrong 'normal').
        'env_mib': 'hp_icfsensor',
    },
    # ArubaOS-CX (6100/6200/6300/... -- see the OID_ARUBA_CX_MEM_PCT comment
    # above). CPU reuses the plain HOST-RESOURCES-MIB OID directly as
    # cpu_oid (not as a 'hp' cpu_fallback_oid) since this device never
    # answers the STATISTICS-MIB branch at all -- no point trying it first.
    'aruba-cx': {
        'name': 'aruba-cx',
        'cpu_oid': OID_HR_PROCESSOR_LOAD,
        'cpu_fallback_oid': None,
        'mem_used_oid': None,
        'mem_free_oid': None,
        'mem_pct_oid': OID_ARUBA_CX_MEM_PCT,
        # Standard ENTITY-SENSOR-MIB, confirmed live against a real
        # 6100/JL675A (see the OID_ENT_PHY_SENSOR_* comment above) -- covers
        # one overall temp sensor plus fan/PSU status.
        'env_mib': 'entity_sensor',
    },
    # Dell/Dell EMC Networking's own CPU/memory OIDs turned out to not be
    # usable here: every PowerConnect/PowerSwitch product line keeps them
    # under a different final suffix (62xx vs M-series vs 34xx/54xx all
    # differ), with no single column prefix that generalizes the way
    # Cisco's/HP's do -- committing one specific model's OID as "the Dell
    # OID" would silently return nothing for every other Dell line. Modern
    # Dell EMC Networking OS9/OS10 gear answers standard HOST-RESOURCES-MIB
    # reliably, so this profile is deliberately just that (same OID as
    # 'generic's primary path, no vendor-specific fallback or memory OID --
    # memory falls through to the HR-MIB hrStorage walk in
    # snmp_collector.py, same as 'generic' does for any non-Cisco device).
    # It exists as its own named entry (rather than just leaving Dell gear
    # on 'generic') purely so it's selectable/inspectable by name.
    'dell': {
        'name': 'dell',
        'cpu_oid': OID_HR_PROCESSOR_LOAD,
        'cpu_fallback_oid': None,
        'mem_used_oid': None,
        'mem_free_oid': None,
        # No env_mib, same reasoning as the CPU/mem decision above: Dell's
        # temp/fan/power OIDs are split across at least 3 unrelated MIB
        # trees depending on product generation (62xx/M-series vs
        # 54xx/34xx vs the tree N-able's own checks use), with no common
        # prefix and no standard-MIB equivalent to fall back on the way
        # HOST-RESOURCES-MIB covers CPU/memory -- there's no safe default
        # here, only "guess which Dell you have."
        'env_mib': None,
    },
    'juniper': {
        'name': 'juniper',
        'cpu_oid': OID_JUNIPER_CPU,
        'cpu_fallback_oid': OID_HR_PROCESSOR_LOAD,
        # jnxOperatingBuffer is already a buffer-pool utilization
        # *percentage* (Gauge32, 0-100), not a used/free byte count like
        # mem_used_oid/mem_free_oid expect -- wiring it into mem_used_oid
        # with no mem_free_oid would make free_total always 0, so
        # snmp_collector.py's used/(used+free)*100 formula would always
        # collapse to exactly 100% (confirmed by reading the actual formula
        # before shipping this, not assumed). mem_pct_oid (added for the
        # H3C/Comware profile below, which has the same percentage-not-
        # bytes shape) is the correct home for it instead -- snmp_collector.py
        # averages mem_pct_oid's walked values directly, no used/free math.
        'mem_used_oid': None,
        'mem_free_oid': None,
        'mem_pct_oid': OID_JUNIPER_MEM_BUFFER,
        'env_mib': 'juniper_opertable',
    },
    # HP A-series switches running Comware (H3C OEM firmware) -- see the
    # OID_H3C_* comment above for why this can't share the 'hp' profile
    # despite sysDescr containing "Hewlett-Packard" (confirmed from a real
    # device: "HP Comware Platform Software ... HP A5500-24G-4SFP HI Switch
    # ... Hewlett-Packard Development Company, L.P." -- CPU/memory both
    # blank under 'hp' because enterprise-11 OIDs don't exist on this chip).
    'hp-comware': {
        'name': 'hp-comware',
        'cpu_oid': OID_H3C_CPU,
        'cpu_fallback_oid': OID_HR_PROCESSOR_LOAD,
        'mem_used_oid': None,
        'mem_free_oid': None,
        'mem_pct_oid': OID_H3C_MEM_PCT,
        # hh3cEntityExtCpuUsage/MemUsage cover every entPhysicalTable row
        # (ports/PSU/fans/sensors included, all reporting 0), not just the
        # CPU-bearing board -- see the OID_H3C_* comment above. This tells
        # snmp_collector.py to filter cpu_oid/mem_pct_oid's walked rows down
        # to just the top-level module(s) via ENTITY-MIB classification
        # before averaging, instead of averaging the whole table.
        'entity_module_filter': True,
        # hh3cEntityExtStateTable's temperature/operStatus columns, confirmed
        # live against the same A5500 (see the OID_H3C_TEMPERATURE comment
        # above).
        'env_mib': 'h3c_entity_ext',
    },
    # Axgate 방화벽/UTM -- 실제 등록된 Axgate-80D로 실측 확인(위 OID_AXGATE_*
    # 주석 참고). CPU 사용률은 이 장비가 SNMP로 아예 안 줘서 cpu_oid/
    # cpu_fallback_oid 전부 None -- 추측으로 다른 OID를 넣지 않는다. 메모리는
    # 벤더 전용 OID 없이 generic과 동일하게 HR-MIB hrStorage 폴백으로 이미
    # 정상 수집됨(mem_used_oid/mem_free_oid/mem_pct_oid 전부 비워둬서
    # snmp_collector.py가 그 폴백 경로를 타게 둔다).
    'axgate': {
        'name': 'axgate',
        'cpu_oid': None,
        'cpu_fallback_oid': None,
        'mem_used_oid': None,
        'mem_free_oid': None,
        'env_mib': 'axgate_env',
    },
    # Ruckus ICX / Brocade·Foundry FastIron (위 OID_RUCKUS_* 주석 참고).
    # CPU 폴백은 표준 HOST-RESOURCES-MIB (FastIron 10 계열이 응답할 수 있음),
    # 메모리 %가 비면 snmp_collector.py가 알아서 hrStorage 폴백을 탄다.
    'ruckus-icx': {
        'name': 'ruckus-icx',
        'cpu_oid': OID_RUCKUS_CPU_1MIN,
        'cpu_fallback_oid': OID_HR_PROCESSOR_LOAD,
        'mem_used_oid': None,
        'mem_free_oid': None,
        'mem_pct_oid': OID_RUCKUS_MEM_PCT,
        'env_mib': 'foundry_chassis',
    },
}


def resolve_profile(vendor_profile, sys_descr):
    """An explicit vendor_profile (set on the device) always wins. Otherwise,
    'generic' auto-upgrades to a specific vendor when sysDescr announces it --
    this is exactly the auto-detection that was implicit in the old
    fallback-based code for Cisco, extended here to the vendors added
    alongside hp/dell/juniper above, same single-substring-check style.
    'hp' itself is deliberately NOT one of the keywords (too short/common a
    substring to safely match against arbitrary sysDescr text) -- HP/Aruba
    gear is matched by its actual product line names instead.
    'comware' is checked BEFORE the hewlett-packard/hpe keywords below: a
    real Comware device's sysDescr contains BOTH ("HP Comware Platform
    Software ... Hewlett-Packard Development Company, L.P."), and
    'hp-comware' is the one that actually has working OIDs for it (see the
    OID_H3C_* comment above) -- checking order here matters, not just
    which keywords exist.
    'aruba' + no 'procurve' is checked BEFORE the procurve/aruba/hewlett-
    packard/hpe line below: every real ArubaOS-Switch (classic) sysDescr
    seen so far carries a fixed "(Formerly ProCurve)" marketing string
    (confirmed live on a 2530/J9776A), while ArubaOS-CX (a different,
    Linux-based OS with no ProCurve heritage) never does (confirmed live
    on a 6100/JL675A) -- so 'procurve' present or absent is what actually
    tells the two apart, not just the word 'aruba' alone (both say it).
    'nx-os'/'nexus' is checked BEFORE plain 'cisco' below: a real Nexus
    sysDescr contains "cisco" too (e.g. "Cisco NX-OS(tm) n9000, ..."), but
    'cisco' (the IOS profile) has no working memory OID on NX-OS at all
    (실측 확인, OID_CISCO_NXOS_CPU 위 주석 참고) -- same ordering principle as
    comware/aruba-cx above, more specific keyword first.
    Axgate 방화벽의 sysDescr엔 "axgate"라는 브랜드명이 전혀 없고 자체 OS
    이름("aos-")과 칩셋("octeon")만 나온다(실제 Axgate-80D 실측: "aos-
    2.1.2.1-octeon3-u(r68981-b28)") -- 그래서 'axgate' 키워드로는 못 잡고
    이 두 조각을 같이 봐야 한다. 'aos-' 하나만 보면 다른 벤더의 sysDescr과
    우연히 겹칠 위험이 있어서 'octeon'까지 같이 확인."""
    return PROFILES[resolve_profile_name(vendor_profile, sys_descr)]


def resolve_profile_name(vendor_profile, sys_descr):
    """resolve_profile()과 같은 판단이지만 프로필 dict 대신 벤더 키 이름
    문자열을 돌려준다 -- device_control.PROFILES가 같은 키 이름을 쓰는
    CLI 제어 프로필이라(예: 'hp-comware', 'hp'), devices.vendor_profile
    컬럼이 'generic'으로 남아 있어도 sysDescr로 자동 인식된 실제 벤더를
    그쪽에서도 그대로 재사용할 수 있게 분리(2026-11-08, collector/
    ping_collector.py의 check_remote_ports가 Comware/ArubaOS-Switch를
    구분하는 데 씀 -- "HPE Arbua는 접속 하지도 않았는데 왜 로그인 이력이
    남아" 원인 수정 중 발견: 두 장비 모두 devices.vendor_profile이 실제론
    'generic'으로 저장돼 있어서, 그 컬럼 값만 보고는 구분이 안 됐었음)."""
    if vendor_profile and vendor_profile != 'generic':
        return vendor_profile if vendor_profile in PROFILES else 'generic'
    if sys_descr:
        descr = sys_descr.lower()
        if 'nx-os' in descr or 'nexus' in descr:
            return 'cisco-nxos'
        if 'cisco' in descr:
            return 'cisco'
        if 'aos-' in descr and 'octeon' in descr:
            return 'axgate'
        # Ruckus ICX (구 Brocade/Foundry): sysDescr 예 "Ruckus Wireless, Inc.
        # ICX7150-24P Switch, IronWare Version 08.0.90...", "Brocade
        # Communications Systems, Inc. Stacking System ICX7250-48, IronWare
        # ...", FastIron 10 "Ruckus ICX8200-24P ...". 'ruckus'만으로는 안
        # 잡는다 -- 루커스 무선 AP/SmartZone도 같은 회사명이라 스위치 MIB가 없다.
        if ('ironware' in descr or 'fastiron' in descr or 'foundry networks' in descr
                or re.search(r'\bicx[\s-]?\d', descr)):
            return 'ruckus-icx'
        if 'comware' in descr:
            return 'hp-comware'
        # 버그 수정(2026-11-16, 사용자 "Aruba2 cpu/mem이 보이질 않아, 환경센서도
        # 이상"): 2930F(JL260A, 펌웨어 WC.16.10)는 클래식 ArubaOS-Switch인데
        # sysDescr에 "(Formerly ProCurve)"가 없어서 aruba-cx로 잘못 잡혔다 --
        # CPU/메모리 OID가 없어 빈 값, 환경 센서는 ENTITY-SENSOR의 의미 없는
        # 행(이름 없음, 0°C)이 표시됨. 클래식 펌웨어는 sysDescr에 항상
        # "revision WC.16.10.0002"처럼 "revision <영문 1~2자>.<숫자>" 형식이
        # 있고(2530 YA.16, 2930F WC.16 실측), ArubaOS-CX는 "revision" 없이
        # 끝에 "PL.10.10.1090"만 붙는다(6100 실측) -- 그래서 'procurve'가 없어도
        # 이 형식이 있으면 클래식(hp)으로 본다.
        classic_fw = 'procurve' in descr or re.search(r'\brevision [a-z]{1,2}\.\d', descr)
        if 'aruba' in descr and not classic_fw:
            return 'aruba-cx'
        # 버그 수정(2026-11-25, 사용자 "Aruba 5412 등록했는데 cpu/메모리/환경센서가
        # 안 보여"): 현장 진단 zip 실측 sysDescr가 "HP J9851A Switch 5412Rzl2,
        # revision KB.16.09.0003, ..." -- 'aruba'/'procurve'/'hewlett-packard'/'hpe'
        # 어느 것도 없어 generic으로 떨어졌다(hp 프로필 OID로는 CPU 14%, 메모리
        # used/free 정상 응답 확인). HP/Aruba 제품번호(J9851A, JL260A 같은
        # J/JL+숫자+A) 또는 "hp "로 시작 + 클래식 펌웨어 revision 형식이면 hp.
        hp_product = re.search(r'\bjl?\d{3,4}a\b', descr) or descr.startswith('hp ')
        if classic_fw and hp_product:
            return 'hp'
        if 'procurve' in descr or 'aruba' in descr or 'hewlett-packard' in descr or 'hpe' in descr:
            return 'hp'
        if 'dell' in descr or 'powerconnect' in descr:
            return 'dell'
        if 'juniper' in descr or 'junos' in descr:
            return 'juniper'
    return 'generic'
