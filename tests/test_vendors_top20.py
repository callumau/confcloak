# ruff: noqa: E501
"""Top-20 enterprise vendor fixture tests for confcloak."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

from confcloak.audit import audit_files
from confcloak.config import CloakConfig
from confcloak.crypto import FAST_TEST_KDF_PARAMS
from confcloak.parsers import detect_vendor, sanitize_files
from confcloak.restore import restore_text
from confcloak.vault import Vault

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "vendors"
_SECRET_TOKEN_RE = re.compile(r"REDACTED_SECRET_\d{4}")


@dataclass(frozen=True)
class VendorCase:
    filename: str
    vendor: str
    reversible: tuple[str, ...]
    secrets: tuple[str, ...]
    canaries: tuple[str, ...]


CASES: list[VendorCase] = [
    VendorCase(
        "01_fortigate.conf",
        "fortigate",
        ("fw-edge-01", "corp.acme.com", "prod-vdom", "corp-users", "srv-payments-01", "grp-payments", "allow-payments-outbound", "10.10.1.1", "10.20.30.10"),
        ("SH2abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",),
        ("fw-edge-01", "corp.acme.com", "admin-netops", "prod-vdom", "corp-users", "datacenter-zone", "srv-payments-01", "srv-payments-02", "grp-payments", "svc-https-8443", "allow-payments-outbound", "10.10.1.1", "10.20.30.10", "SH2abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", "netops@acme.com"),
    ),
    VendorCase(
        "02_huawei_usg.cfg",
        "huawei",
        ("hw-fw-01", "vlan-finance", "vrf-finance", "srv-finance", "grp-finance", "allow-finance-web", "policy-finance-outbound", "10.20.120.1", "10.20.120.50", "203.0.113.10"),
        ("$1c$SuperSecretHash123", "public-ro-community"),
        ("hw-fw-01", "vlan-finance", "vrf-finance", "srv-finance", "grp-finance", "allow-finance-web", "policy-finance-outbound", "trust-zone-f", "untrust-zone-f", "netadmin", "$1c$SuperSecretHash123", "public-ro-community", "netops@acme.com", "10.20.120.1", "10.20.120.50", "203.0.113.10", "DC1 Rack42"),
    ),
    VendorCase(
        "03_f5_bigip.tmsh",
        "f5",
        ("bigip-edge-01", "corp.acme.com", "netops-admin", "vlan-mgmt", "node-app01", "pool-web", "vs-web-https", "10.10.5.10", "10.20.30.21", "10.20.30.100"),
        ("$6$abcdefghijklmnop",),
        ("bigip-edge-01", "corp.acme.com", "netops-admin", "vlan-mgmt", "node-app01", "pool-web", "vs-web-https", "10.10.5.10", "10.20.30.21", "portal.acme.com", "webops@acme.com", "$6$abcdefghijklmnop", "10.20.30.100"),
    ),
    VendorCase(
        "04_cisco_ios.cfg",
        "cisco_ios",
        ("core-rtr-01", "corp.acme.com", "netops", "acl-lan-in", "203.0.113.2", "10.30.1.1", "10.30.100.1"),
        ("$1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "$1$abc$SuperSecretHashValue", "public-ro"),
        ("core-rtr-01", "corp.acme.com", "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "netops", "$1$abc$SuperSecretHashValue", "netops@acme.com", "public-ro", "10.30.1.1", "203.0.113.2", "acl-lan-in", "10.30.100.1"),
    ),
    VendorCase(
        "05_cisco_nxos.cfg",
        "cisco_nxos",
        ("nexus-core-01", "vrf-prod", "netadmin", "vlan-voice", "grp-dns", "acl-prod-in", "10.40.0.10", "10.40.210.53", "10.40.210.1", "10.40.0.2"),
        ("$5$abcdefghijklmnopqrstuv", "nxos-ro"),
        ("nexus-core-01", "vrf-prod", "netadmin", "$5$abcdefghijklmnopqrstuv", "vlan-voice", "grp-dns", "acl-prod-in", "nxos-ro", "10.40.0.10", "10.40.210.53", "10.40.210.1", "10.40.0.2"),
    ),
    VendorCase(
        "06_cisco_asa.cfg",
        "cisco_asa",
        ("asa-edge-01", "corp.acme.com", "obj-dmz-web", "obj-web-host", "svc-app-8443", "grp-inside-hosts", "acl-outside-in", "netops", "203.0.113.20", "10.50.20.10"),
        ("$2$EncryptedEnableHashValueEnc", "SecretRadiusKey123", "$2$UserPasswordHashValue", "asa-ro"),
        ("asa-edge-01", "corp.acme.com", "$2$EncryptedEnableHashValueEnc", "obj-dmz-web", "obj-web-host", "svc-app-8443", "grp-inside-hosts", "acl-outside-in", "SecretRadiusKey123", "netops", "$2$UserPasswordHashValue", "asa-ro", "203.0.113.20", "10.50.20.10", "netops@acme.com"),
    ),
    VendorCase(
        "07_aruba_cx.cfg",
        "aruba",
        ("aruba-cx-01", "vlan-iot", "corp-wifi", "corp-employee-wifi", "10.60.30.1"),
        ("Sup3rWifiSecret!", "aruba-ro"),
        ("aruba-cx-01", "vlan-iot", "corp-wifi", "corp-employee-wifi", "Sup3rWifiSecret!", "aruba-ro", "10.60.30.1", "10.60.0.1"),
    ),
    VendorCase(
        "08_juniper_junos.conf",
        "juniper",
        ("junos-fw-01", "corp.acme.com", "netops", "srv-junos-app", "grp-junos-app", "corp-trust", "corp-untrust", "allow-app-outbound", "203.0.113.30", "10.70.1.1", "10.70.20.10"),
        ("$6$RoundRobinJunosRootHash", "public-ro"),
        ("junos-fw-01", "corp.acme.com", "$6$RoundRobinJunosRootHash", "netops", "203.0.113.30", "10.70.1.1", "srv-junos-app", "grp-junos-app", "corp-trust", "corp-untrust", "allow-app-outbound", "10.70.20.10", "public-ro", "netops@acme.com"),
    ),
    VendorCase(
        "09_paloalto_set.set",
        "paloalto",
        ("pa-fw-01", "corp.acme.com", "netops", "srv-pa-db", "grp-pa-db", "svc-pa-app-tcp", "trust-zone-pa", "untrust-zone-pa", "allow-db-outbound", "10.80.50.20", "10.80.1.1"),
        ("$1$PaloAltoPasswordHash", "PaloPskSecret123!"),
        ("pa-fw-01", "corp.acme.com", "netops", "$1$PaloAltoPasswordHash", "srv-pa-db", "grp-pa-db", "svc-pa-app-tcp", "trust-zone-pa", "untrust-zone-pa", "allow-db-outbound", "10.80.50.20", "10.80.1.1", "PaloPskSecret123!", "netops@acme.com", "Database server"),
    ),
    VendorCase(
        "10_arista_eos.cfg",
        "arista",
        ("arista-sw-01", "corp.acme.com", "vrf-mgmt", "vlan-servers", "netops-arista", "10.90.41.1", "10.90.0.20", "10.90.0.2"),
        ("$6$AristaSecretHash", "arista-ro"),
        ("arista-sw-01", "corp.acme.com", "vrf-mgmt", "vlan-servers", "10.90.41.1", "arista-ro", "$6$AristaSecretHash", "10.90.0.20", "netops-arista", "10.90.0.2"),
    ),
    VendorCase(
        "11_checkpoint_gaia.clish",
        "checkpoint",
        ("cp-gw-01", "corp.acme.com", "netops", "admin-checkpoint", "allow-cp-outbound", "srv-cp-01", "svc-cp-https", "grp-cp-servers", "10.110.20.10", "10.110.1.1"),
        ("public-ro", "$6$CheckPointHashValue"),
        ("cp-gw-01", "corp.acme.com", "public-ro", "netops", "admin-checkpoint", "$6$CheckPointHashValue", "allow-cp-outbound", "srv-cp-01", "svc-cp-https", "grp-cp-servers", "10.110.20.10", "10.110.1.1", "netops@acme.com", "DC1 Rack8"),
    ),
    VendorCase(
        "12_mikrotik_ros.rsc",
        "mikrotik",
        ("br-lan", "vlan-mgmt", "mtk-edge-01", "pool-office", "allow-mgmt", "vpn-user-finance", "netadmin", "bgp-isp", "10.120.0.50", "10.120.0.1"),
        ("FinancePskSecret123", "RouterAdminPass123", "mtk-ro"),
        ("br-lan", "vlan-mgmt", "mtk-edge-01", "pool-office", "dhcp-office", "allow-mgmt", "vpn-user-finance", "FinancePskSecret123", "netadmin", "RouterAdminPass123", "bgp-isp", "ntp.acme.com", "netops@acme.com", "mtk-ro", "10.120.0.50", "10.120.0.1"),
    ),
    VendorCase(
        "13_h3c_comware.cfg",
        "h3c_comware",
        ("h3c-core-01", "vlan-storage", "vrf-storage", "grp-storage-servers", "svc-storage-nfs", "zone-storage", "zone-untrust-h3c", "policy-storage-outbound", "rule-allow-nfs", "acl-storage-in", "10.130.52.20", "10.130.0.2"),
        ("$1c$H3cSuperSecretHash", "h3c-snmp-ro"),
        ("h3c-core-01", "vlan-storage", "vrf-storage", "grp-storage-servers", "svc-storage-nfs", "zone-storage", "zone-untrust-h3c", "policy-storage-outbound", "rule-allow-nfs", "acl-storage-in", "h3cadmin", "$1c$H3cSuperSecretHash", "h3c-snmp-ro", "h3c@acme.com", "10.130.52.20", "10.130.0.2"),
    ),
    VendorCase(
        "14_dell_os10.cfg",
        "dell_os10",
        ("dell-os10-01", "corp.acme.com", "vrf-app", "vlan-app", "netops-dell", "10.140.62.1", "10.140.0.2"),
        ("$6$DellPasswordHash", "dell-ro"),
        ("dell-os10-01", "corp.acme.com", "vrf-app", "vlan-app", "10.140.62.1", "$6$DellPasswordHash", "netops-dell", "dell-ro", "10.140.0.2"),
    ),
    VendorCase(
        "15_extreme_exos.cfg",
        "extreme",
        ("exos-sw-01", "vlan-edge", "extreme-admin", "10.150.72.1", "10.150.0.2"),
        ("ExtremeAdminPass123", "extreme-ro"),
        ("exos-sw-01", "extreme-ro", "vlan-edge", "extreme-admin", "ExtremeAdminPass123", "10.150.72.1", "10.150.0.2", "65090", "64523", "netops@acme.com"),
    ),
    VendorCase(
        "16_sonicwall.cli",
        "sonicwall",
        ("son-ftd-01", "corp.acme.com", "srv-son-01", "grp-son-servers", "svc-son-8443", "lan-son-zone", "wan-son-zone", "allow-son-outbound", "netops-son", "10.160.20.10", "203.0.113.60"),
        ("SonicWallPass123", "son-ro"),
        ("son-ftd-01", "corp.acme.com", "srv-son-01", "grp-son-servers", "svc-son-8443", "lan-son-zone", "wan-son-zone", "allow-son-outbound", "netops-son", "SonicWallPass123", "son-ro", "10.160.20.10", "203.0.113.60", "zone-son-dmz", "nat-son-outbound"),
    ),
    VendorCase(
        "17_sophos_sfos.xml",
        "sophos",
        ("sfos-fw-01", "corp.acme.com", "allow-sophos-outbound", "zone-sophos-lan", "zone-sophos-wan", "grp-sophos-servers", "svc-sophos-https", "srv-sophos-01", "netops-sophos", "203.0.113.70", "10.170.20.10"),
        ("$6$SophosPasswordHash", "sophos-ro"),
        ("sfos-fw-01", "corp.acme.com", "netops@acme.com", "allow-sophos-outbound", "zone-sophos-lan", "zone-sophos-wan", "grp-sophos-servers", "svc-sophos-https", "srv-sophos-01", "netops-sophos", "$6$SophosPasswordHash", "sophos-ro", "aa:bb:cc:dd:ee:01", "203.0.113.70", "10.170.20.10", "WAN uplink"),
    ),
    VendorCase(
        "18_watchguard.xml",
        "watchguard",
        ("wg-firebox-01", "corp.acme.com", "srv-wg-01", "grp-wg-servers", "svc-wg-8443", "allow-wg-outbound", "zone-wg-trust", "zone-wg-untrust", "netops-wg", "203.0.113.80", "10.180.20.10"),
        ("$6$WatchGuardPasswordHash", "wg-snmp-ro"),
        ("wg-firebox-01", "corp.acme.com", "srv-wg-01", "grp-wg-servers", "svc-wg-8443", "allow-wg-outbound", "zone-wg-trust", "zone-wg-untrust", "netops-wg", "$6$WatchGuardPasswordHash", "wg-snmp-ro", "00:11:22:33:44:55", "203.0.113.80", "10.180.20.10", "wg@acme.com"),
    ),
    VendorCase(
        "19_nokia_sros.cfg",
        "nokia_sros",
        ("sros-pe-01", "netops-sros", "vrf-nokia-red", "to-core", "10.190.1.1", "10.190.20.10"),
        ("SrosPassword123", "sros-snmp-ro"),
        ("sros-pe-01", "netops@acme.com", "sros-snmp-ro", "vrf-nokia-red", "10.190.1.1", "10.190.20.10", "SrosPassword123", "netops-sros", "to-core"),
    ),
    VendorCase(
        "20_vyos_edgeos.conf",
        "vyos_edgeos",
        ("vyos-edge-01", "corp.acme.com", "netops-vyos", "WAN_IN", "203.0.113.90", "10.200.1.1"),
        ("$6$VyosPasswordHash", "VyosPskSecret123!", "vyos-ro"),
        ("vyos-edge-01", "corp.acme.com", "netops-vyos", "$6$VyosPasswordHash", "WAN_IN", "203.0.113.90", "10.200.1.1", "VyosPskSecret123!", "vyos-ro", "netops@acme.com"),
    ),
]


def _fixture_text(case: VendorCase) -> str:
    return (FIXTURE_DIR / case.filename).read_text(encoding="utf-8")


def _new_vault(tmp_path: Path, name: str) -> Vault:
    return Vault.create(tmp_path / name, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)


@pytest.mark.parametrize("case", CASES, ids=[case.filename for case in CASES])
def test_detect_vendor(case: VendorCase) -> None:
    text = _fixture_text(case)
    assert detect_vendor(text, case.filename) == case.vendor


@pytest.mark.parametrize("case", CASES, ids=[case.filename for case in CASES])
def test_balanced_sanitize_audits_clean_and_hides_canaries(
    case: VendorCase, tmp_path: Path
) -> None:
    vault = _new_vault(tmp_path, "balanced.vault")
    config = CloakConfig.from_profile("balanced")
    text = _fixture_text(case)
    sanitized, vendors = sanitize_files({case.filename: text}, vault, config)
    output = sanitized[case.filename]
    assert vendors[case.filename] == case.vendor
    ip_state = vault.ip_state
    report = audit_files(
        {case.filename: output},
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )
    assert report.findings == [], report.findings
    assert report.passed is True
    for canary in case.canaries:
        assert canary not in output, f"Leaked canary {canary!r} in {case.filename}"


@pytest.mark.parametrize("case", CASES, ids=[case.filename for case in CASES])
def test_max_sec_sanitize_audits_clean_and_hides_canaries(
    case: VendorCase, tmp_path: Path
) -> None:
    vault = _new_vault(tmp_path, "maxsec.vault")
    config = CloakConfig.from_profile("max-sec")
    text = _fixture_text(case)
    sanitized, _vendors = sanitize_files({case.filename: text}, vault, config)
    output = sanitized[case.filename]
    ip_state = vault.ip_state
    report = audit_files(
        {case.filename: output},
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )
    assert report.findings == [], report.findings
    assert report.passed is True
    for canary in case.canaries:
        assert canary not in output, f"Leaked canary {canary!r} in {case.filename}"


@pytest.mark.parametrize("case", CASES, ids=[case.filename for case in CASES])
def test_restore_round_trip_and_secrets_remain_redacted(
    case: VendorCase, tmp_path: Path
) -> None:
    vault = _new_vault(tmp_path, "restore.vault")
    config = CloakConfig.from_profile("balanced")
    text = _fixture_text(case)
    sanitized, _vendors = sanitize_files({case.filename: text}, vault, config)
    output = sanitized[case.filename]
    secret_tokens = set(_SECRET_TOKEN_RE.findall(output))
    assert secret_tokens, f"Expected at least one REDACTED_SECRET_* token in {case.filename}"

    result = restore_text(output, vault)
    for canary in case.reversible:
        assert canary in result.text, f"Did not restore {canary!r} in {case.filename}"
    for token in secret_tokens:
        assert token in result.text
    assert set(result.redacted_secrets_untouched) == secret_tokens
    for secret in case.secrets:
        assert secret not in result.text


def test_multi_device_shared_ip_mapping_consistency(tmp_path: Path) -> None:
    vault = _new_vault(tmp_path, "multi.vault")
    config = CloakConfig.from_profile("balanced")
    files = {
        "01_fortigate.conf": (
            'config firewall address\n'
            '    edit "host-10-50-10-5"\n'
            '        set subnet 10.50.10.5 255.255.255.255\n'
            '    next\n'
            '    edit "net-10-50-10-0"\n'
            '        set subnet 10.50.10.0 255.255.255.0\n'
            '    next\n'
            'end\n'
        ),
        "02_huawei_usg.cfg": (
            'sysname hw-multi\n'
            'interface GigabitEthernet0/0/0\n'
            ' ip address 10.50.10.5 255.255.255.0\n'
        ),
        "03_f5_bigip.tmsh": (
            'net self /Common/self-10.50.10.5 {\n'
            '    address 10.50.10.5/24\n'
            '}\n'
            'ltm pool /Common/pool-multi {\n'
            '    members {\n'
            '        /Common/node-app:80 { address 10.50.10.5 }\n'
            '    }\n'
            '}\n'
        ),
        "04_cisco_ios.cfg": (
            'version 15.2\n'
            'hostname cisco-multi\n'
            'interface GigabitEthernet0/1\n'
            ' ip address 10.50.10.5 255.255.255.0\n'
        ),
    }
    sanitized, vendors = sanitize_files(files, vault, config)
    assert vendors["01_fortigate.conf"] == "fortigate"
    assert vendors["02_huawei_usg.cfg"] == "huawei"
    assert vendors["03_f5_bigip.tmsh"] == "f5"
    assert vendors["04_cisco_ios.cfg"] == "cisco_ios"

    reverse_ips = vault.ip_state.get("reverse_ips", {})
    mapped_hosts = [syn for syn, real in reverse_ips.items() if real == "10.50.10.5"]
    assert mapped_hosts
    mapped_host = mapped_hosts[0]
    for filename, output in sanitized.items():
        assert "10.50.10.5" not in output
        assert mapped_host in output, f"{filename} did not reuse {mapped_host}"
    ip_state = vault.ip_state
    report = audit_files(
        sanitized,
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )
    assert report.findings == []
    assert report.passed is True


@pytest.mark.parametrize("profile", ["balanced", "max-sec"])
def test_folder_global_routing_consistency(profile: str, tmp_path: Path) -> None:
    vault = _new_vault(tmp_path, f"global-{profile}.vault")
    config = CloakConfig.from_profile(profile)
    files = {
        "01_cisco_router.cfg": (
            "version 15.2\n"
            "hostname core-rtr-global\n"
            "!\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.99.0.1 255.255.255.252\n"
            "!\n"
            "ip route 10.50.0.0 255.255.0.0 10.99.0.2\n"
            "!\n"
            "end\n"
        ),
        "02_huawei_switch.cfg": (
            "# HUAWEI USG\n"
            "sysname hw-sw-global\n"
            "#\n"
            "interface Vlanif10\n"
            " ip address 10.50.10.1 255.255.255.0\n"
            "#\n"
            "interface GigabitEthernet0/0/1\n"
            " ip address 10.99.0.2 255.255.255.252\n"
            "#\n"
            "return\n"
        ),
        "03_fortigate_fw.conf": (
            "#config-version=FGT60F-7.2.8-FW-build1234-240101:opmode=0\n"
            "config system global\n"
            '    set hostname "fw-global-01"\n'
            "end\n"
            "config firewall address\n"
            '    edit "CORP_FINANCE_NET"\n'
            "        set subnet 10.50.10.0 255.255.255.0\n"
            "    next\n"
            '    edit "CORP_FINANCE_HOST"\n'
            "        set subnet 10.50.10.25 255.255.255.255\n"
            "    next\n"
            "end\n"
            "config router static\n"
            "    edit 1\n"
            "        set gateway 10.99.0.1\n"
            "    next\n"
            "end\n"
        ),
    }
    sanitized, vendors = sanitize_files(files, vault, config)
    assert vendors == {
        "01_cisco_router.cfg": "cisco_ios",
        "02_huawei_switch.cfg": "huawei",
        "03_fortigate_fw.conf": "fortigate",
    }

    reverse_cidrs = vault.ip_state.get("reverse_cidrs", {})
    reverse_ips = vault.ip_state.get("reverse_ips", {})

    def mapped_ip(real: str) -> str:
        matches = [syn for syn, value in reverse_ips.items() if value == real]
        assert matches, f"Missing synthetic mapping for {real}"
        return matches[0]

    def mapped_network(real: str) -> ipaddress.IPv4Network:
        matches = [syn for syn, value in reverse_cidrs.items() if value == real]
        assert matches, f"Missing synthetic mapping for {real}"
        return ipaddress.IPv4Network(matches[0])

    syn_summary = mapped_network("10.50.0.0/16")
    syn_subnet = mapped_network("10.50.10.0/24")
    syn_transit = mapped_network("10.99.0.0/30")
    assert syn_subnet.prefixlen > syn_summary.prefixlen
    assert syn_subnet.subnet_of(syn_summary)

    syn_host = ipaddress.IPv4Address(mapped_ip("10.50.10.25"))
    assert syn_host in syn_subnet
    assert int(syn_host) - int(syn_subnet.network_address) == 25

    syn_transit_1 = mapped_ip("10.99.0.1")
    syn_transit_2 = mapped_ip("10.99.0.2")
    assert ipaddress.IPv4Address(syn_transit_1) in syn_transit
    assert ipaddress.IPv4Address(syn_transit_2) in syn_transit
    assert int(ipaddress.IPv4Address(syn_transit_1)) - int(syn_transit.network_address) == 1
    assert int(ipaddress.IPv4Address(syn_transit_2)) - int(syn_transit.network_address) == 2

    cisco_out = sanitized["01_cisco_router.cfg"]
    huawei_out = sanitized["02_huawei_switch.cfg"]
    fortigate_out = sanitized["03_fortigate_fw.conf"]

    assert (
        f"ip route {syn_summary.network_address} 255.255.0.0 {syn_transit_2}"
        in cisco_out
    )
    assert f"ip address {syn_transit_1} 255.255.255.252" in cisco_out
    assert (
        f"ip address {mapped_ip('10.50.10.1')} 255.255.255.0" in huawei_out
    )
    assert f"ip address {syn_transit_2} 255.255.255.252" in huawei_out
    assert (
        f"set subnet {syn_subnet.network_address} 255.255.255.0" in fortigate_out
    )
    assert f"set subnet {syn_host} 255.255.255.255" in fortigate_out
    assert f"set gateway {syn_transit_1}" in fortigate_out

    report = audit_files(
        sanitized,
        config,
        allowed_synthetic_ips=set(reverse_ips),
        allowed_synthetic_cidrs=set(reverse_cidrs),
    )
    assert report.findings == [], report.findings
    assert report.passed is True
