"""Unit tests for IP mapping, leak auditing, and restoration."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from confcloak.audit import (
    PLACEHOLDER_RE,
    audit_files,
    audit_text,
    shannon_entropy,
)
from confcloak.config import CloakConfig
from confcloak.crypto import FAST_TEST_KDF_PARAMS
from confcloak.ip_mapper import (
    IPMapper,
    is_special_ipv4,
    is_subnet_mask,
    is_wildcard_mask,
)
from confcloak.restore import restore_text
from confcloak.vault import Vault


def _new_vault(tmp_path: Path, name: str = "test.vault") -> Vault:
    return Vault.create(
        tmp_path / name,
        "passphrase",
        kdf_params=FAST_TEST_KDF_PARAMS,
    )


# ---------------------------------------------------------------------------
# Helper predicates
# ---------------------------------------------------------------------------
def test_mask_helpers():
    assert is_subnet_mask("255.255.255.0")
    assert is_subnet_mask("255.255.240.0")
    assert is_subnet_mask("255.255.255.255")
    assert is_subnet_mask("0.0.0.0")
    assert not is_subnet_mask("255.255.0.255")
    assert not is_subnet_mask("0.0.0.255")
    assert not is_subnet_mask("not-an-ip")

    assert is_wildcard_mask("0.0.0.1")
    assert is_wildcard_mask("0.0.0.3")
    assert is_wildcard_mask("0.0.0.255")
    assert is_wildcard_mask("0.0.15.255")
    assert is_wildcard_mask("0.255.255.255")
    assert not is_wildcard_mask("0.0.0.0")
    assert not is_wildcard_mask("255.255.255.255")
    assert not is_wildcard_mask("255.255.255.0")
    assert not is_wildcard_mask("0.0.255.0")
    assert not is_wildcard_mask("255.0.0.1")


def test_special_ipv4_predicate():
    assert is_special_ipv4(ipaddress.IPv4Address("0.0.0.0"))
    assert is_special_ipv4(ipaddress.IPv4Address("255.255.255.255"))
    assert is_special_ipv4(ipaddress.IPv4Address("127.0.0.1"))
    assert is_special_ipv4(ipaddress.IPv4Address("127.255.255.254"))
    assert is_special_ipv4(ipaddress.IPv4Address("224.0.0.5"))
    assert not is_special_ipv4(ipaddress.IPv4Address("224.0.1.5"))
    assert not is_special_ipv4(ipaddress.IPv4Address("10.0.0.1"))


# ---------------------------------------------------------------------------
# IPMapper topology mode
# ---------------------------------------------------------------------------
def test_topology_containment_and_host_cidr(tmp_path: Path):
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    text = """
network 10.50.0.0/16
subnet 10.50.10.0/24
interface 10.50.10.1/24
host 10.50.10.5
"""
    mapper.collect_from_text(text)
    mapper.finalize_allocations()

    syn_16 = mapper.map_ipv4_cidr("10.50.0.0/16")
    syn_24 = mapper.map_ipv4_cidr("10.50.10.0/24")
    syn_iface = mapper.map_ipv4_cidr("10.50.10.1/24")
    syn_host = mapper.map_ipv4("10.50.10.5")

    net16 = ipaddress.IPv4Network(syn_16)
    net24 = ipaddress.IPv4Network(syn_24)
    assert net16.subnet_of(ipaddress.IPv4Network("100.64.0.0/10"))
    assert net24.subnet_of(net16)
    assert net24.prefixlen == 24
    assert syn_iface.endswith("/24")
    assert ipaddress.IPv4Interface(syn_iface).ip in net24
    # Interface host offset .1 and /24 preserved.
    iface_ip = ipaddress.IPv4Interface(syn_iface).ip
    assert int(iface_ip) - int(net24.network_address) == 1
    assert ipaddress.IPv4Address(syn_host) in net24
    assert int(ipaddress.IPv4Address(syn_host)) - int(net24.network_address) == 5


def test_topology_masks_and_special_ips_untouched(tmp_path: Path):
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    text = "\n".join(
        [
            "0.0.0.0/0",
            "255.255.255.0",
            "0.0.0.255",
            "127.0.0.1",
            "224.0.0.5",
            "interface 10.1.2.3/24",
        ]
    )
    mapper.collect_from_text(text)
    mapper.finalize_allocations()
    scrubbed = mapper.scrub_ips_in_text(text)
    lines = scrubbed.splitlines()
    assert lines[0] == "0.0.0.0/0"
    assert lines[1] == "255.255.255.0"
    assert lines[2] == "0.0.0.255"
    assert lines[3] == "127.0.0.1"
    assert lines[4] == "224.0.0.5"
    assert lines[5] != "interface 10.1.2.3/24"
    mapped_iface = ipaddress.IPv4Interface(lines[5].split()[1])
    assert mapped_iface.ip in ipaddress.IPv4Network("100.64.0.0/10")


def test_topology_zero_overlap_with_original_ranges(tmp_path: Path):
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    text = "\n".join(
        [
            "10.0.0.0/8",
            "172.16.5.0/24",
            "192.168.1.0/24",
            "8.8.8.0/24",
            "1.1.1.10",
        ]
    )
    mapper.collect_from_text(text)
    mapper.finalize_allocations()

    for real_cidr in ("10.0.0.0/8", "172.16.5.0/24", "192.168.1.0/24"):
        real_net = ipaddress.IPv4Network(real_cidr)
        mapped_net = ipaddress.IPv4Network(mapper.map_ipv4_cidr(real_cidr))
        assert not mapped_net.overlaps(real_net)
        assert mapped_net.subnet_of(ipaddress.IPv4Network("100.64.0.0/10"))

    public_real = ipaddress.IPv4Network("8.8.8.0/24")
    public_mapped = ipaddress.IPv4Network(mapper.map_ipv4_cidr("8.8.8.0/24"))
    assert not public_mapped.overlaps(public_real)
    assert public_mapped.subnet_of(ipaddress.IPv4Network("198.18.0.0/15"))

    bare_mapped = ipaddress.IPv4Address(mapper.map_ipv4("1.1.1.10"))
    assert bare_mapped in ipaddress.IPv4Network("198.18.0.0/15")
    assert bare_mapped not in ipaddress.IPv4Network("1.1.1.0/24")


def test_topology_ipv6_and_scrub_skips_versions_and_oids(tmp_path: Path):
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    text = "\n".join(
        [
            "private 2001:db8:1::/48",  # already synthetic; kept as-is by audit
            "global 2606:4700:4700::1111/128",
            "host 2606:4700:4700::1111",
            "version v1.2.3.4",
            "oid 1.3.6.1.4.1.9.1.2",
            "real 10.20.30.40",
        ]
    )
    mapper.collect_from_text(text)
    mapper.finalize_allocations()
    scrubbed = mapper.scrub_ips_in_text(text)
    assert "v1.2.3.4" in scrubbed
    assert "1.3.6.1.4.1.9.1.2" in scrubbed
    assert "2606:4700:4700::1111" not in scrubbed
    assert "10.20.30.40" not in scrubbed
    # Global IPv6 maps into documentation range.
    lines = scrubbed.splitlines()
    mapped_v6 = ipaddress.IPv6Interface(lines[1].split()[1])
    assert mapped_v6.ip in ipaddress.IPv6Network("2001:db8::/32")


def test_topology_cross_file_consistency_and_persistence(tmp_path: Path):
    vault_path = tmp_path / "persist.vault"
    vault = Vault.create(vault_path, "pw", kdf_params=FAST_TEST_KDF_PARAMS)
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text("network 10.30.0.0/16\nhost 10.30.40.50\n")
    mapper.finalize_allocations()
    first_cidr = mapper.map_ipv4_cidr("10.30.0.0/16")
    first_ip = mapper.map_ipv4("10.30.40.50")
    vault.save()

    reopened = Vault.open(vault_path, "pw")
    mapper2 = IPMapper(reopened, mode="topology")
    assert mapper2.map_ipv4_cidr("10.30.0.0/16") == first_cidr
    assert mapper2.map_ipv4("10.30.40.50") == first_ip

    # A different file's host inside the same /16 stays inside the mapped /16.
    mapper2.collect_from_text("other-host 10.30.99.99\n")
    mapper2.finalize_allocations()
    second_ip = ipaddress.IPv4Address(mapper2.map_ipv4("10.30.99.99"))
    assert second_ip in ipaddress.IPv4Network(first_cidr)


# ---------------------------------------------------------------------------
# IPMapper opaque mode
# ---------------------------------------------------------------------------
def test_opaque_mode_ids(tmp_path: Path):
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="opaque")
    assert mapper.map_ipv4("10.0.0.1") == "IP_0001"
    assert mapper.map_ipv4("10.0.0.1") == "IP_0001"
    assert mapper.map_ipv4("10.0.0.2") == "IP_0002"
    assert mapper.map_ipv4_cidr("10.1.0.0/24") == "NET_0001"
    assert mapper.map_ipv4("255.255.255.0") == "255.255.255.0"
    assert mapper.map_ipv4("127.0.0.1") == "127.0.0.1"


# ---------------------------------------------------------------------------
# Audit gate
# ---------------------------------------------------------------------------
def test_audit_catches_all_leak_categories(tmp_path: Path):
    config = CloakConfig.from_profile("balanced")
    config.force_redact_patterns = ["INTERNAL_PROJECT_X"]

    cases: list[tuple[str, str]] = [
        ("interface 10.10.10.1\n", "unredacted_ipv4"),
        ("server 2001:4860:4860::8888\n", "unredacted_ipv6"),
        ("mac aa:bb:cc:dd:ee:ff\n", "mac_address"),
        ("mac aabb.ccdd.eeff\n", "mac_address"),
        ("mail admin@corp.com\n", "email"),
        ("host router.corp.com\n", "fqdn"),
        ("-----BEGIN RSA PRIVATE KEY-----\n", "pem_header"),
        ("set password ENC 1a2b3c4d5e6f\n", "unredacted_secret"),
        ("token A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6\n", "high_entropy_token"),
        ("project INTERNAL_PROJECT_X\n", "force_redact_pattern"),
        ('description "hello world"\n', "unknown_quoted_string"),
    ]
    for text, category in cases:
        findings = audit_text(text, "cfg.txt", config)
        matching = [f for f in findings if f.category == category]
        assert matching, f"Expected {category} for {text!r}, got {findings}"
        report = audit_files({"cfg.txt": text}, config)
        assert report.passed is False
        assert report.files_checked == 1


def test_audit_clean_sanitized_text_passes(tmp_path: Path):
    config = CloakConfig.from_profile("balanced")
    clean = "\n".join(
        [
            "interface 100.64.12.1/24",
            'description "REDACTED_DESC_0001"',
            "ip address 100.64.12.1 255.255.255.0",
            "hostname HOST_0001",
            "ip route 198.18.4.0/24 100.64.0.1",
            "ipv6 address 2001:db8:abcd::1/64",
            "set password REDACTED_SECRET_0001",
            'policy "permit"',
            'port "443"',
        ]
    )
    report = audit_files(
        {"clean.txt": clean},
        config,
        allowed_synthetic_ips={"100.64.12.1", "100.64.0.1"},
        allowed_synthetic_cidrs={"198.18.4.0/24", "2001:db8::/32"},
    )
    assert report.passed is True, report.findings
    assert report.findings == []


def test_audit_standard_vs_balanced_unknown_strings():
    text = 'description "hello world"\n'
    balanced = CloakConfig.from_profile("balanced")
    standard = CloakConfig.from_profile("standard")
    assert balanced.fail_on_unknown_strings is True
    assert standard.fail_on_unknown_strings is False

    balanced_report = audit_files({"x": text}, balanced)
    assert balanced_report.passed is False
    assert any(f.severity == "MEDIUM" for f in balanced_report.findings)

    standard_report = audit_files({"x": text}, standard)
    assert standard_report.passed is True
    assert any(f.severity == "MEDIUM" for f in standard_report.findings)


def test_audit_report_helpers():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)
    assert PLACEHOLDER_RE.fullmatch("HOST_0001")
    assert PLACEHOLDER_RE.fullmatch("REDACTED_SECRET_0001")
    assert not PLACEHOLDER_RE.fullmatch("OBJ_99999")

    config = CloakConfig.from_profile("balanced")
    report = audit_files({"a": "ok\n"}, config)
    as_dict = report.to_dict()
    assert as_dict == {"files_checked": 1, "findings": [], "passed": True}


# ---------------------------------------------------------------------------
# Restore
# ---------------------------------------------------------------------------
def test_restore_round_trip_placeholders_and_ips(tmp_path: Path):
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text(
        "network 10.60.0.0/16\niface 10.60.1.10/24\nhost 10.60.1.10\n"
    )
    mapper.finalize_allocations()

    host_ph = vault.get_or_create("HOST", "core-sw1", prefix="HOST")
    secret_ph = vault.get_or_create(
        "SECRET", "hunter2", reversible=False, prefix="SECRET"
    )
    assert secret_ph == "REDACTED_SECRET_0001"

    real_cidr = mapper.map_ipv4_cidr("10.60.0.0/16")
    real_iface = mapper.map_ipv4_cidr("10.60.1.10/24")
    real_ip = mapper.map_ipv4("10.60.1.10")

    sanitized = "\n".join(
        [
            f"hostname {host_ph}",
            f"network {real_cidr}",
            f"interface {real_iface}",
            f"address {real_ip}",
            f"password {secret_ph}",
            "object OBJ_9999",
        ]
    )
    result = restore_text(sanitized, vault)

    assert "hostname core-sw1" in result.text
    assert "network 10.60.0.0/16" in result.text
    assert "interface 10.60.1.10/24" in result.text
    assert "address 10.60.1.10" in result.text
    assert f"password {secret_ph}" in result.text
    assert result.redacted_secrets_untouched == ["REDACTED_SECRET_0001"]
    assert result.unknown_placeholders == ["OBJ_9999"]
    assert result.replacements_made == 4


def test_restore_prefix_collision_safety(tmp_path: Path):
    vault = _new_vault(tmp_path)
    vault.ip_state["reverse_ips"] = {
        "100.64.1.1": "10.0.0.1",
        "100.64.1.10": "10.0.0.10",
    }
    vault.ip_state["reverse_cidrs"] = {
        "100.64.2.0/24": "10.9.9.0/24",
        "100.64.2.0/25": "10.9.9.0/25",
    }
    token = vault.get_or_create("OBJ", "web-server", prefix="OBJ")
    assert token == "OBJ_0001"
    token2 = vault.get_or_create("OBJ", "web-server-2", prefix="OBJ")
    assert token2 == "OBJ_0002"

    text = (
        "100.64.1.10 100.64.1.1 100.64.2.0/25 100.64.2.0/24 "
        f"{token} {token2} REDACTED_SECRET_0001 HOST_9999"
    )
    result = restore_text(text, vault)
    assert "100.64.1.10 100.64.1.1" not in result.text
    assert result.text.startswith("10.0.0.10 10.0.0.1 10.9.9.0/25 10.9.9.0/24")
    assert "web-server web-server-2" in result.text
    assert "REDACTED_SECRET_0001" in result.text
    assert result.redacted_secrets_untouched == ["REDACTED_SECRET_0001"]
    assert result.unknown_placeholders == ["HOST_9999"]
