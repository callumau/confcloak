"""Regression tests for H1-H6 and M1-M7 deep audit fixes."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from confcloak.audit import audit_files, audit_text
from confcloak.cli import app
from confcloak.config import CloakConfig
from confcloak.crypto import (
    FAST_TEST_KDF_PARAMS,
    VaultDecryptionError,
    _validate_kdf_params,
)
from confcloak.parsers import sanitize_files
from confcloak.restore import restore_text
from confcloak.secrets import SECRET_KEYWORDS, is_high_entropy_secret
from confcloak.vault import MAX_VAULT_BYTES, Vault, VaultError

runner = CliRunner()


def _vault(tmp_path: Path, name: str = "test.vault") -> Vault:
    return Vault.create(tmp_path / name, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)


def _env() -> dict[str, str]:
    return {
        "CONFCLOAK_PASSPHRASE": "test-pass",
        "CONFCLOAK_TEST_KDF": "1",
        "COLUMNS": "200",
        "NO_COLOR": "1",
    }


def _sanitize(
    text: str,
    vault: Vault,
    *,
    vendor: str = "generic",
    profile: str = "balanced",
    filename: str = "cfg.conf",
) -> str:
    config = CloakConfig.from_profile(profile)
    sanitized, _vendors = sanitize_files(
        {filename: text}, vault, config, vendor=vendor
    )
    return sanitized[filename]


def _audit_sanitized(
    text: str, vault: Vault, config: CloakConfig
) -> list:
    ip_state = vault.ip_state
    report = audit_files(
        {"cfg.conf": text},
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )
    return report.findings


# ---------------------------------------------------------------------------
# H1: Comments, inline descriptions, multiline quoted values, unbalanced quotes
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("vendor", "line", "body"),
    [
        ("cisco_ios", "! Customer IOS Secret", "Customer IOS Secret"),
        ("cisco_ios", "# Hash IOS Secret", "Hash IOS Secret"),
        ("cisco_ios", "// Slash IOS Secret", "Slash IOS Secret"),
        ("junos", "// Slash JunOS Secret", "Slash JunOS Secret"),
        ("junos", "# Hash JunOS Secret", "Hash JunOS Secret"),
        ("huawei", "# Huawei Secret Comment", "Huawei Secret Comment"),
        ("paloalto", "# Palo Secret Comment", "Palo Secret Comment"),
        ("fortigate", "# Forti Secret Comment", "Forti Secret Comment"),
        ("generic", "# Generic Secret Comment", "Generic Secret Comment"),
        ("generic", "// Generic Slash Secret", "Generic Slash Secret"),
    ],
)
def test_h1_non_empty_comment_lines_redacted_and_bare_preserved(
    vendor: str, line: str, body: str, tmp_path: Path
) -> None:
    vault = _vault(tmp_path)
    text = f"{line}\n!\n#\n"
    vendor_name = {
        "junos": "juniper",
        "generic": "generic",
    }.get(vendor, vendor)
    output = _sanitize(text, vault, vendor=vendor_name)
    assert body not in output
    assert "DESC_" in output
    lines = output.splitlines()
    assert "!" in lines
    assert "#" in lines


def test_h1_ios_inline_description_and_remark_redacted(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    text = (
        "hostname edge-01\n"
        "neighbor 10.0.0.2 description PEER-LINK-SECRET\n"
        "access-list 10 remark ACL-REMARK-SECRET\n"
    )
    output = _sanitize(text, vault, vendor="cisco_ios")
    assert "PEER-LINK-SECRET" not in output
    assert "ACL-REMARK-SECRET" not in output
    assert output.count("DESC_") >= 2


def test_h1_fortigate_multiline_quoted_values_any_key(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    text = (
        "config system custom\n"
        '    set arbitrary-field "line one\n'
        'line two MultilineCustomerSecret"\n'
        '    set api-key "line one\n'
        'line two MultilineApiSecret456"\n'
        "end\n"
    )
    output = _sanitize(text, vault, vendor="fortigate")
    assert "MultilineCustomerSecret" not in output
    assert "MultilineApiSecret456" not in output
    assert "DESC_" in output
    assert "REDACTED_SECRET_" in output


def test_h1_audit_flags_unbalanced_quotes_only_when_strict() -> None:
    balanced = CloakConfig.from_profile("balanced")
    findings = audit_text('set description "unterminated secret\n', "x.conf", balanced)
    unbalanced = [f for f in findings if f.category == "unbalanced_quote"]
    assert unbalanced
    assert unbalanced[0].severity == "MEDIUM"

    relaxed = CloakConfig.from_profile("balanced")
    relaxed.fail_on_unknown_strings = False
    findings = audit_text(
        'set description "unterminated secret\n', "x.conf", relaxed
    )
    assert not any(f.category == "unbalanced_quote" for f in findings)


# ---------------------------------------------------------------------------
# H2: Interface name redaction across all vendors + audit check
# ---------------------------------------------------------------------------
def test_h2_ios_interface_names_and_references_redacted(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    text = (
        "interface GigabitEthernet0/0\n"
        " source-interface Loopback0\n"
        " neighbor 10.0.0.2 update-source Loopback0\n"
        "interface port-channel1\n"
        "access-group ACL in interface outside\n"
        "nat (inside,outside) source dynamic obj interface\n"
        "route outside 0.0.0.0 0.0.0.0 10.0.0.1\n"
        "management-access inside\n"
    )
    output = _sanitize(text, vault, vendor="cisco_ios", profile="max-sec")
    for token in (
        "GigabitEthernet0/0",
        "Loopback0",
        "port-channel1",
        "outside",
        "inside",
    ):
        assert token not in output
    assert "IFACE_" in output


def test_h2_brace_interfaces_redacted(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    juniper = (
        "interfaces {\n"
        "    ge-0/0/0 {\n"
        '        description "WAN";\n'
        "        unit 0 {\n"
        "            family inet { address 10.0.0.1/24; }\n"
        "        }\n"
        "    }\n"
        "}\n"
        "zones {\n"
        "    security-zone trust {\n"
        "        interfaces { ge-0/0/0.0; }\n"
        "    }\n"
        "}\n"
    )
    output = _sanitize(juniper, vault, vendor="juniper", profile="max-sec")
    assert "ge-0/0/0" not in output
    assert "IFACE_" in output

    vyos = (
        "interfaces {\n"
        "    ethernet eth0 {\n"
        "        address 10.0.0.1/24\n"
        "    }\n"
        "    ethernet eth1 {\n"
        "        address 10.0.1.1/24\n"
        "    }\n"
        "}\n"
    )
    vault2 = _vault(tmp_path, "vyos.vault")
    output2 = _sanitize(vyos, vault2, vendor="vyos_edgeos", profile="max-sec")
    assert "eth0" not in output2
    assert "eth1" not in output2
    assert "IFACE_" in output2


def test_h2_set_cli_and_mikrotik_interfaces_redacted(tmp_path: Path) -> None:
    palo = (
        "set zone trust network layer3 ethernet1/1\n"
        "set network interface ethernet ethernet1/1 ip 10.0.0.1/24\n"
        "set network interface aggregate-group ae1\n"
        "set network interface tunnel units tunnel.1\n"
        "set network interface loopback units loopback.1\n"
    )
    vault = _vault(tmp_path)
    output = _sanitize(palo, vault, vendor="paloalto", profile="max-sec")
    for token in ("ethernet1/1", "ae1", "tunnel.1", "loopback.1"):
        assert token not in output
    assert "IFACE_" in output

    mikrotik = (
        "/ip address\n"
        "add address=10.0.0.1/24 interface=br-lan\n"
        "/ip firewall filter\n"
        "add chain=input in-interface=eth0 out-interface=br-lan action=accept\n"
    )
    vault2 = _vault(tmp_path, "mtk.vault")
    output2 = _sanitize(mikrotik, vault2, vendor="mikrotik", profile="max-sec")
    assert "br-lan" not in output2
    assert "eth0" not in output2
    assert "IFACE_" in output2


def test_h2_huawei_interface_and_audit_check(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    text = "interface GigabitEthernet0/0/0\n ip address 10.0.0.1 255.255.255.0\n"
    output = _sanitize(text, vault, vendor="huawei", profile="max-sec")
    assert "GigabitEthernet0/0/0" not in output
    assert "IFACE_" in output

    max_sec = CloakConfig.from_profile("max-sec")
    raw_findings = audit_text(
        "interface GigabitEthernet0/0\nhost ge-0/0/0\nport port1\niface eth0\n",
        "raw.conf",
        max_sec,
    )
    interface_findings = [
        f for f in raw_findings if f.category == "unredacted_interface"
    ]
    assert interface_findings
    assert all(f.severity == "HIGH" for f in interface_findings)
    for raw in ("GigabitEthernet0/0", "ge-0/0/0", "port1", "eth0"):
        assert raw not in " ".join(f.snippet for f in interface_findings)
    assert not _audit_sanitized(output, vault, max_sec)

    balanced = CloakConfig.from_profile("balanced")
    assert not any(
        f.category == "unredacted_interface"
        for f in audit_text("interface GigabitEthernet0/0\n", "x", balanced)
    )


# ---------------------------------------------------------------------------
# H3: Zero raw sensitive values in AuditFinding.message or snippet
# ---------------------------------------------------------------------------
def test_h3_audit_messages_and_snippets_never_contain_raw_values() -> None:
    config = CloakConfig.from_profile("balanced")
    config.force_redact_patterns = [r"CUSTOMSECRET\d+"]
    raw_values = [
        "10.99.98.97",
        "2001:4860:4860::8888",
        "aa:bb:cc:dd:ee:ff",
        "alice@corp.com",
        "secret-host.corp.com",
        "CUSTOMSECRET42",
    ]
    text = "\n".join(raw_values) + "\n"
    findings = audit_text(text, "raw.conf", config)
    assert findings
    for finding in findings:
        for raw in raw_values:
            assert raw not in finding.message
            assert raw not in finding.snippet
    messages = {f.category: f.message for f in findings}
    assert messages["unredacted_ipv4"] == "Unredacted IPv4 address detected"
    assert messages["unredacted_ipv6"] == "Unredacted IPv6 address detected"
    assert messages["mac_address"] == "Unredacted MAC address detected"
    assert messages["email"] == "Unredacted email address detected"
    assert messages["fqdn"] == "Unredacted FQDN detected"
    assert messages["force_redact_pattern"] == "Matched configured force-redact pattern"


# ---------------------------------------------------------------------------
# H4: Neutral sanitized filenames, AI_CONTEXT.md, and restore mapping
# ---------------------------------------------------------------------------
def test_h4_neutral_filenames_ai_context_and_restore(tmp_path: Path) -> None:
    env = _env()
    vault_path = tmp_path / "vault.bin"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    (input_dir / "customer-branch01.conf").write_text(
        "hostname branch-edge-01\n", encoding="utf-8"
    )
    (input_dir / "hostsecret.cfg").write_text(
        "sysname hq-core-02\n", encoding="utf-8"
    )
    out_dir = tmp_path / "sanitized"

    result = runner.invoke(
        app,
        [
            "clean",
            str(input_dir),
            "--vault",
            str(vault_path),
            "-o",
            str(out_dir),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    names = sorted(path.name for path in out_dir.iterdir())
    assert names == ["AI_CONTEXT.md", "FILE_0001.conf", "FILE_0002.cfg"]
    context = (out_dir / "AI_CONTEXT.md").read_text(encoding="utf-8")
    assert "FILE_0001.conf" in context
    assert "customer-branch01.conf" not in context
    assert "hostsecret.cfg" not in context

    vault = Vault.open(vault_path, "test-pass")
    file_entries = [
        entry
        for entry in vault.entries.values()
        if entry.get("category") == "FILE" and entry.get("reversible")
    ]
    assert {entry["real"] for entry in file_entries} == {
        "customer-branch01.conf",
        "hostsecret.cfg",
    }

    restored_dir = tmp_path / "restored"
    result = runner.invoke(
        app,
        [
            "restore",
            str(out_dir),
            "--vault",
            str(vault_path),
            "-o",
            str(restored_dir),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert (restored_dir / "customer-branch01.conf").is_file()
    assert (restored_dir / "hostsecret.cfg").is_file()
    assert not (restored_dir / "FILE_0001.conf").exists()
    assert "branch-edge-01" in (restored_dir / "customer-branch01.conf").read_text(
        encoding="utf-8"
    )

    preserved_dir = tmp_path / "preserved"
    result = runner.invoke(
        app,
        [
            "clean",
            str(input_dir),
            "--vault",
            str(vault_path),
            "-o",
            str(preserved_dir),
            "--preserve-filenames",
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert (preserved_dir / "customer-branch01.conf").is_file()
    assert (preserved_dir / "hostsecret.cfg").is_file()


def test_h4_restore_rejects_unsafe_stored_filenames(tmp_path: Path) -> None:
    env = _env()
    vault_path = tmp_path / "vault.bin"
    vault = Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    vault.get_or_create("FILE", "../escape.conf", prefix="FILE")
    vault.get_or_create("FILE", "/tmp/absolute-evil.conf", prefix="FILE")
    vault.save()

    input_dir = tmp_path / "sanitized"
    input_dir.mkdir()
    (input_dir / "FILE_0001.conf").write_text("hostname X\n", encoding="utf-8")
    (input_dir / "FILE_0002.conf").write_text("hostname Y\n", encoding="utf-8")
    out_dir = tmp_path / "nested" / "restored"

    result = runner.invoke(
        app,
        [
            "restore",
            str(input_dir),
            "--vault",
            str(vault_path),
            "-o",
            str(out_dir),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert not (tmp_path / "escape.conf").exists()
    assert not Path("/tmp/absolute-evil.conf").exists()
    assert (out_dir / "FILE_0001.conf").is_file()
    assert (out_dir / "FILE_0002.conf").is_file()


# ---------------------------------------------------------------------------
# H5: Base64 slash, Cisco secrets, trailing secrets after REDACTED_SECRET_*
# ---------------------------------------------------------------------------
def test_h5_high_entropy_base64_slash_and_exclusions(tmp_path: Path) -> None:
    token = "AbCdEfGhIjKlMnOp/QrStUvWxYz012345"
    assert is_high_entropy_secret(token)
    assert not is_high_entropy_secret("https://10.0.0.1/login")
    assert not is_high_entropy_secret("/Common/OBJ_0001")
    assert not is_high_entropy_secret("/ip/firewall")
    assert not is_high_entropy_secret("2001:db8::1234")

    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = f"opaque {token}\n"
    raw_findings = audit_text(text, "cfg.conf", config)
    assert any(
        f.category == "high_entropy_token" and f.severity == "HIGH"
        for f in raw_findings
    )
    output = _sanitize(text, vault)
    assert token not in output
    assert "REDACTED_SECRET_" in output
    assert not _audit_sanitized(output, vault, config)


def test_h5_cisco_secret_syntaxes_redacted_and_audited(tmp_path: Path) -> None:
    assert "key-string" in SECRET_KEYWORDS
    assert "message-digest-key" in SECRET_KEYWORDS
    assert "authentication-key" in SECRET_KEYWORDS

    secrets = [
        "AuthSecret123",
        "PrivSecret456",
        "OspfSecret789",
        "StandbySecret321",
        "KeyChainSecret654",
    ]
    text = (
        "snmp-server user admin group auth sha AuthSecret123 priv aes 128 PrivSecret456\n"
        "ip ospf message-digest-key 1 md5 OspfSecret789\n"
        "standby 1 authentication md5 key-string StandbySecret321\n"
        "key-string KeyChainSecret654\n"
    )
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    output = _sanitize(text, vault, vendor="cisco_ios")
    for secret in secrets:
        assert secret not in output
    assert output.count("REDACTED_SECRET_") >= 5

    raw_findings = audit_text(text, "raw.conf", config)
    assert sum(
        1 for f in raw_findings if f.category == "unredacted_secret"
    ) >= 4
    assert not _audit_sanitized(output, vault, config)


def test_h5_trailing_secret_after_redacted_placeholder_flagged() -> None:
    config = CloakConfig.from_profile("balanced")
    findings = audit_text(
        "set password REDACTED_SECRET_0001 RealSecret123\n", "x.conf", config
    )
    secret_findings = [
        f for f in findings if f.category == "unredacted_secret"
    ]
    assert secret_findings
    assert all(f.severity == "CRITICAL" for f in secret_findings)
    assert all("RealSecret123" not in f.snippet for f in findings)

    clean_findings = audit_text(
        "set password REDACTED_SECRET_0001\n", "x.conf", config
    )
    assert not any(
        f.category == "unredacted_secret" for f in clean_findings
    )


# ---------------------------------------------------------------------------
# H6: Parent-directory symlink protection on all writes
# ---------------------------------------------------------------------------
def test_h6_symlink_ancestor_output_and_report_rejected(tmp_path: Path) -> None:
    env = _env()
    vault_path = tmp_path / "vault.bin"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    source = tmp_path / "source.conf"
    source.write_text("hostname router-01\n", encoding="utf-8")

    real_dir = tmp_path / "real-dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link-dir"
    link_dir.symlink_to(real_dir, target_is_directory=True)

    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(link_dir / "out.conf"),
        ],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert not (real_dir / "out.conf").exists()

    result = runner.invoke(
        app,
        [
            "audit",
            str(source),
            "--report",
            str(link_dir / "report.json"),
        ],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert not (real_dir / "report.json").exists()

    nested_out = link_dir / "sanitized"
    result = runner.invoke(
        app,
        ["clean", str(source), "--vault", str(vault_path), "-o", str(nested_out)],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert not (real_dir / "sanitized").exists()


# ---------------------------------------------------------------------------
# M1: FortiGate #config-version header redaction and audit
# ---------------------------------------------------------------------------
def test_m1_fortigate_config_version_header_redacted_and_audited(
    tmp_path: Path,
) -> None:
    header = (
        "#config-version=FG200F-7.4.3-FW-build1234-240101:"
        "opmode=0:vdom=0:user=admin\n"
    )
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    output = _sanitize(header, vault, vendor="fortigate")
    assert "FG200F" not in output
    assert "7.4.3" not in output
    assert "admin" not in output
    assert output.startswith("#config-version=")
    assert ":user=USER_" in output
    assert output.count(":") == header.count(":")
    assert not _audit_sanitized(output, vault, config)

    raw_findings = audit_text(header, "fg.conf", config)
    header_findings = [
        f for f in raw_findings if f.category == "unredacted_config_header"
    ]
    assert header_findings
    assert all(f.severity == "HIGH" for f in header_findings)
    for finding in raw_findings:
        assert "FG200F" not in finding.snippet
        assert "admin" not in finding.snippet

    bad_user = audit_text(
        "#config-version=DESC_0001:opmode=0:user=admin\n", "fg.conf", config
    )
    assert any(
        f.category == "unredacted_config_header" for f in bad_user
    )
    good_user = audit_text(
        "#config-version=DESC_0001:opmode=0:user=USER_0001\n", "fg.conf", config
    )
    assert not any(
        f.category == "unredacted_config_header" for f in good_user
    )


# ---------------------------------------------------------------------------
# M2: Strict config validation and precedence
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad_data",
    [
        {"redact_comments": "yes"},
        {"redact_comments": 1},
        {"allowlist_words": "not-a-list"},
        {"allowlist_words": [1]},
        {"ip_mode": 123},
        {"ip_mode": "bogus"},
        {"profile": []},
        {"synthetic_private_pools": "100.64.0.0/10"},
    ],
)
def test_m2_config_json_strict_type_validation(
    bad_data: dict, tmp_path: Path
) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad_data), encoding="utf-8")
    with pytest.raises(ValueError):
        CloakConfig.from_json_file(path)
    with pytest.raises(ValueError):
        CloakConfig.load(path)
    with pytest.raises(ValueError):
        CloakConfig.load(None, overrides=bad_data)


def test_m2_profile_override_precedence_and_custom_lists(tmp_path: Path) -> None:
    config_path = tmp_path / ".confcloak.json"
    config_path.write_text(
        json.dumps(
            {
                "profile": "balanced",
                "redact_interface_names": False,
                "redact_comments": False,
                "redact_custom_ports": False,
                "allowlist_words": ["keepme"],
                "force_redact_patterns": [r"FORCE_\d+"],
                "synthetic_private_pools": ["100.64.0.0/10"],
            }
        ),
        encoding="utf-8",
    )
    loaded = CloakConfig.load(config_path, profile_override="max-sec")
    assert loaded.profile == "max-sec"
    assert loaded.redact_interface_names is True
    assert loaded.redact_comments is True
    assert loaded.redact_custom_ports is True
    assert loaded.allowlist_words == ["keepme"]
    assert loaded.force_redact_patterns == [r"FORCE_\d+"]
    assert loaded.synthetic_private_pools == ["100.64.0.0/10"]

    overridden = CloakConfig.load(
        config_path,
        profile_override="max-sec",
        overrides={"strict_audit": False},
    )
    assert overridden.strict_audit is False

    unknown_path = tmp_path / "unknown.json"
    unknown_path.write_text(json.dumps({"bogus": True}), encoding="utf-8")
    with pytest.raises(ValueError):
        CloakConfig.load(unknown_path, profile_override="max-sec")


def test_m2_audit_cli_profile_precedence_and_no_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = _env()
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".confcloak.json").write_text(
        json.dumps({"profile": "balanced", "fail_on_unknown_strings": False}),
        encoding="utf-8",
    )
    source = tmp_path / "raw.conf"
    source.write_text('description "hello world"\n', encoding="utf-8")

    # Audit must not auto-discover .confcloak.json from CWD.
    result = runner.invoke(app, ["audit", str(source)], env=env)
    assert result.exit_code == 1, result.output

    # Explicit --config profile is respected because --profile defaults to None.
    explicit = tmp_path / "relaxed.json"
    relaxed = CloakConfig.from_profile("balanced")
    relaxed.fail_on_unknown_strings = False
    relaxed.to_json_file(explicit)
    result = runner.invoke(
        app,
        ["audit", str(source), "--config", str(explicit)],
        env=env,
    )
    assert result.exit_code == 0, result.output

    # Explicit --profile on clean wins over auto-discovered config security fields.
    vault_dir = tmp_path / "vaultdir"
    vault_dir.mkdir()
    vault_path = vault_dir / ".confcloak.vault"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    (vault_dir / ".confcloak.json").write_text(
        json.dumps(
            {
                "profile": "balanced",
                "redact_interface_names": False,
            }
        ),
        encoding="utf-8",
    )
    iface_source = tmp_path / "iface.conf"
    iface_source.write_text(
        "interface GigabitEthernet0/0\n", encoding="utf-8"
    )
    out_dir = tmp_path / "iface-out"
    out_dir.mkdir()
    result = runner.invoke(
        app,
        [
            "clean",
            str(iface_source),
            "--vault",
            str(vault_path),
            "--profile",
            "max-sec",
            "-o",
            str(out_dir),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    sanitized = (out_dir / "FILE_0001.conf").read_text(encoding="utf-8")
    assert "GigabitEthernet0/0" not in sanitized
    assert "IFACE_" in sanitized


# ---------------------------------------------------------------------------
# M3: IP/CIDR/URL/escaped-quote/FQDN regex hardening
# ---------------------------------------------------------------------------
def test_m3_underscore_url_slash_mask_and_exclusions_round_trip(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = (
        "NET_10.0.0.0_24\n"
        "https://10.0.0.1/login\n"
        "route 10.0.0.0/255.255.255.0\n"
        "host 10.2.3.4/255.255.255.0\n"
        "version v7.4.3.1\n"
        "oid 1.3.6.1.4.1.9.1.2\n"
    )
    output = _sanitize(text, vault, vendor="generic")
    for raw in ("NET_10.0.0.0_24", "10.0.0.1", "10.0.0.0/255.255.255.0", "10.2.3.4"):
        assert raw not in output
    assert "version v7.4.3.1" in output
    assert "oid 1.3.6.1.4.1.9.1.2" in output
    assert "https://" in output

    raw_findings = audit_text(text, "cfg.conf", config)
    ipv4_lines = {
        f.line for f in raw_findings if f.category == "unredacted_ipv4"
    }
    assert {1, 2, 3, 4} <= ipv4_lines
    assert 5 not in ipv4_lines
    assert 6 not in ipv4_lines
    assert not _audit_sanitized(output, vault, config)

    restored = restore_text(output, vault).text
    assert restored == text


def test_m3_expanded_tlds_and_escaped_quotes(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    tlds = [
        "mil",
        "ch",
        "in",
        "br",
        "se",
        "no",
        "dk",
        "es",
        "it",
        "pl",
        "za",
        "kr",
        "hk",
        "tw",
        "my",
        "ph",
        "id",
        "mx",
        "cl",
        "ar",
    ]
    for tld in tlds:
        fqdn = f"node1.acme.{tld}"
        findings = audit_text(f"host {fqdn}\n", "cfg.conf", config)
        assert any(f.category == "fqdn" for f in findings), tld
        output = _sanitize(f"host {fqdn}\n", vault, vendor="generic")
        assert fqdn not in output
        assert "FQDN_" in output

    escaped = 'description "hello \\"world\\""\n'
    findings = audit_text(escaped, "cfg.conf", config)
    assert any(f.category == "unknown_quoted_string" for f in findings)
    assert not any(f.category == "unbalanced_quote" for f in findings)
    output = _sanitize(escaped, _vault(tmp_path, "esc.vault"), vendor="generic")
    assert "world" not in output
    assert "DESC_" in output


# ---------------------------------------------------------------------------
# M4: XML CDATA, sensitive tags, self-closing secret attrs, PIs
# ---------------------------------------------------------------------------
def test_m4_xml_cdata_tags_self_closing_and_processing_instructions(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path)
    xml = (
        '<?xml version="1.0"?>\n'
        '<?php echo "php-secret-value"; ?>\n'
        "<config>\n"
        "  <![CDATA[Customer CDATA Secret]]>\n"
        "  <SerialNumber>SN12345XYZ</SerialNumber>\n"
        "  <Model>ModelABC-Legacy</Model>\n"
        "  <FirmwareVersion>FW9.8.7</FirmwareVersion>\n"
        "  <Credential>PlainCredential123</Credential>\n"
        "  <Password><![CDATA[CdataPassword456]]></Password>\n"
        "  <Description><![CDATA[CDATA Description Secret]]></Description>\n"
        '  <Password value="AttrPassword789"/>\n'
        '  <Credential value="AttrCredential000"/>\n'
        "  <LicenseKey>LicenseSecret111</LicenseKey>\n"
        "</config>\n"
    )
    output = _sanitize(xml, vault, vendor="generic")
    for secret in (
        "php-secret-value",
        "Customer CDATA Secret",
        "SN12345XYZ",
        "ModelABC-Legacy",
        "FW9.8.7",
        "PlainCredential123",
        "CdataPassword456",
        "CDATA Description Secret",
        "AttrPassword789",
        "AttrCredential000",
        "LicenseSecret111",
    ):
        assert secret not in output, secret
    assert "DESC_" in output
    assert "REDACTED_SECRET_" in output
    password_value_lines = [
        line for line in output.splitlines() if "Password value=" in line
    ]
    assert password_value_lines
    assert "REDACTED_SECRET_" in password_value_lines[0]


# ---------------------------------------------------------------------------
# M5: Vendor identifier coverage and BGP RD/RT ASNs
# ---------------------------------------------------------------------------
def test_m5_vendor_identifier_mappings(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    huawei = (
        "route-policy RP-CUSTOM permit node 10\n"
        "ip ip-prefix PREFIX-CUSTOM index 10 permit 10.0.0.0 24\n"
        "ike peer IKE-CUSTOM\n"
        "ipsec policy IPSEC-CUSTOM 10 isakmp\n"
    )
    huawei_out = _sanitize(huawei, vault, vendor="huawei")
    for name in (
        "RP-CUSTOM",
        "PREFIX-CUSTOM",
        "IKE-CUSTOM",
        "IPSEC-CUSTOM",
    ):
        assert name not in huawei_out

    ios = (
        "class-map type inspect http match-any CLASS-SECRET\n"
        "class-map match-any CLASS-SECRET2\n"
        "policy-map POLICY-SECRET\n"
        "crypto map CRYPTO-MAP 10 ipsec-isakmp\n"
        "ip nat pool NATPOOL-SECRET 10.0.0.1 10.0.0.10 netmask 255.255.255.0\n"
        "ip dhcp pool DHCP-SECRET\n"
    )
    ios_vault = _vault(tmp_path, "ios.vault")
    ios_out = _sanitize(ios, ios_vault, vendor="cisco_ios")
    for name in (
        "CLASS-SECRET",
        "CLASS-SECRET2",
        "POLICY-SECRET",
        "CRYPTO-MAP",
        "NATPOOL-SECRET",
        "DHCP-SECRET",
    ):
        assert name not in ios_out

    juniper = (
        "protocols {\n"
        "    bgp {\n"
        "        group BGP-GROUP-SECRET {\n"
        "            neighbor 10.0.0.2 {\n"
        "                peer-as 65001;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    j_vault = _vault(tmp_path, "j.vault")
    j_out = _sanitize(juniper, j_vault, vendor="juniper")
    assert "BGP-GROUP-SECRET" not in j_out
    assert "OBJ_" in j_out

    vyos = (
        "vpn {\n"
        "    ipsec {\n"
        "        esp-group ESP-SECRET-GRP {\n"
        "            proposal 1 {\n"
        "                encryption aes256\n"
        "            }\n"
        "        }\n"
        "        ike-group IKE-SECRET-GRP {\n"
        "            proposal 1 {\n"
        "                dh-group 14\n"
        "            }\n"
        "        }\n"
        "        site-to-site {\n"
        "            peer peer-secret-vyos {\n"
        '                description "Peer Desc Secret"\n'
        "                authentication {\n"
        '                    pre-shared-key "VyosPskSecret123!"\n'
        "                }\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    v_vault = _vault(tmp_path, "v.vault")
    v_out = _sanitize(vyos, v_vault, vendor="vyos_edgeos")
    for canary in (
        "ESP-SECRET-GRP",
        "IKE-SECRET-GRP",
        "peer-secret-vyos",
        "Peer Desc Secret",
        "VyosPskSecret123!",
    ):
        assert canary not in v_out
    assert "REDACTED_SECRET_" in v_out
    assert "DESC_" in v_out

    palo = (
        "set network virtual-router vr-secret interface [ ethernet1/1 ]\n"
        "set network ike gateway gw-secret protocol ikev2\n"
    )
    p_vault = _vault(tmp_path, "p.vault")
    p_out = _sanitize(palo, p_vault, vendor="paloalto")
    assert "vr-secret" not in p_out
    assert "gw-secret" not in p_out
    assert "VRF_" in p_out
    assert "OBJ_" in p_out

    mikrotik = (
        "/ip firewall filter\n"
        "add chain=my-custom-chain jump-target=my-jump src-address-list=my-src "
        "dst-address-list=my-dst action=accept\n"
        "add chain=input action=accept\n"
    )
    m_vault = _vault(tmp_path, "m.vault")
    m_out = _sanitize(mikrotik, m_vault, vendor="mikrotik")
    for name in ("my-custom-chain", "my-jump", "my-src", "my-dst"):
        assert name not in m_out
    assert "chain=input" in m_out


def test_m5_bgp_rd_rt_asn_mapping_across_parsers(tmp_path: Path) -> None:
    cases = [
        (
            "cisco_ios",
            "router bgp 65001\n address-family vpnv4\n"
            "  route-target import 65001:100\n",
            "65001:100",
            r"ASN_\d{4}:100",
        ),
        (
            "huawei",
            "bgp 65002\n ipv4-family vpnv4\n"
            "  route-target import 65002:200\n",
            "65002:200",
            r"ASN_\d{4}:200",
        ),
        (
            "juniper",
            "routing-instances {\n    vrf-x {\n"
            "        route-distinguisher 65003:300;\n    }\n}\n",
            "65003:300",
            r"ASN_\d{4}:300",
        ),
        (
            "paloalto",
            "set network virtual-router vr-x route-distinguisher 65004:400\n",
            "65004:400",
            r"ASN_\d{4}:400",
        ),
    ]
    for idx, (vendor, text, raw, expected) in enumerate(cases):
        vault = _vault(tmp_path, f"asn-{idx}.vault")
        output = _sanitize(text, vault, vendor=vendor)
        assert raw not in output, (vendor, output)
        assert re.search(expected, output), (vendor, output)

    config = CloakConfig.from_profile("balanced")
    config.redact_asns = False
    vault = _vault(tmp_path, "asn-off.vault")
    sanitized, _vendors = sanitize_files(
        {"cfg.conf": "route-target import 65001:100\n"},
        vault,
        config,
        vendor="cisco_ios",
    )
    assert "65001:100" in sanitized["cfg.conf"]


# ---------------------------------------------------------------------------
# M6: Vault file size cap & tighter KDF bounds
# ---------------------------------------------------------------------------
def test_m6_kdf_bounds_and_vault_size_cap(tmp_path: Path) -> None:
    valid = dict(FAST_TEST_KDF_PARAMS)
    valid["memory_cost"] = 524288
    valid["time_cost"] = 6
    assert _validate_kdf_params(valid)["memory_cost"] == 524288

    for mutation in ({"memory_cost": 524289}, {"time_cost": 7}):
        bad = dict(valid)
        bad.update(mutation)
        with pytest.raises(VaultDecryptionError):
            _validate_kdf_params(bad)

    oversized = tmp_path / "oversized.vault"
    with oversized.open("wb") as handle:
        handle.truncate(MAX_VAULT_BYTES + 1)
    with pytest.raises(VaultError):
        Vault.open(oversized, "test-pass")


# ---------------------------------------------------------------------------
# M7: Vault save ordering and output/report path-aliasing guards
# ---------------------------------------------------------------------------
def test_m7_vault_saved_before_writing_sanitized_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import confcloak.cli as cli_module

    env = _env()
    vault_path = tmp_path / "vault.bin"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    source = tmp_path / "source.conf"
    source.write_text("hostname branch-router-01\n", encoding="utf-8")
    out_file = tmp_path / "out.conf"

    original_write = cli_module._atomic_write_text
    observed = {"checked": False}

    def wrapped_write(path: Path, content: str, mode: int = 0o600, *, base_dir=None):
        if Path(path) == out_file:
            reopened = Vault.open(vault_path, "test-pass")
            assert reopened.entries, "Vault was not saved before output write"
            observed["checked"] = True
        return original_write(path, content, mode, base_dir=base_dir)

    monkeypatch.setattr(cli_module, "_atomic_write_text", wrapped_write)
    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(out_file),
            "--no-ai-context",
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert observed["checked"] is True


def test_m7_output_and_report_path_alias_guards(tmp_path: Path) -> None:
    env = _env()
    vault_path = tmp_path / "vault.bin"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    source = tmp_path / "source.conf"
    source.write_text("hostname branch-router-01\n", encoding="utf-8")
    config_path = tmp_path / "config.json"
    CloakConfig.from_profile("balanced").to_json_file(config_path)
    original_source = source.read_text(encoding="utf-8")
    original_config = config_path.read_text(encoding="utf-8")

    for args in (
        ["clean", str(source), "--vault", str(vault_path), "-o", str(vault_path)],
        ["clean", str(source), "--vault", str(vault_path), "-o", str(source)],
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "--config",
            str(config_path),
            "--report",
            str(config_path),
        ],
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "--report",
            str(vault_path),
        ],
        [
            "audit",
            str(source),
            "--config",
            str(config_path),
            "--report",
            str(source),
        ],
        ["restore", str(source), "--vault", str(vault_path), "-o", str(vault_path)],
    ):
        result = runner.invoke(app, args, env=env)
        assert result.exit_code != 0, (args, result.output)

    assert source.read_text(encoding="utf-8") == original_source
    assert config_path.read_text(encoding="utf-8") == original_config
