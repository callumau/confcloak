"""Regression tests for the 12 verified security audit findings."""

from __future__ import annotations

import json
import os
import stat
import struct
from pathlib import Path

import pytest
from typer.testing import CliRunner

from confcloak.audit import audit_files, audit_text
from confcloak.cli import app
from confcloak.config import CloakConfig
from confcloak.crypto import (
    FAST_TEST_KDF_PARAMS,
    VAULT_MAGIC,
    VaultDecryptionError,
    decrypt_vault_payload,
    encrypt_vault_payload,
)
from confcloak.ip_mapper import IPMapper
from confcloak.parsers import sanitize_files
from confcloak.restore import restore_text
from confcloak.vault import Vault

runner = CliRunner()


def _vault(tmp_path: Path, name: str = "test.vault") -> Vault:
    return Vault.create(
        tmp_path / name,
        "test-pass",
        kdf_params=FAST_TEST_KDF_PARAMS,
    )


def _env() -> dict[str, str]:
    return {
        "CONFCLOAK_PASSPHRASE": "test-pass",
        "CONFCLOAK_TEST_KDF": "1",
        "COLUMNS": "200",
        "NO_COLOR": "1",
    }


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# Finding #1 / #3: shared-key (quoted and unquoted) redacted non-reversibly.
def test_shared_key_quoted_and_unquoted_redacted_non_reversibly(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = 'set shared-key MySecret\nset shared-key "MyQuotedSecret"\n'
    sanitized, _vendors = sanitize_files(
        {"cfg.set": text}, vault, config, vendor="paloalto"
    )
    output = sanitized["cfg.set"]
    assert "MySecret" not in output
    assert "MyQuotedSecret" not in output
    assert output.count("REDACTED_SECRET_") >= 2
    assert vault.all_reversible_mappings() == {}
    restored = restore_text(output, vault).text
    assert "MySecret" not in restored
    assert "MyQuotedSecret" not in restored


# Finding #1: FortiGate SNMP community name is non-reversible and audits clean.
def test_fortigate_snmp_community_name_non_reversible(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = (
        "config system snmp community\n"
        '    edit "1"\n'
        '        set name "ProdSNMP"\n'
        "        set status enable\n"
        "    next\n"
        "end\n"
    )
    sanitized, _vendors = sanitize_files(
        {"fg.conf": text}, vault, config, vendor="fortigate"
    )
    output = sanitized["fg.conf"]
    assert "ProdSNMP" not in output
    assert "REDACTED_SECRET_" in output
    restored = restore_text(output, vault)
    assert "ProdSNMP" not in restored.text
    ip_state = vault.ip_state
    report = audit_files(
        sanitized,
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )
    assert report.findings == []
    assert report.passed is True


# Finding #2: REDACTED_ anywhere on the line must not bypass secret auditing.
def test_audit_does_not_allow_redacted_substring_bypass() -> None:
    config = CloakConfig.from_profile("balanced")
    findings = audit_text("# password hunter2 REDACTED_FOO\n", "cfg.conf", config)
    secret_findings = [f for f in findings if f.category == "unredacted_secret"]
    assert secret_findings
    assert any(f.severity == "CRITICAL" for f in secret_findings)
    assert all("hunter2" not in f.snippet for f in findings)

    header_findings = audit_text("config system snmp community\n", "cfg.conf", config)
    assert header_findings == []


# Finding #4: audit report must redact snippets and use 0o600.
def test_audit_report_redacts_secret_and_is_0600(tmp_path: Path) -> None:
    source = tmp_path / "raw.conf"
    source.write_text("set password hunter2\n", encoding="utf-8")
    report_path = tmp_path / "report.json"
    result = runner.invoke(
        app,
        ["audit", str(source), "--report", str(report_path)],
        env=_env(),
    )
    assert result.exit_code == 1, result.output
    report_text = report_path.read_text(encoding="utf-8")
    assert "hunter2" not in report_text
    assert "[LEAK_REDACTED]" in report_text
    data = json.loads(report_text)
    assert data["passed"] is False
    assert any(f["category"] == "unredacted_secret" for f in data["findings"])
    if os.name == "posix":
        assert _mode(report_path) == 0o600


# Finding #5: high-entropy hex tokens are sanitized and audited.
def test_high_entropy_hex_token_redacted_and_flagged(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    token = "0123456789abcdef" * 4
    text = f"opaque {token}\n"

    findings = audit_text(text, "cfg.conf", config)
    assert any(
        f.category == "high_entropy_token" and f.severity == "HIGH"
        for f in findings
    )

    sanitized, _vendors = sanitize_files(
        {"cfg.conf": text}, vault, config, vendor="generic"
    )
    output = sanitized["cfg.conf"]
    assert token not in output
    assert "REDACTED_SECRET_" in output
    report = audit_files(sanitized, config)
    assert report.findings == []


# Finding #6: symlink protections and 0o600 outputs.
def test_symlink_inputs_outputs_and_0600_permissions(tmp_path: Path) -> None:
    env = _env()
    vault_path = tmp_path / "vault"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)

    victim = tmp_path / "victim.txt"
    victim.write_text("VICTIM-CONTENT", encoding="utf-8")
    source = tmp_path / "clean.conf"
    source.write_text("hostname HOST_0001\n", encoding="utf-8")

    # Symlinked input is rejected.
    link_input = tmp_path / "link.conf"
    link_input.symlink_to(source)
    result = runner.invoke(
        app,
        ["audit", str(link_input)],
        env=env,
    )
    assert result.exit_code != 0, result.output

    # Symlinks inside a directory tree are skipped.
    input_dir = tmp_path / "tree"
    input_dir.mkdir()
    (input_dir / "ok.conf").write_text("hostname HOST_0001\n", encoding="utf-8")
    (input_dir / "bad-link.conf").symlink_to(victim)
    result = runner.invoke(app, ["audit", str(input_dir)], env=env)
    assert result.exit_code == 0, result.output

    # Symlinked clean output target is rejected without touching victim.
    out_link = tmp_path / "out-link.conf"
    out_link.symlink_to(victim)
    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "--vendor",
            "generic",
            "-o",
            str(out_link),
        ],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert victim.read_text(encoding="utf-8") == "VICTIM-CONTENT"

    # Symlinked audit report target is rejected without touching victim.
    report_link = tmp_path / "report-link.json"
    report_link.symlink_to(victim)
    result = runner.invoke(
        app,
        ["audit", str(source), "--report", str(report_link)],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert victim.read_text(encoding="utf-8") == "VICTIM-CONTENT"

    # Symlinked restore target is rejected without touching victim.
    restore_link = tmp_path / "restore-link.conf"
    restore_link.symlink_to(victim)
    result = runner.invoke(
        app,
        [
            "restore",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(restore_link),
        ],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert victim.read_text(encoding="utf-8") == "VICTIM-CONTENT"

    # All normal outputs are 0o600.
    clean_out = tmp_path / "clean.out.conf"
    report_out = tmp_path / "audit-report.json"
    restore_out = tmp_path / "restore.out.conf"
    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "--vendor",
            "generic",
            "-o",
            str(clean_out),
            "--report",
            str(report_out),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    result = runner.invoke(
        app,
        [
            "restore",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(restore_out),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    if os.name == "posix":
        assert _mode(clean_out) == 0o600
        assert _mode(report_out) == 0o600
        assert _mode(restore_out) == 0o600


# Finding #7: standalone audit no longer blindly trusts 100.64/10 or fd00::/8.
def test_synthetic_ip_audit_requires_vault_registration(tmp_path: Path) -> None:
    config = CloakConfig.from_profile("balanced")
    text = "host 100.64.5.5\nv6 fd12:3456:789a::1\n"
    findings = audit_text(text, "cfg.conf", config)
    categories = {f.category for f in findings}
    assert "unredacted_ipv4" in categories
    assert "unredacted_ipv6" in categories

    vault = _vault(tmp_path)
    vault.ip_state["reverse_ips"] = {
        "100.64.5.5": "10.1.1.1",
        "fd12:3456:789a::1": "fd00::1",
    }
    allowed_ips = set(vault.ip_state["reverse_ips"].keys())
    report = audit_files(
        {"cfg.conf": text},
        config,
        allowed_synthetic_ips=allowed_ips,
        allowed_synthetic_cidrs=set(),
    )
    assert report.findings == []
    assert report.passed is True

    # CLI --vault path uses the vault synthetic sets too.
    vault_path = tmp_path / "cli.vault"
    cli_vault = Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    cli_vault.ip_state["reverse_ips"] = dict(vault.ip_state["reverse_ips"])
    cli_vault.save()
    cfg_file = tmp_path / "vaulted.conf"
    cfg_file.write_text(text, encoding="utf-8")
    result = runner.invoke(
        app,
        ["audit", str(cfg_file), "--vault", str(vault_path)],
        env=_env(),
    )
    assert result.exit_code == 0, result.output


# Finding #8: single-quoted strings redacted and audited.
def test_single_quoted_string_redacted_and_audited(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = "custom 'Project Falcon'\n"
    findings = audit_text(text, "cfg.conf", config)
    assert any(f.category == "unknown_quoted_string" for f in findings)

    sanitized, _vendors = sanitize_files(
        {"cfg.conf": text}, vault, config, vendor="generic"
    )
    output = sanitized["cfg.conf"]
    assert "Project Falcon" not in output
    assert "DESC_" in output
    report = audit_files(sanitized, config)
    assert report.findings == []


# Finding #9: modern TLDs such as .dev are redacted and audited.
def test_dev_tld_fqdn_redacted_and_audited(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = "server edge.acme.dev\n"
    findings = audit_text(text, "cfg.conf", config)
    assert any(f.category == "fqdn" for f in findings)

    sanitized, _vendors = sanitize_files(
        {"cfg.conf": text}, vault, config, vendor="generic"
    )
    output = sanitized["cfg.conf"]
    assert "edge.acme.dev" not in output
    assert "FQDN_" in output
    report = audit_files(sanitized, config)
    assert report.findings == []


# Finding #10: single-pass restore does not rescan restored values / corrupt overlaps.
def test_single_pass_restore_with_overlapping_networks(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    real_cidrs = ("10.0.0.0/16", "100.64.0.0/16", "172.16.0.0/16")
    mapper.collect_from_text("\n".join(real_cidrs) + "\n")
    mapper.finalize_allocations()

    sanitized_cidrs = [mapper.map_ipv4_cidr(cidr) for cidr in real_cidrs]
    assert len(set(sanitized_cidrs)) == 3
    for real, synthetic in zip(real_cidrs, sanitized_cidrs, strict=True):
        assert synthetic != real
        assert not IPMapper(vault, mode="topology").map_ipv4_cidr(real) == real

    text = "\n".join(sanitized_cidrs)
    restored = restore_text(text, vault).text
    restored_lines = restored.splitlines()
    assert len(restored_lines) == 3
    assert set(restored_lines) == set(real_cidrs)
    assert restored_lines == list(real_cidrs)
    for synthetic in sanitized_cidrs:
        assert synthetic not in restored

    # Direct non-rescanning check: a restored value that is itself another key
    # must not be replaced again in the same pass.
    chain_vault = _vault(tmp_path, "chain.vault")
    chain_vault.ip_state["reverse_cidrs"] = {
        "100.64.1.0/24": "100.64.2.0/24",
        "100.64.2.0/24": "10.0.0.0/24",
    }
    assert restore_text("100.64.1.0/24", chain_vault).text == "100.64.2.0/24"


# Finding #11: strict KDF header validation.
@pytest.mark.parametrize(
    "bad_value",
    [0, "x", 999999999],
)
def test_malformed_kdf_params_raise_decryption_error(bad_value: object) -> None:
    blob = encrypt_vault_payload(b"payload", "pass", FAST_TEST_KDF_PARAMS)
    (header_len,) = struct.unpack(">I", blob[len(VAULT_MAGIC) : len(VAULT_MAGIC) + 4])
    header_start = len(VAULT_MAGIC) + 4
    header_end = header_start + header_len
    header = json.loads(blob[header_start:header_end])
    header["kdf_params"]["memory_cost"] = bad_value
    new_header = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    new_prefix = VAULT_MAGIC + struct.pack(">I", len(new_header)) + new_header
    tampered = new_prefix + blob[header_end:]
    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(tampered, "pass")


# Finding #12: invalid force-redact regex fails closed at config creation.
def test_invalid_force_redact_pattern_raises_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        CloakConfig(force_redact_patterns=["("])

    bad_cfg = tmp_path / "bad.json"
    bad_cfg.write_text(
        json.dumps({"force_redact_patterns": ["[unterminated"]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        CloakConfig.from_json_file(bad_cfg)
