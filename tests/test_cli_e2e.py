"""End-to-end CLI tests for confcloak using Typer CliRunner."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from confcloak.cli import SUPPORTED_VENDORS, app
from confcloak.config import CloakConfig

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "vendors"
HOST_TOKEN_RE = re.compile(r"\bHOST_\d{4}\b")
SECRET_TOKEN_RE = re.compile(r"\bREDACTED_SECRET_\d{4}\b")
SYNTHETIC_IP_RE = re.compile(
    r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"
)

runner = CliRunner()


def _env(**extra: str) -> dict[str, str]:
    values = {
        "CONFCLOAK_PASSPHRASE": "test-vault-pass",
        "CONFCLOAK_TEST_KDF": "1",
        "COLUMNS": "200",
        "NO_COLOR": "1",
    }
    values.update(extra)
    return values


def _setup_vault(
    tmp_path: Path,
    profile: str = "balanced",
    *,
    env: dict[str, str] | None = None,
) -> tuple[Path, Path]:
    vault_dir = tmp_path / "vault"
    result = runner.invoke(
        app,
        [
            "init",
            "--dir",
            str(vault_dir),
            "--profile",
            profile,
            "--write-config",
        ],
        env=env or _env(),
    )
    assert result.exit_code == 0, result.output
    return vault_dir / ".confcloak.vault", vault_dir / ".confcloak.json"


def test_config_init_and_vault_init_and_vendors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    env = _env()

    config_path = tmp_path / "custom.json"
    result = runner.invoke(
        app, ["config", "init", "-o", str(config_path), "--profile", "max-sec"], env=env
    )
    assert result.exit_code == 0, result.output
    data = json.loads(config_path.read_text(encoding="utf-8"))
    assert data["profile"] == "max-sec"
    assert data["ip_mode"] == "topology"
    assert data["redact_vlan_ids"] is True

    vault_path, vault_config = _setup_vault(tmp_path)
    assert vault_path.is_file()
    assert vault_config.is_file()
    vault_cfg = json.loads(vault_config.read_text(encoding="utf-8"))
    assert vault_cfg["profile"] == "balanced"
    assert vault_cfg["ip_mode"] == "topology"

    result = runner.invoke(app, ["vendors"], env=env)
    assert result.exit_code == 0, result.output
    for vendor in SUPPORTED_VENDORS:
        assert vendor in result.output
    assert len(SUPPORTED_VENDORS) == 20


def test_cli_clean_single_file_audit_restore_and_vault_queries(tmp_path: Path) -> None:
    env = _env()
    vault_path, _ = _setup_vault(tmp_path)
    source = tmp_path / "branch-fw.conf"
    shutil.copyfile(FIXTURE_DIR / "01_fortigate.conf", source)
    sanitized_path = tmp_path / "branch-fw.sanitized.conf"
    report_path = tmp_path / "clean-report.json"

    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(sanitized_path),
            "--report",
            str(report_path),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert sanitized_path.is_file()
    assert "fortigate" in result.output
    report_data = json.loads(report_path.read_text(encoding="utf-8"))
    assert report_data["passed"] is True
    assert report_data["findings"] == []
    assert report_data["files_checked"] == 1

    sanitized = sanitized_path.read_text(encoding="utf-8")
    assert "fw-edge-01" not in sanitized
    assert "SH2abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG" not in sanitized
    assert "REDACTED_SECRET_" in sanitized
    assert HOST_TOKEN_RE.search(sanitized)
    assert SYNTHETIC_IP_RE.search(sanitized)

    result = runner.invoke(app, ["audit", str(source)], env=env)
    assert result.exit_code == 1, result.output
    result = runner.invoke(
        app, ["audit", str(sanitized_path), "--vault", str(vault_path)], env=env
    )
    assert result.exit_code == 0, result.output

    result = runner.invoke(app, ["vault", "info", "--vault", str(vault_path)], env=env)
    assert result.exit_code == 0, result.output
    for expected in ("Created", "Updated", "HOST", "SECRET", "Reverse IP mappings"):
        assert expected in result.output

    host_token = HOST_TOKEN_RE.search(sanitized).group(0)
    result = runner.invoke(
        app, ["vault", "lookup", host_token, "--vault", str(vault_path)], env=env
    )
    assert result.exit_code == 0, result.output
    assert "fw-edge-01" in result.output

    secret_token = SECRET_TOKEN_RE.search(sanitized).group(0)
    result = runner.invoke(
        app, ["vault", "lookup", secret_token, "--vault", str(vault_path)], env=env
    )
    assert result.exit_code == 0, result.output
    assert "one-way redacted" in result.output

    synthetic_ip = SYNTHETIC_IP_RE.search(sanitized).group(0)
    result = runner.invoke(
        app, ["vault", "lookup", synthetic_ip, "--vault", str(vault_path)], env=env
    )
    assert result.exit_code == 0, result.output
    assert "->" in result.output

    restored_path = tmp_path / "branch-fw.restored.conf"
    result = runner.invoke(
        app,
        [
            "restore",
            str(sanitized_path),
            "--vault",
            str(vault_path),
            "-o",
            str(restored_path),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    restored = restored_path.read_text(encoding="utf-8")
    assert "fw-edge-01" in restored
    assert "10.10.1.1" in restored
    assert "SH2abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG" not in restored
    assert secret_token in restored
    assert "Restore summary" in result.output
    assert "Replacements made" in result.output


def test_cli_clean_directory_and_default_output(tmp_path: Path) -> None:
    env = _env()
    vault_path, _ = _setup_vault(tmp_path)
    input_dir = tmp_path / "configs"
    input_dir.mkdir()
    for filename in (
        "01_fortigate.conf",
        "02_huawei_usg.cfg",
        "03_f5_bigip.tmsh",
    ):
        shutil.copyfile(FIXTURE_DIR / filename, input_dir / filename)
    (input_dir / ".hidden.conf").write_text("password hidden-secret\n", encoding="utf-8")

    result = runner.invoke(
        app, ["clean", str(input_dir), "--vault", str(vault_path)], env=env
    )
    assert result.exit_code == 0, result.output
    out_dir = input_dir / "sanitized"
    assert out_dir.is_dir()
    for filename in ("FILE_0001.conf", "FILE_0002.cfg", "FILE_0003.tmsh"):
        assert (out_dir / filename).is_file()
    assert not (out_dir / "01_fortigate.conf").exists()
    assert not (out_dir / ".hidden.conf").exists()
    combined = "\n".join(
        path.read_text(encoding="utf-8") for path in out_dir.iterdir() if path.is_file()
    )
    for canary in ("fw-edge-01", "hw-fw-01", "bigip-edge-01", "public-ro-community"):
        assert canary not in combined

    # Re-running must skip the generated default output directory.
    result = runner.invoke(
        app, ["clean", str(input_dir), "--vault", str(vault_path)], env=env
    )
    assert result.exit_code == 0, result.output
    assert sorted(path.name for path in out_dir.iterdir()) == [
        "AI_CONTEXT.md",
        "FILE_0001.conf",
        "FILE_0002.cfg",
        "FILE_0003.tmsh",
    ]


def test_cli_strict_fail_closed_and_no_strict_override(tmp_path: Path) -> None:
    env = _env()
    vault_path, _ = _setup_vault(tmp_path)

    config = CloakConfig.from_profile("balanced")
    config.force_redact_patterns = [r"CUSTOM_\d{4}"]
    config_path = tmp_path / "force.json"
    config.to_json_file(config_path)

    source = tmp_path / "device.conf"
    source.write_text("hostname strict-test\ndescription CUSTOM_1234\n", encoding="utf-8")
    rejected_output = tmp_path / "rejected.conf"
    report_path = tmp_path / "rejected-report.json"

    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "--config",
            str(config_path),
            "-o",
            str(rejected_output),
            "--report",
            str(report_path),
        ],
        env=env,
    )
    assert result.exit_code == 1, result.output
    assert not rejected_output.exists()
    assert "NOT written" in result.output
    report_data = json.loads(report_path.read_text(encoding="utf-8"))
    assert report_data["passed"] is False
    assert any(
        finding["category"] == "force_redact_pattern"
        for finding in report_data["findings"]
    )

    allowed_output = tmp_path / "allowed.conf"
    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "--config",
            str(config_path),
            "--no-strict",
            "-o",
            str(allowed_output),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert allowed_output.is_file()
    assert "hostname" in allowed_output.read_text(encoding="utf-8")


def test_cli_restore_warns_on_unknown_placeholders(tmp_path: Path) -> None:
    env = _env()
    vault_path, _ = _setup_vault(tmp_path)
    source = tmp_path / "hallucinated.conf"
    source.write_text(
        "hostname HOST_9999\npassword REDACTED_SECRET_1234\nobject OBJ_7777\n",
        encoding="utf-8",
    )
    restored_path = tmp_path / "hallucinated.restored.conf"

    result = runner.invoke(
        app,
        [
            "restore",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(restored_path),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert "WARNING" in result.output
    assert "HOST_9999" in result.output
    assert "OBJ_7777" in result.output
    restored = restored_path.read_text(encoding="utf-8")
    assert "HOST_9999" in restored
    assert "REDACTED_SECRET_1234" in restored
    assert "OBJ_7777" in restored


def test_cli_vault_rotate_passphrase(tmp_path: Path) -> None:
    env = _env(CONFCLOAK_PASSPHRASE="old-passphrase")
    vault_path, _ = _setup_vault(tmp_path, env=env)
    rotate_env = _env(
        CONFCLOAK_PASSPHRASE="old-passphrase",
        CONFCLOAK_NEW_PASSPHRASE="new-passphrase",
    )

    result = runner.invoke(
        app,
        ["vault", "rotate-passphrase", "--vault", str(vault_path)],
        env=rotate_env,
    )
    assert result.exit_code == 0, result.output
    assert "rotated" in result.output.lower()

    old_env = _env(CONFCLOAK_PASSPHRASE="old-passphrase")
    result = runner.invoke(
        app, ["vault", "info", "--vault", str(vault_path)], env=old_env
    )
    assert result.exit_code == 1, result.output

    new_env = _env(CONFCLOAK_PASSPHRASE="new-passphrase")
    result = runner.invoke(
        app, ["vault", "info", "--vault", str(vault_path)], env=new_env
    )
    assert result.exit_code == 0, result.output
