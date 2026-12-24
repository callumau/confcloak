"""Security tests for the encrypted confcloak vault and its crypto format."""

from __future__ import annotations

import base64
import json
import os
import stat
import struct
from pathlib import Path

import pytest

from confcloak.config import CloakConfig
from confcloak.crypto import (
    FAST_TEST_KDF_PARAMS,
    VAULT_MAGIC,
    VaultDecryptionError,
    decrypt_vault_payload,
    encrypt_vault_payload,
    salted_digest,
)
from confcloak.ip_mapper import IPMapper
from confcloak.parsers import sanitize_files
from confcloak.vault import Vault, check_vault_permissions

PASSPHRASE = "correct horse battery staple"


def _split_blob(blob: bytes) -> tuple[dict, bytes, bytes, bytes]:
    """Split an encrypted vault blob into (header, header_bytes, prefix, ciphertext)."""
    assert blob.startswith(VAULT_MAGIC)
    offset = len(VAULT_MAGIC)
    (header_len,) = struct.unpack(">I", blob[offset : offset + 4])
    header_start = offset + 4
    header_end = header_start + header_len
    header_bytes = blob[header_start:header_end]
    header = json.loads(header_bytes)
    prefix = blob[:header_end]
    ciphertext = blob[header_end:]
    return header, header_bytes, prefix, ciphertext


def _rebuild_with_header(header: dict, ciphertext: bytes) -> bytes:
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    prefix = VAULT_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
    return prefix + ciphertext


def test_vault_ciphertext_has_no_plaintext_leaks(tmp_path: Path) -> None:
    path = tmp_path / ".confcloak.vault"
    vault = Vault.create(path, PASSPHRASE, kdf_params=FAST_TEST_KDF_PARAMS)

    real_values = [
        "edge-core-01.corp.example",
        "10.42.7.19",
        "core-switch-object-name",
        "uplink to datacenter rack 7",
        "SuperSecretPassw0rd!",
        "MyPskValue12345",
        "CommunityR0!",
    ]
    placeholders = [
        vault.get_or_create("HOST", real_values[0]),
        vault.get_or_create("IP", real_values[1]),
        vault.get_or_create("OBJ", real_values[2]),
        vault.get_or_create("DESC", real_values[3]),
        vault.get_or_create("SECRET", real_values[4], reversible=False),
        vault.get_or_create("SECRET", real_values[5], reversible=False),
        vault.get_or_create("SECRET", real_values[6], reversible=False),
    ]
    vault.save()
    raw = path.read_bytes()

    for value in real_values:
        assert value.encode("utf-8") not in raw
    for placeholder in placeholders:
        assert placeholder.encode("utf-8") not in raw
    for field_name in (b'"entries"', b'"vault_secret"', b'"real"'):
        assert field_name not in raw


def test_vault_encryption_is_nondeterministic(tmp_path: Path) -> None:
    path = tmp_path / "vault"
    vault = Vault.create(path, PASSPHRASE, kdf_params=FAST_TEST_KDF_PARAMS)
    vault.get_or_create("HOST", "router-01.corp.example")
    vault.get_or_create("IP", "192.168.10.20")
    vault.save()

    first_blob = path.read_bytes()
    vault.save()
    second_blob = path.read_bytes()

    first_header, _, _, first_ct = _split_blob(first_blob)
    second_header, _, _, second_ct = _split_blob(second_blob)

    first_salt = base64.b64decode(first_header["salt_b64"])
    second_salt = base64.b64decode(second_header["salt_b64"])
    first_nonce = base64.b64decode(first_header["nonce_b64"])
    second_nonce = base64.b64decode(second_header["nonce_b64"])

    assert first_salt != second_salt
    assert first_nonce != second_nonce
    assert first_ct != second_ct
    assert first_blob != second_blob


@pytest.mark.parametrize(
    "region",
    ["magic", "header_length", "header_aad", "ciphertext", "auth_tag"],
)
def test_vault_tamper_detection_all_regions(region: str) -> None:
    blob = encrypt_vault_payload(b'{"sensitive": "payload"}', PASSPHRASE, FAST_TEST_KDF_PARAMS)

    if region == "magic":
        tampered = bytes([blob[0] ^ 0x01]) + blob[1:]
    elif region == "header_length":
        arr = bytearray(blob)
        arr[len(VAULT_MAGIC)] ^= 0x01
        tampered = bytes(arr)
    elif region == "header_aad":
        _, header_bytes, _, ciphertext = _split_blob(blob)
        # Add harmless whitespace to the JSON header: parsing semantics stay the same,
        # but the AAD prefix changes, so GCM authentication must fail.
        tampered_header = header_bytes[:-1] + b" " + header_bytes[-1:]
        new_prefix = (
            VAULT_MAGIC + struct.pack(">I", len(tampered_header)) + tampered_header
        )
        tampered = new_prefix + ciphertext
    elif region == "ciphertext":
        _, _, prefix, ciphertext = _split_blob(blob)
        arr = bytearray(ciphertext)
        arr[0] ^= 0x01
        tampered = prefix + bytes(arr)
    else:  # auth_tag
        arr = bytearray(blob)
        arr[-1] ^= 0x01
        tampered = bytes(arr)

    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(tampered, PASSPHRASE)


def test_vault_cross_vault_unlinkability(tmp_path: Path) -> None:
    first = Vault.create(tmp_path / "first.vault", PASSPHRASE, kdf_params=FAST_TEST_KDF_PARAMS)
    second = Vault.create(
        tmp_path / "second.vault", PASSPHRASE, kdf_params=FAST_TEST_KDF_PARAMS
    )

    assert first.vault_secret != second.vault_secret

    host = "branch-router-09.corp.example"
    first.get_or_create("HOST", host)
    second.get_or_create("HOST", host)

    first_digest = salted_digest(first.vault_secret, "HOST", host)
    second_digest = salted_digest(second.vault_secret, "HOST", host)
    assert first_digest != second_digest
    assert first_digest in first.entries
    assert first_digest not in second.entries
    assert second_digest in second.entries
    assert second_digest not in first.entries

    real_ip = "10.20.30.40"
    first_synthetic = IPMapper(first, mode="topology").map_ipv4(real_ip)
    second_synthetic = IPMapper(second, mode="topology").map_ipv4(real_ip)
    assert first_synthetic != real_ip
    assert second_synthetic != real_ip
    assert first_synthetic != second_synthetic


def test_vault_secrets_absent_even_in_decrypted_payload(tmp_path: Path) -> None:
    config = CloakConfig.from_profile("balanced")
    assert config.store_secrets_in_vault is False

    path = tmp_path / ".confcloak.vault"
    vault = Vault.create(path, PASSPHRASE, kdf_params=FAST_TEST_KDF_PARAMS)
    secrets = ["SuperSecretPassw0rd!", "MyPskValue12345", "CommunityR0!"]
    text = (
        f" password {secrets[0]}\n"
        f" pre-shared-key {secrets[1]}\n"
        f" snmp-community {secrets[2]}\n"
    )
    sanitized, _vendors = sanitize_files({"cfg.conf": text}, vault, config, vendor="generic")
    output = sanitized["cfg.conf"]
    for secret in secrets:
        assert secret not in output
    vault.save()

    payload = decrypt_vault_payload(path.read_bytes(), PASSPHRASE)
    payload_text = payload.decode("utf-8")
    parsed = json.loads(payload_text)
    assert parsed["entries"]
    for secret in secrets:
        assert secret not in payload_text


@pytest.mark.parametrize(
    "mutation",
    [
        {"memory_cost": 1024},
        {"memory_cost": 2097152},
        {"time_cost": 0},
        {"time_cost": 50},
        {"parallelism": 0},
        {"hash_len": 16},
        {"salt_len": 16},
    ],
)
def test_vault_kdf_downgrade_and_dos_rejected(mutation: dict[str, int]) -> None:
    blob = encrypt_vault_payload(b"payload", PASSPHRASE, FAST_TEST_KDF_PARAMS)
    header, _, _, ciphertext = _split_blob(blob)
    header["kdf_params"].update(mutation)
    tampered = _rebuild_with_header(header, ciphertext)
    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(tampered, PASSPHRASE)


def test_vault_wrong_nonce_length_rejected() -> None:
    blob = encrypt_vault_payload(b"payload", PASSPHRASE, FAST_TEST_KDF_PARAMS)
    header, _, _, ciphertext = _split_blob(blob)
    header["nonce_b64"] = base64.b64encode(b"short-nonce").decode("ascii")
    tampered = _rebuild_with_header(header, ciphertext)
    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(tampered, PASSPHRASE)


def test_vault_permissions_enforced_and_audited(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX file permissions only")
    path = tmp_path / ".confcloak.vault"
    vault = Vault.create(path, PASSPHRASE, kdf_params=FAST_TEST_KDF_PARAMS)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert check_vault_permissions(path) == []

    vault.get_or_create("HOST", "router-01.corp.example")
    vault.save()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    vault.rotate_passphrase("new passphrase")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert check_vault_permissions(path) == []

    os.chmod(path, 0o644)
    warnings = check_vault_permissions(path)
    assert warnings
    assert "0o600" in warnings[0]
