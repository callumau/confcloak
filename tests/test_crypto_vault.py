"""Unit tests for config, crypto, and vault modules."""

from __future__ import annotations

import base64
import json
import os
import stat
import struct
from pathlib import Path

import pytest

from confcloak.config import PROFILES, CloakConfig
from confcloak.crypto import (
    FAST_TEST_KDF_PARAMS,
    VAULT_MAGIC,
    VaultDecryptionError,
    decrypt_vault_payload,
    encrypt_vault_payload,
    salted_digest,
)
from confcloak.vault import (
    DEFAULT_VAULT_FILENAME,
    Vault,
    VaultError,
    check_vault_permissions,
)


def test_profiles():
    max_sec = CloakConfig.from_profile("max-sec")
    assert max_sec.profile == "max-sec"
    assert max_sec.ip_mode == "topology"
    assert max_sec.preserve_well_known_services is False
    assert max_sec.redact_vlan_ids is True
    assert max_sec.redact_interface_names is True

    opaque = CloakConfig.from_profile("max-sec")
    opaque.ip_mode = "opaque"
    assert opaque.ip_mode == "opaque"

    balanced = CloakConfig.from_profile("balanced")
    assert balanced.profile == "balanced"
    assert balanced.ip_mode == "topology"
    assert balanced.redact_vlan_ids is False
    assert balanced.fail_on_unknown_strings is True

    standard = CloakConfig.from_profile("standard")
    assert standard.profile == "standard"
    assert standard.ip_mode == "topology"
    assert standard.fail_on_unknown_strings is False

    with pytest.raises(ValueError):
        CloakConfig.from_profile("does-not-exist")
    assert set(PROFILES) == {"max-sec", "balanced", "standard"}


def test_config_json_round_trip_and_overrides(tmp_path: Path):
    cfg = CloakConfig.from_profile("max-sec")
    cfg.ip_mode = "opaque"
    cfg.allowlist_words = ["corp.example"]
    out = tmp_path / "confcloak.json"
    cfg.to_json_file(out)
    loaded = CloakConfig.from_json_file(out)
    assert loaded == cfg
    assert loaded.ip_mode == "opaque"

    # Explicit JSON fields overlay profile defaults.
    partial = tmp_path / "partial.json"
    partial.write_text(json.dumps({"profile": "balanced", "redact_custom_ports": True}))
    loaded_partial = CloakConfig.from_json_file(partial)
    assert loaded_partial.profile == "balanced"
    assert loaded_partial.redact_custom_ports is True
    assert loaded_partial.ip_mode == "topology"

    # Profile override takes precedence over profile in file, explicit fields survive.
    overridden = CloakConfig.load(partial, profile_override="max-sec")
    assert overridden.profile == "max-sec"
    assert overridden.ip_mode == "topology"
    assert overridden.redact_custom_ports is True

    # Opaque mode remains available as an explicit opt-in.
    explicit_opaque = CloakConfig.load(partial, overrides={"ip_mode": "opaque"})
    assert explicit_opaque.ip_mode == "opaque"

    # Explicit overrides win over everything.
    final = CloakConfig.load(
        partial,
        profile_override="max-sec",
        overrides={"ip_mode": "opaque", "profile": "standard"},
    )
    assert final.profile == "standard"
    assert final.ip_mode == "opaque"


def test_config_invalid_keys_rejected(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"bogus_key": 1}))
    with pytest.raises(ValueError):
        CloakConfig.from_json_file(bad)
    with pytest.raises(ValueError):
        CloakConfig.load(overrides={"bogus_key": 1})


def test_crypto_round_trip():
    plaintext = b'{"hello": "world"}'
    blob = encrypt_vault_payload(plaintext, "correct horse", FAST_TEST_KDF_PARAMS)
    assert blob.startswith(VAULT_MAGIC)
    assert decrypt_vault_payload(blob, "correct horse") == plaintext


def test_crypto_wrong_passphrase_raises():
    blob = encrypt_vault_payload(b"secret data", "pass-a", FAST_TEST_KDF_PARAMS)
    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(blob, "pass-b")


def test_crypto_tampered_ciphertext_raises():
    blob = encrypt_vault_payload(b"secret data", "pass-a", FAST_TEST_KDF_PARAMS)
    tampered = blob[:-1] + bytes([blob[-1] ^ 0x01])
    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(tampered, "pass-a")


def test_crypto_tampered_header_raises():
    blob = encrypt_vault_payload(b"secret data", "pass-a", FAST_TEST_KDF_PARAMS)
    # Header length starts right after magic.
    (header_len,) = struct.unpack(">I", blob[len(VAULT_MAGIC) : len(VAULT_MAGIC) + 4])
    header_start = len(VAULT_MAGIC) + 4
    header_end = header_start + header_len
    header = json.loads(blob[header_start:header_end])
    # Flip nonce while keeping valid base64: AAD mismatch / decryption failure.
    nonce = bytearray(base64.b64decode(header["nonce_b64"]))
    nonce[0] ^= 0x01
    header["nonce_b64"] = base64.b64encode(bytes(nonce)).decode("ascii")
    new_header = json.dumps(
        header, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    new_prefix = (
        VAULT_MAGIC + struct.pack(">I", len(new_header)) + new_header
    )
    tampered = new_prefix + blob[header_end:]
    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(tampered, "pass-a")


def test_crypto_bad_magic_and_truncated():
    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(b"NOTMAGIC" + b"\x00" * 20, "pass-a")
    with pytest.raises(VaultDecryptionError):
        decrypt_vault_payload(VAULT_MAGIC, "pass-a")


def test_salted_digest_domain_separation():
    secret = b"vault-secret"
    a = salted_digest(secret, "ip", "10.0.0.1")
    b = salted_digest(secret, "host", "10.0.0.1")
    c = salted_digest(b"other-secret", "ip", "10.0.0.1")
    d = salted_digest(secret, "ip", "10.0.0.1")
    assert a != b
    assert a != c
    assert a == d
    assert len(a) == 64


def test_vault_create_open_and_mode(tmp_path: Path):
    assert DEFAULT_VAULT_FILENAME == ".confcloak.vault"
    path = tmp_path / DEFAULT_VAULT_FILENAME
    vault = Vault.create(path, "twelve", kdf_params=FAST_TEST_KDF_PARAMS)
    assert path.exists()
    if os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o600
        assert check_vault_permissions(path) == []

    with pytest.raises(VaultError):
        Vault.create(path, "twelve", kdf_params=FAST_TEST_KDF_PARAMS)

    reopened = Vault.open(path, "twelve")
    assert reopened.vault_secret == vault.vault_secret

    with pytest.raises(VaultError):
        Vault.open(path, "wrong")


def test_vault_get_or_create_idempotent_and_categories(tmp_path: Path):
    path = tmp_path / "vault"
    vault = Vault.create(path, "pw", kdf_params=FAST_TEST_KDF_PARAMS)

    p1 = vault.get_or_create("ip", "10.0.0.1")
    p1_again = vault.get_or_create("ip", "10.0.0.1")
    assert p1 == p1_again == "ip_0001"

    p2 = vault.get_or_create("ip", "10.0.0.2")
    assert p2 == "ip_0002"

    # Same real value in a different category yields a separate entry.
    h1 = vault.get_or_create("host", "10.0.0.1", prefix="HOST")
    assert h1 == "HOST_0001"
    assert h1 != p1
    assert vault.stats() == {"ip": 2, "host": 1}

    vault.save()
    reopened = Vault.open(path, "pw")
    assert reopened.get_or_create("ip", "10.0.0.1") == "ip_0001"
    assert reopened.lookup_placeholder("ip_0001")["real"] == "10.0.0.1"
    assert reopened.lookup_placeholder("missing") is None


def test_vault_non_reversible_secret_stripping(tmp_path: Path):
    path = tmp_path / "vault"
    vault = Vault.create(path, "pw", kdf_params=FAST_TEST_KDF_PARAMS)

    p1 = vault.get_or_create("secret", "hunter2", reversible=False)
    p2 = vault.get_or_create("secret", "hunter2", reversible=False)
    assert p1 == p2 == "REDACTED_secret_0001"

    entry = vault.lookup_placeholder(p1)
    assert entry is not None
    assert entry["real"] is None
    assert entry["reversible"] is False
    assert vault.all_reversible_mappings() == {}

    # Plaintext secret must not appear in the encrypted vault file or entries.
    vault.save()
    assert b"hunter2" not in path.read_bytes()
    assert all(e.get("real") is None for e in vault.entries.values())

    # store_secret keeps the value while remaining non-reversible.
    p3 = vault.get_or_create("secret", "keepme", reversible=False, store_secret=True)
    entry3 = vault.lookup_placeholder(p3)
    assert entry3["real"] == "keepme"
    assert entry3["reversible"] is False
    assert vault.all_reversible_mappings() == {}


def test_vault_reversible_mappings_and_rotation(tmp_path: Path):
    path = tmp_path / "vault"
    vault = Vault.create(path, "old-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    vault.get_or_create("ip", "10.0.0.1")
    vault.get_or_create("secret", "s3cret", reversible=False)
    vault.get_or_create("iface", "eth0", prefix="IF")

    assert vault.all_reversible_mappings() == {"ip_0001": "10.0.0.1", "IF_0001": "eth0"}

    vault.rotate_passphrase("new-pass")
    with pytest.raises(VaultError):
        Vault.open(path, "old-pass")
    reopened = Vault.open(path, "new-pass")
    assert reopened.all_reversible_mappings() == {
        "ip_0001": "10.0.0.1",
        "IF_0001": "eth0",
    }
