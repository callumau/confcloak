"""Post-quantum-safe encryption primitives for confcloak vaults.

Argon2id key derivation + AES-256-GCM symmetric encryption (both are considered
safe against quantum adversaries for this threat model) and HMAC-SHA3-256
salted digests for deterministic placeholder generation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_MAGIC = b"CFCLKV01"

DEFAULT_KDF_PARAMS: dict[str, int] = {
    "memory_cost": 262144,
    "time_cost": 4,
    "parallelism": 4,
    "hash_len": 32,
    "salt_len": 32,
}

FAST_TEST_KDF_PARAMS: dict[str, int] = {
    "memory_cost": 8192,
    "time_cost": 1,
    "parallelism": 1,
    "hash_len": 32,
    "salt_len": 32,
}

_NONCE_LEN = 12
_MAX_HEADER_LEN = 64 * 1024
_KDF_PARAM_KEYS = frozenset(
    {"memory_cost", "time_cost", "parallelism", "hash_len", "salt_len"}
)


class VaultDecryptionError(Exception):
    """Raised when a vault payload cannot be authenticated or decrypted."""


def _validate_kdf_params(kdf_params: object) -> dict[str, int]:
    if not isinstance(kdf_params, dict):
        raise VaultDecryptionError("Invalid KDF params")
    if set(kdf_params.keys()) != _KDF_PARAM_KEYS:
        raise VaultDecryptionError("Invalid KDF params keys")
    for key, value in kdf_params.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise VaultDecryptionError(f"Invalid KDF param {key!r}")
    memory_cost = kdf_params["memory_cost"]
    time_cost = kdf_params["time_cost"]
    parallelism = kdf_params["parallelism"]
    hash_len = kdf_params["hash_len"]
    salt_len = kdf_params["salt_len"]
    if not 8192 <= memory_cost <= 524288:
        raise VaultDecryptionError("KDF memory_cost out of bounds")
    if not 1 <= time_cost <= 6:
        raise VaultDecryptionError("KDF time_cost out of bounds")
    if not 1 <= parallelism <= 8:
        raise VaultDecryptionError("KDF parallelism out of bounds")
    if hash_len != 32:
        raise VaultDecryptionError("KDF hash_len must be 32")
    if salt_len != 32:
        raise VaultDecryptionError("KDF salt_len must be 32")
    return {str(key): int(value) for key, value in kdf_params.items()}


def _resolve_kdf_params(kdf_params: dict | None) -> dict[str, int]:
    if kdf_params is not None and not isinstance(kdf_params, dict):
        raise VaultDecryptionError("Invalid KDF params")
    params = dict(DEFAULT_KDF_PARAMS)
    if kdf_params is not None:
        params.update(kdf_params)
    return _validate_kdf_params(params)


def derive_key(passphrase: str, salt: bytes, kdf_params: dict | None = None) -> bytes:
    """Derive a symmetric key from a passphrase using Argon2id."""
    params = _resolve_kdf_params(kdf_params)
    return hash_secret_raw(
        passphrase.encode("utf-8"),
        salt,
        time_cost=params["time_cost"],
        memory_cost=params["memory_cost"],
        parallelism=params["parallelism"],
        hash_len=params["hash_len"],
        type=Type.ID,
    )


def encrypt_vault_payload(
    plaintext: bytes, passphrase: str, kdf_params: dict | None = None
) -> bytes:
    """Encrypt a vault payload, binding the JSON header via AEAD associated data."""
    params = _validate_kdf_params(_resolve_kdf_params(kdf_params))
    salt = os.urandom(params["salt_len"])
    nonce = os.urandom(_NONCE_LEN)
    key = derive_key(passphrase, salt, params)

    header = {
        "v": 1,
        "kdf": "argon2id",
        "kdf_params": params,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    prefix = VAULT_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data=prefix)
    return prefix + ciphertext


def decrypt_vault_payload(blob: bytes, passphrase: str) -> bytes:
    """Validate and decrypt a vault payload produced by encrypt_vault_payload."""
    try:
        if not blob.startswith(VAULT_MAGIC):
            raise VaultDecryptionError("Invalid vault magic")
        offset = len(VAULT_MAGIC)
        if len(blob) < offset + 4:
            raise VaultDecryptionError("Truncated vault header length")
        (header_len,) = struct.unpack(">I", blob[offset : offset + 4])
        if header_len == 0 or header_len > _MAX_HEADER_LEN:
            raise VaultDecryptionError("Invalid vault header length")
        header_start = offset + 4
        header_end = header_start + header_len
        if len(blob) < header_end:
            raise VaultDecryptionError("Truncated vault header")
        header_bytes = blob[header_start:header_end]
        header = json.loads(header_bytes.decode("utf-8"))
        if not isinstance(header, dict):
            raise VaultDecryptionError("Vault header must be a JSON object")
        if header.get("v") != 1:
            raise VaultDecryptionError("Unsupported vault format version")
        if header.get("kdf") != "argon2id":
            raise VaultDecryptionError("Unsupported KDF")
        kdf_params = _validate_kdf_params(header["kdf_params"])
        salt = base64.b64decode(header["salt_b64"], validate=True)
        nonce = base64.b64decode(header["nonce_b64"], validate=True)
        if len(salt) != kdf_params["salt_len"]:
            raise VaultDecryptionError("Invalid salt length")
        if len(nonce) != _NONCE_LEN:
            raise VaultDecryptionError("Invalid nonce length")
        prefix = blob[:header_end]
        ciphertext = blob[header_end:]
        key = derive_key(passphrase, salt, kdf_params)
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data=prefix)
    except VaultDecryptionError:
        raise
    except (
        InvalidTag,
        HashingError,
        TypeError,
        OverflowError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        struct.error,
    ) as exc:
        raise VaultDecryptionError("Vault decryption failed") from exc


def salted_digest(vault_secret: bytes, category: str, value: str) -> str:
    """Compute a deterministic, domain-separated digest for a vault entry."""
    message = f"{category}\x00{value}".encode()
    return hmac.new(vault_secret, message, hashlib.sha3_256).hexdigest()
