"""Encrypted bidirectional mapping vault for confcloak."""

from __future__ import annotations

import base64
import json
import os
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from confcloak.crypto import (
    DEFAULT_KDF_PARAMS,
    VaultDecryptionError,
    _validate_kdf_params,
    decrypt_vault_payload,
    encrypt_vault_payload,
    salted_digest,
)

DEFAULT_VAULT_FILENAME = ".confcloak.vault"
MAX_VAULT_BYTES = 50 * 1024 * 1024


class VaultError(Exception):
    """Raised for vault creation, loading, or persistence errors."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _reject_symlink_path(path: Path) -> None:
    """Refuse to use a vault path or any existing ancestor that is a symlink."""
    current = Path(os.path.abspath(str(path)))
    while True:
        if current.is_symlink():
            raise VaultError(f"Refusing to use symlinked vault path: {current}")
        parent = current.parent
        if parent == current:
            break
        current = parent


class Vault:
    """Encrypted, bidirectional placeholder <-> real value mapping."""

    def __init__(
        self,
        path: Path,
        passphrase: str,
        *,
        kdf_params: dict | None = None,
        vault_secret: bytes,
        counters: dict[str, int] | None = None,
        entries: dict[str, dict] | None = None,
        placeholder_index: dict[str, str] | None = None,
        ip_state: dict | None = None,
        created_at: str | None = None,
        updated_at: str | None = None,
    ) -> None:
        self.path = Path(path)
        self._passphrase = passphrase
        self._kdf_params = dict(kdf_params) if kdf_params is not None else None
        self.vault_secret = vault_secret
        self.counters = counters or {}
        self.entries = entries or {}
        self.placeholder_index = placeholder_index or {}
        self.ip_state = ip_state or {}
        self.reserved_placeholders: set[str] = set()
        now = _utc_now()
        self.created_at = created_at or now
        self.updated_at = updated_at or now

    @classmethod
    def create(
        cls,
        path: Path,
        passphrase: str,
        kdf_params: dict | None = None,
        overwrite: bool = False,
    ) -> Vault:
        path = Path(path)
        _reject_symlink_path(path)
        if not isinstance(passphrase, str) or not passphrase:
            raise VaultError("Vault passphrase must not be empty")
        if kdf_params is not None and not isinstance(kdf_params, dict):
            raise VaultError("Invalid KDF params")
        try:
            validated_kdf = _validate_kdf_params(
                {**DEFAULT_KDF_PARAMS, **(kdf_params or {})}
            )
        except VaultDecryptionError as exc:
            raise VaultError(str(exc)) from exc
        if path.exists() and not overwrite:
            raise VaultError(f"Vault already exists: {path}")
        vault = cls(
            path,
            passphrase,
            kdf_params=validated_kdf,
            vault_secret=os.urandom(32),
        )
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, passphrase: str) -> Vault:
        path = Path(path)
        _reject_symlink_path(path)
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise VaultError(f"Cannot read vault {path}: {exc}") from exc
        if size > MAX_VAULT_BYTES:
            raise VaultError(
                f"Vault file exceeds maximum size of {MAX_VAULT_BYTES} bytes: {path}"
            )
        try:
            blob = path.read_bytes()
        except OSError as exc:
            raise VaultError(f"Cannot read vault {path}: {exc}") from exc
        try:
            plaintext = decrypt_vault_payload(blob, passphrase)
        except VaultDecryptionError as exc:
            raise VaultError("Failed to decrypt vault") from exc
        try:
            data = json.loads(plaintext.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Vault payload must be an object")
            vault_secret = base64.b64decode(data["vault_secret_b64"], validate=True)
            counters = {str(k): int(v) for k, v in data.get("counters", {}).items()}
            entries = {str(k): dict(v) for k, v in data.get("entries", {}).items()}
            placeholder_index = {
                str(k): str(v) for k, v in data.get("placeholder_index", {}).items()
            }
            ip_state = data.get("ip_state", {})
            if not isinstance(ip_state, dict):
                raise ValueError("ip_state must be an object")
            raw_kdf_params = data.get("kdf_params")
            kdf_params: dict[str, int] | None = None
            if raw_kdf_params is not None:
                if not isinstance(raw_kdf_params, dict):
                    raise ValueError("KDF params must be an object")
                try:
                    kdf_params = _validate_kdf_params(
                        {**DEFAULT_KDF_PARAMS, **raw_kdf_params}
                    )
                except VaultDecryptionError as exc:
                    raise ValueError(str(exc)) from exc
            return cls(
                path,
                passphrase,
                kdf_params=kdf_params,
                vault_secret=vault_secret,
                counters=counters,
                entries=entries,
                placeholder_index=placeholder_index,
                ip_state=ip_state,
                created_at=data.get("created_at"),
                updated_at=data.get("updated_at"),
            )
        except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise VaultError(f"Malformed vault payload: {exc}") from exc

    def _serialize(self) -> bytes:
        data = {
            "vault_secret_b64": base64.b64encode(self.vault_secret).decode("ascii"),
            "kdf_params": self._kdf_params,
            "counters": self.counters,
            "entries": self.entries,
            "placeholder_index": self.placeholder_index,
            "ip_state": self.ip_state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def save(self) -> None:
        _reject_symlink_path(self.path)
        self.updated_at = _utc_now()
        blob = encrypt_vault_payload(self._serialize(), self._passphrase, self._kdf_params)
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".confcloak-tmp-", dir=parent)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def rotate_passphrase(self, new_passphrase: str) -> None:
        if not isinstance(new_passphrase, str) or not new_passphrase:
            raise VaultError("Vault passphrase must not be empty")
        self._passphrase = new_passphrase
        self.save()

    def get_or_create(
        self,
        category: str,
        real_value: str,
        *,
        reversible: bool = True,
        prefix: str | None = None,
        store_secret: bool = False,
    ) -> str:
        digest = salted_digest(self.vault_secret, category, real_value)
        existing = self.entries.get(digest)
        if existing is not None:
            return existing["placeholder"]

        cat_key = category
        idx = self.counters.get(cat_key, 0) + 1
        base = prefix or category
        while True:
            if not reversible:
                placeholder = f"REDACTED_{base}_{idx:04d}"
            else:
                placeholder = f"{base}_{idx:04d}"
            if (
                placeholder not in self.placeholder_index
                and placeholder not in self.reserved_placeholders
            ):
                break
            idx += 1
        self.counters[cat_key] = idx

        real = real_value if (reversible or store_secret) else None
        entry = {
            "category": category,
            "placeholder": placeholder,
            "real": real,
            "reversible": reversible,
            "created_at": _utc_now(),
        }
        self.entries[digest] = entry
        self.placeholder_index[placeholder] = digest
        return placeholder

    def lookup_placeholder(self, placeholder: str) -> dict | None:
        digest = self.placeholder_index.get(placeholder)
        if digest is None:
            return None
        return self.entries.get(digest)

    def all_reversible_mappings(self) -> dict[str, str]:
        return {
            entry["placeholder"]: entry["real"]
            for entry in self.entries.values()
            if entry.get("reversible") and entry.get("real") is not None
        }

    def stats(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for entry in self.entries.values():
            category = entry.get("category", "unknown")
            counts[category] = counts.get(category, 0) + 1
        return counts


def check_vault_permissions(path: Path) -> list[str]:
    """Return warnings if a vault file is readable by group or others (POSIX)."""
    warnings: list[str] = []
    if os.name != "posix":
        return warnings
    try:
        mode = stat.S_IMODE(Path(path).stat().st_mode)
    except OSError as exc:
        return [f"Cannot stat vault {path}: {exc}"]
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        warnings.append(
            f"Vault {path} has overly permissive mode {oct(mode)}; expected 0o600"
        )
    return warnings
