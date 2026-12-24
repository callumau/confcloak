"""Configuration and security profiles for confcloak."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Literal

_BOOL_FIELDS = frozenset(
    {
        "preserve_well_known_services",
        "redact_custom_ports",
        "redact_comments",
        "redact_banners",
        "redact_asns",
        "redact_vlans",
        "redact_vlan_ids",
        "redact_interface_names",
        "strict_audit",
        "fail_on_unknown_strings",
        "store_secrets_in_vault",
    }
)
_LIST_FIELDS = frozenset(
    {
        "allowlist_words",
        "force_redact_patterns",
        "synthetic_private_pools",
        "synthetic_public_pools",
        "synthetic_ipv6_private_pools",
        "synthetic_ipv6_public_pools",
    }
)
_CUSTOM_LIST_FIELDS = (
    "allowlist_words",
    "force_redact_patterns",
    "synthetic_private_pools",
    "synthetic_public_pools",
    "synthetic_ipv6_private_pools",
    "synthetic_ipv6_public_pools",
)


@dataclass
class CloakConfig:
    """User-configurable redaction settings."""

    profile: str = "balanced"
    ip_mode: Literal["topology", "opaque"] = "topology"
    preserve_well_known_services: bool = True
    redact_custom_ports: bool = False
    redact_comments: bool = True
    redact_banners: bool = True
    redact_asns: bool = True
    redact_vlans: bool = True
    redact_vlan_ids: bool = False
    redact_interface_names: bool = False
    strict_audit: bool = True
    fail_on_unknown_strings: bool = True
    store_secrets_in_vault: bool = False
    allowlist_words: list[str] = field(default_factory=list)
    force_redact_patterns: list[str] = field(default_factory=list)
    synthetic_private_pools: list[str] = field(
        default_factory=lambda: ["100.64.0.0/10", "240.0.0.0/5"]
    )
    synthetic_public_pools: list[str] = field(
        default_factory=lambda: ["198.18.0.0/15", "248.0.0.0/6", "252.0.0.0/7"]
    )
    synthetic_ipv6_private_pools: list[str] = field(
        default_factory=lambda: ["fd00::/8"]
    )
    synthetic_ipv6_public_pools: list[str] = field(
        default_factory=lambda: ["2001:db8::/32", "3fff::/20"]
    )

    def __post_init__(self) -> None:
        self._validate_force_patterns()
        self._validate_pools()

    def _validate_force_patterns(self) -> None:
        for pattern in self.force_redact_patterns:
            if not isinstance(pattern, str):
                raise ValueError("force_redact_patterns entries must be strings")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"Invalid regex in force_redact_patterns: {pattern!r}: {exc}"
                ) from exc

    def _validate_pools(self) -> None:
        pool_specs = (
            ("synthetic_private_pools", ipaddress.IPv4Network),
            ("synthetic_public_pools", ipaddress.IPv4Network),
            ("synthetic_ipv6_private_pools", ipaddress.IPv6Network),
            ("synthetic_ipv6_public_pools", ipaddress.IPv6Network),
        )
        for field_name, network_cls in pool_specs:
            pools = getattr(self, field_name)
            if not isinstance(pools, list) or not pools:
                raise ValueError(f"{field_name} must be a non-empty list of CIDRs")
            for cidr in pools:
                if not isinstance(cidr, str):
                    raise ValueError(f"{field_name} entries must be CIDR strings")
                try:
                    network_cls(cidr)
                except ValueError as exc:
                    expected = "IPv4" if network_cls is ipaddress.IPv4Network else "IPv6"
                    raise ValueError(
                        f"Invalid {expected} CIDR in {field_name}: {cidr!r}: {exc}"
                    ) from exc

    @classmethod
    def from_profile(cls, name: str) -> CloakConfig:
        if name not in PROFILES:
            raise ValueError(f"Unknown profile: {name!r}. Valid profiles: {sorted(PROFILES)}")
        return cls(profile=name, **PROFILES[name])

    @classmethod
    def _validate_data(cls, data: dict[str, object]) -> None:
        valid_fields = {f.name for f in fields(cls)}
        unknown = set(data) - valid_fields
        if unknown:
            raise ValueError(f"Unknown config keys: {sorted(unknown)}")
        for key, value in data.items():
            if key in _BOOL_FIELDS:
                if not isinstance(value, bool):
                    raise ValueError(f"{key} must be a boolean")
            elif key in _LIST_FIELDS:
                if not isinstance(value, list) or not all(
                    isinstance(item, str) for item in value
                ):
                    raise ValueError(f"{key} must be a list of strings")
            elif key in {"profile", "ip_mode"}:
                if not isinstance(value, str):
                    raise ValueError(f"{key} must be a string")
                if key == "ip_mode" and value not in {"topology", "opaque"}:
                    raise ValueError("ip_mode must be 'topology' or 'opaque'")

    @classmethod
    def _read_json_object(cls, path: Path) -> dict[str, object]:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Config JSON must be an object")
        cls._validate_data(data)
        return data

    @classmethod
    def from_json_file(cls, path: Path) -> CloakConfig:
        data = cls._read_json_object(path)
        profile = data.get("profile", "balanced")
        assert isinstance(profile, str)
        config = cls.from_profile(profile)
        for key, value in data.items():
            if key == "profile":
                continue
            setattr(config, key, value)
        config.profile = profile
        config._validate_force_patterns()
        config._validate_pools()
        return config

    @classmethod
    def load(
        cls,
        config_path: Path | None = None,
        profile_override: str | None = None,
        overrides: dict | None = None,
    ) -> CloakConfig:
        file_data: dict[str, object] | None = None
        if config_path is not None:
            file_data = cls._read_json_object(config_path)

        if profile_override is not None:
            config = cls.from_profile(profile_override)
            if file_data is not None:
                # An explicit profile choice owns all security fields; only custom
                # non-profile lists carry over from the JSON file.
                for key in _CUSTOM_LIST_FIELDS:
                    if key in file_data:
                        setattr(config, key, file_data[key])
        elif file_data is not None:
            config = cls.from_json_file(config_path)  # type: ignore[arg-type]
        else:
            config = cls.from_profile("balanced")

        if overrides:
            cls._validate_data(overrides)
            for key, value in overrides.items():
                setattr(config, key, value)

        config._validate_force_patterns()
        config._validate_pools()
        return config

    def to_dict(self) -> dict:
        result = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if isinstance(value, list):
                value = list(value)
            result[f.name] = value
        return result

    def to_json_file(self, path: Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")


PROFILES: dict[str, dict] = {
    "max-sec": {
        "ip_mode": "topology",
        "preserve_well_known_services": False,
        "redact_custom_ports": True,
        "redact_comments": True,
        "redact_banners": True,
        "redact_asns": True,
        "redact_vlans": True,
        "redact_vlan_ids": True,
        "redact_interface_names": True,
        "strict_audit": True,
        "fail_on_unknown_strings": True,
        "store_secrets_in_vault": False,
    },
    "balanced": {
        "ip_mode": "topology",
        "preserve_well_known_services": True,
        "redact_custom_ports": False,
        "redact_comments": True,
        "redact_banners": True,
        "redact_asns": True,
        "redact_vlans": True,
        "redact_vlan_ids": False,
        "redact_interface_names": False,
        "strict_audit": True,
        "fail_on_unknown_strings": True,
        "store_secrets_in_vault": False,
    },
    "standard": {
        "ip_mode": "topology",
        "preserve_well_known_services": True,
        "redact_custom_ports": False,
        "redact_comments": True,
        "redact_banners": True,
        "redact_asns": True,
        "redact_vlans": True,
        "redact_vlan_ids": False,
        "redact_interface_names": False,
        "strict_audit": True,
        "fail_on_unknown_strings": False,
        "store_secrets_in_vault": False,
    },
}
