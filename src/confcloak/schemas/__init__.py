"""Curated data-driven vendor parameter schema catalogue."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files

VENDOR_SCHEMAS: tuple[str, ...] = (
    "fortigate",
    "huawei",
    "cisco",
    "juniper",
    "paloalto",
    "f5",
)


@dataclass(frozen=True)
class VendorSchema:
    """Curated secret, safe-keyword, and identifier metadata for one vendor."""

    vendor: str
    secrets: frozenset[str]
    safe_non_secrets: frozenset[str]
    identifiers: dict[str, frozenset[str]]

    def identifier_category(self, key: str) -> str | None:
        lowered = key.strip().lower()
        if not lowered:
            return None
        for category, keys in self.identifiers.items():
            if lowered in keys:
                return category
        return None


def _normalize_vendor(vendor: str) -> str:
    normalized = vendor.strip().lower()
    if not normalized or any(
        not (ch.isalnum() or ch in "_-") for ch in normalized
    ):
        raise ValueError(f"Invalid vendor schema name: {vendor!r}")
    return normalized


@lru_cache(maxsize=32)
def load_vendor_schema(vendor: str) -> VendorSchema:
    """Load one curated JSON schema from the package resources."""
    normalized = _normalize_vendor(vendor)
    resource = files("confcloak.schemas").joinpath(f"{normalized}.json")
    data = json.loads(resource.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Vendor schema {normalized!r} must be a JSON object")

    raw_secrets = data.get("secrets", [])
    raw_safe = data.get("safe_non_secrets", [])
    raw_identifiers = data.get("identifiers", {})
    if not isinstance(raw_secrets, list) or not isinstance(raw_safe, list):
        raise ValueError(f"Vendor schema {normalized!r} has invalid secret lists")
    if not isinstance(raw_identifiers, dict):
        raise ValueError(f"Vendor schema {normalized!r} has invalid identifiers")

    identifiers: dict[str, frozenset[str]] = {}
    for category, values in raw_identifiers.items():
        if not isinstance(values, list):
            raise ValueError(
                f"Vendor schema {normalized!r} identifier category {category!r} "
                "must be a list"
            )
        identifiers[str(category).upper()] = frozenset(
            str(value).strip().lower() for value in values if str(value).strip()
        )

    return VendorSchema(
        vendor=normalized,
        secrets=frozenset(
            str(item).strip().lower() for item in raw_secrets if str(item).strip()
        ),
        safe_non_secrets=frozenset(
            str(item).strip().lower() for item in raw_safe if str(item).strip()
        ),
        identifiers=identifiers,
    )


@lru_cache(maxsize=1)
def all_schema_secrets() -> frozenset[str]:
    """Return the union of every curated vendor secret parameter name."""
    merged: set[str] = set()
    for vendor in VENDOR_SCHEMAS:
        merged.update(load_vendor_schema(vendor).secrets)
    return frozenset(merged)


@lru_cache(maxsize=1)
def all_schema_safe_non_secrets() -> frozenset[str]:
    """Return the union of every curated vendor safe non-secret keyword."""
    merged: set[str] = set()
    for vendor in VENDOR_SCHEMAS:
        merged.update(load_vendor_schema(vendor).safe_non_secrets)
    return frozenset(merged)


__all__ = [
    "VENDOR_SCHEMAS",
    "VendorSchema",
    "all_schema_safe_non_secrets",
    "all_schema_secrets",
    "load_vendor_schema",
]
