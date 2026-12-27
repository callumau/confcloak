"""Shared secret-field recognition and high-entropy secret detection."""

from __future__ import annotations

import math
import re

from confcloak.schemas import all_schema_safe_non_secrets, all_schema_secrets

SECRET_KEYWORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "authpasswd",
        "privpasswd",
        "psksecret",
        "secret",
        "shared-secret",
        "shared-key",
        "pre-shared-key",
        "preshared-key",
        "authentication-key",
        "message-digest-key",
        "key-string",
        "auth-key",
        "auth-pwd",
        "priv-pwd",
        "private-key",
        "passphrase",
        "wpa-passphrase",
        "wpa2-pre-shared-key",
        "cipher",
        "irreversible-cipher",
        "encrypted-password",
        "password-hash",
        "password-cipher",
        "api-key",
        "api_key",
        "apikey",
        "token",
        "access-token",
        "bearer",
        "community",
        "key",
        "secret-key",
        "tacacs-key",
        "radius-key",
        "snmp-community",
        "encryption-key",
        "md5-key",
        "sha-key",
    }
) | all_schema_secrets()

SAFE_KEY_LIKE_WORDS: frozenset[str] = frozenset(
    {
        "enc-algorithm",
        "auth-algorithm",
        "auth-method",
        "keylife",
        "keylifeseconds",
        "keylifekbs",
        "key-size",
        "key-exchange",
        "key-type",
        "key-chain",
        "public-key-only",
        "pass-through",
        "bypass",
        "passive",
        "password-policy",
        "password-complexity",
        "password-expiry",
    }
) | all_schema_safe_non_secrets()

_SECRET_NAME_RE = re.compile(
    r"(?:^|[-_])(secret|password|passwd|pwd|psk|passphrase|token|apikey|api_key"
    r"|cipher|community|shared[-_]?key|auth[-_]?key|private[-_]?key)(?:$|[-_])"
)

PLACEHOLDER_RE = re.compile(
    r"(?:REDACTED_)?(?:HOST|OBJ|POL|DESC|ZONE|VDOM|VRF|VLAN|SVC|USER|FQDN|EMAIL|MAC|ASN"
    r"|IFACE|IP|NET|SECRET|RULE|POOL|NODE|PART|BANNER|SNMP|CUSTOM|PORT)_\d{4}"
)

INTERFACE_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:"
    r"Wlan-GigabitEthernet|GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE"
    r"|FortyGigabitEthernet|HundredGigE|FastEthernet|Ethernet"
    r"|Vlan-interface|Vlanif|Serial|Loopback|Tunnel|Port-channel|Bundle-Ether"
    r"|Bridge-Aggregation|BVI|Cellular|Dialer|Management|Mgmt"
    r"|ge-|xe-|et-|ae\d|ethernet\d+/\d+|port\d+|wan\d+|dmz\d*|eth\d+"
    r"|br-[A-Za-z0-9_-]+"
    r")[A-Za-z0-9_./:-]*)",
    re.IGNORECASE,
)

NON_FQDN_EXTENSIONS: frozenset[str] = frozenset(
    {
        "cfg",
        "conf",
        "bin",
        "img",
        "iso",
        "xml",
        "json",
        "txt",
        "md",
        "pem",
        "crt",
        "cer",
        "key",
        "log",
        "tar",
        "gz",
        "zip",
        "rsc",
        "tmsh",
        "clish",
        "set",
        "ios",
        "junos",
        "py",
        "sh",
        "exe",
        "dll",
        "bak",
        "tmp",
        "csv",
        "yaml",
        "yml",
        "toml",
        "invalid",
        "example",
    }
)

FQDN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,24}\b"
)

# Vendor dotted configuration keys that are not host names.
_VENDOR_DOTTED_KEYS: frozenset[str] = frozenset(
    {
        "ip.address",
        "system.global",
        "remote.address",
        "remote.as",
        "remote.port",
        "local.address",
        "local.role",
        "source.address",
        "destination.address",
    }
)

_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,}$")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_secret_field_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in SAFE_KEY_LIKE_WORDS:
        return False
    if lowered in SECRET_KEYWORDS:
        return True
    return _SECRET_NAME_RE.search(lowered) is not None


def is_fqdn_like(candidate: str) -> bool:
    stripped = candidate.strip()
    if not stripped or PLACEHOLDER_RE.fullmatch(stripped):
        return False
    lowered = stripped.lower()
    if lowered in _VENDOR_DOTTED_KEYS:
        return False
    labels = stripped.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1].lower()
    if tld in NON_FQDN_EXTENSIONS:
        return False
    host_labels = labels[:-1]
    if not any(any(ch.isalpha() for ch in label) for label in host_labels):
        return False
    return True


def is_high_entropy_secret(token: str) -> bool:
    if not token:
        return False
    if PLACEHOLDER_RE.fullmatch(token):
        return False
    if PLACEHOLDER_RE.search(token):
        residual = PLACEHOLDER_RE.sub("", token)
        if not any(ch.isalnum() for ch in residual):
            return False
        # Evaluate the full token so a placeholder cannot mask an appended
        # or embedded secret regardless of residual length or character class.
    if token.startswith("/") or "://" in token or "::" in token:
        return False
    if len(set(token)) < 6:
        return False
    entropy = shannon_entropy(token)
    if _PURE_HEX_RE.fullmatch(token) and entropy >= 3.2:
        return True
    if len(token) >= 24 and entropy >= 4.0:
        return True
    return False
