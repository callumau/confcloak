"""Topology-preserving and opaque IP/CIDR mapping for confcloak."""

from __future__ import annotations

import ipaddress
import random
import re
from typing import Literal

from confcloak.crypto import salted_digest
from confcloak.vault import Vault

_CGNAT_V4 = ipaddress.IPv4Network("100.64.0.0/10")
_V4_POOL_PRIVATE = ipaddress.IPv4Network("100.64.0.0/10")
_V4_POOL_PUBLIC = ipaddress.IPv4Network("198.18.0.0/15")
_V6_POOL_PRIVATE = ipaddress.IPv6Network("fd00::/8")
_V6_POOL_PUBLIC = ipaddress.IPv6Network("2001:db8::/32")

_V4_PRIVATE_POOLS = ("100.64.0.0/10", "240.0.0.0/5")
_V4_PUBLIC_POOLS = ("198.18.0.0/15", "248.0.0.0/6", "252.0.0.0/7")
_V6_PRIVATE_POOLS = ("fd00::/8",)
_V6_PUBLIC_POOLS = ("2001:db8::/32", "3fff::/20")

_SPECIAL_V4_NETWORKS = (
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("224.0.0.0/24"),
)
_SYNTHETIC_V4_NETWORKS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("240.0.0.0/5"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("248.0.0.0/6"),
    ipaddress.IPv4Network("252.0.0.0/7"),
)
_SPECIAL_V6_NETWORKS = (
    ipaddress.IPv6Network("ff02::/16"),
)
_SYNTHETIC_V6_NETWORKS = (
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("3fff::/20"),
    ipaddress.IPv6Network("fd00::/8"),
)

_V6_ADDR_PATTERN = (
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)"
)

_V4_CIDR_RE = re.compile(
    r"(?<![A-Za-z0-9.])(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})(?!\d)"
)
_V4_BARE_RE = re.compile(
    r"(?<![A-Za-z0-9.])(\d{1,3}(?:\.\d{1,3}){3})"
    r"(?![A-Za-z0-9]|\.\d|/\d)"
)
_V4_MASK_PAIR_RE = re.compile(
    r"(?<![A-Za-z0-9.])(\d{1,3}(?:\.\d{1,3}){3})[ \t]+"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?![A-Za-z0-9.])"
)
_V4_SLASH_MASK_RE = re.compile(
    r"(?<![A-Za-z0-9.])(\d{1,3}(?:\.\d{1,3}){3})/"
    r"(\d{1,3}(?:\.\d{1,3}){3})(?![A-Za-z0-9.])"
)
_V6_CIDR_RE = re.compile(
    rf"(?<![0-9A-Fa-f:])({_V6_ADDR_PATTERN})/(\d{{1,3}})(?!\d)"
)
_V6_BARE_RE = re.compile(
    rf"(?<![0-9A-Fa-f:])({_V6_ADDR_PATTERN})(?![0-9A-Fa-f:]|/)"
)


def is_subnet_mask(ip_str: str) -> bool:
    """Return True if ip_str is a valid contiguous IPv4 subnet mask."""
    try:
        value = int(ipaddress.IPv4Address(ip_str))
    except ValueError:
        return False
    inverted = (~value) & 0xFFFFFFFF
    return inverted == 0 or (inverted & (inverted + 1)) == 0


def is_wildcard_mask(ip_str: str) -> bool:
    """Return True if ip_str is a valid non-zero contiguous IPv4 wildcard mask."""
    try:
        value = int(ipaddress.IPv4Address(ip_str))
    except ValueError:
        return False
    if value in (0, 0xFFFFFFFF):
        return False
    # Wildcard masks are contiguous 0s followed by contiguous 1s.
    return is_subnet_mask(str(ipaddress.IPv4Address((~value) & 0xFFFFFFFF)))


def is_special_ipv4(ip: ipaddress.IPv4Address) -> bool:
    if ip in (
        ipaddress.IPv4Address("0.0.0.0"),
        ipaddress.IPv4Address("255.255.255.255"),
    ):
        return True
    return any(ip in net for net in _SPECIAL_V4_NETWORKS)


def is_special_ipv6(ip: ipaddress.IPv6Address) -> bool:
    if ip in (
        ipaddress.IPv6Address("::"),
        ipaddress.IPv6Address("::1"),
    ):
        return True
    return any(ip in net for net in _SPECIAL_V6_NETWORKS)


def is_synthetic_ipv4(ip: ipaddress.IPv4Address) -> bool:
    return any(ip in net for net in _SYNTHETIC_V4_NETWORKS)


def is_synthetic_ipv6(ip: ipaddress.IPv6Address) -> bool:
    return any(ip in net for net in _SYNTHETIC_V6_NETWORKS)


def _is_private_v4(ip: ipaddress.IPv4Address) -> bool:
    return ip.is_private or ip in _CGNAT_V4


def _is_private_v6(ip: ipaddress.IPv6Address) -> bool:
    return ip in ipaddress.IPv6Network("fc00::/7") or ip.is_private


def _mask_to_prefix(mask_str: str) -> int | None:
    if is_subnet_mask(mask_str):
        return bin(int(ipaddress.IPv4Address(mask_str))).count("1")
    if is_wildcard_mask(mask_str):
        return 32 - bin(int(ipaddress.IPv4Address(mask_str))).count("1")
    return None


def _normalize_pools(
    raw_pools: list[str] | tuple[str, ...],
    network_cls: type[ipaddress.IPv4Network] | type[ipaddress.IPv6Network],
    label: str,
) -> list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network]:
    if not isinstance(raw_pools, (list, tuple)) or not raw_pools:
        raise ValueError(f"{label} must be a non-empty list of CIDRs")
    networks = []
    for raw in raw_pools:
        if not isinstance(raw, str):
            raise ValueError(f"{label} entries must be CIDR strings")
        try:
            networks.append(network_cls(raw))
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR in {label}: {raw!r}: {exc}") from exc
    return networks


class IPMapper:
    """Map IPv4/IPv6 addresses and networks preserving topology or using opaque IDs."""

    def __init__(
        self,
        vault: Vault,
        mode: Literal["topology", "opaque"] = "topology",
        private_pools: list[str] | None = None,
        public_pools: list[str] | None = None,
        ipv6_private_pools: list[str] | None = None,
        ipv6_public_pools: list[str] | None = None,
    ) -> None:
        self.vault = vault
        self.mode = mode
        state = vault.ip_state
        self.reverse_ips: dict[str, str] = state.setdefault("reverse_ips", {})
        self.reverse_cidrs: dict[str, str] = state.setdefault("reverse_cidrs", {})
        self.ipv4_networks: list[dict[str, str]] = state.setdefault("ipv4_networks", [])
        self.ipv6_networks: list[dict[str, str]] = state.setdefault("ipv6_networks", [])
        persisted_pools = state.get("pools")
        if not isinstance(persisted_pools, dict):
            persisted_pools = {}
        self.private_pools = _normalize_pools(
            private_pools
            if private_pools is not None
            else persisted_pools.get("private_pools", _V4_PRIVATE_POOLS),
            ipaddress.IPv4Network,
            "private_pools",
        )
        self.public_pools = _normalize_pools(
            public_pools
            if public_pools is not None
            else persisted_pools.get("public_pools", _V4_PUBLIC_POOLS),
            ipaddress.IPv4Network,
            "public_pools",
        )
        self.ipv6_private_pools = _normalize_pools(
            ipv6_private_pools
            if ipv6_private_pools is not None
            else persisted_pools.get("ipv6_private_pools", _V6_PRIVATE_POOLS),
            ipaddress.IPv6Network,
            "ipv6_private_pools",
        )
        self.ipv6_public_pools = _normalize_pools(
            ipv6_public_pools
            if ipv6_public_pools is not None
            else persisted_pools.get("ipv6_public_pools", _V6_PUBLIC_POOLS),
            ipaddress.IPv6Network,
            "ipv6_public_pools",
        )
        seed = int(salted_digest(vault.vault_secret, "IP_RNG", "v1"), 16)
        self.rng = random.Random(seed)

        self._collected_v4: dict[str, ipaddress.IPv4Network] = {}
        self._collected_v6: dict[str, ipaddress.IPv6Network] = {}
        self._collected_bare_v4: set[ipaddress.IPv4Address] = set()
        self._collected_bare_v6: set[ipaddress.IPv6Address] = set()

    def save_to_vault(self) -> None:
        self.vault.ip_state["reverse_ips"] = self.reverse_ips
        self.vault.ip_state["reverse_cidrs"] = self.reverse_cidrs
        self.vault.ip_state["ipv4_networks"] = self.ipv4_networks
        self.vault.ip_state["ipv6_networks"] = self.ipv6_networks
        self.vault.ip_state["pools"] = {
            "private_pools": [net.with_prefixlen for net in self.private_pools],
            "public_pools": [net.with_prefixlen for net in self.public_pools],
            "ipv6_private_pools": [
                net.with_prefixlen for net in self.ipv6_private_pools
            ],
            "ipv6_public_pools": [
                net.with_prefixlen for net in self.ipv6_public_pools
            ],
        }

    # ------------------------------------------------------------------
    # Collection / finalization
    # ------------------------------------------------------------------
    def collect_from_text(self, text: str) -> None:
        for match in _V4_CIDR_RE.finditer(text):
            try:
                network = ipaddress.IPv4Network(match.group(0), strict=False)
            except ValueError:
                continue
            if is_special_ipv4(network.network_address):
                continue
            self._collected_v4[network.with_prefixlen] = network

        for match in _V4_MASK_PAIR_RE.finditer(text):
            ip_str, mask_str = match.group(1), match.group(2)
            prefix = _mask_to_prefix(mask_str)
            if prefix is None:
                continue
            try:
                ip = ipaddress.IPv4Address(ip_str)
            except ValueError:
                continue
            if is_special_ipv4(ip):
                continue
            network = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
            if network.prefixlen == 0 or is_special_ipv4(network.network_address):
                continue
            self._collected_v4[network.with_prefixlen] = network

        for match in _V4_SLASH_MASK_RE.finditer(text):
            ip_str, mask_str = match.group(1), match.group(2)
            prefix = _mask_to_prefix(mask_str)
            if prefix is None:
                continue
            try:
                ip = ipaddress.IPv4Address(ip_str)
            except ValueError:
                continue
            if is_special_ipv4(ip):
                continue
            network = ipaddress.IPv4Network(f"{ip_str}/{prefix}", strict=False)
            if network.prefixlen == 0 or is_special_ipv4(network.network_address):
                continue
            self._collected_v4[network.with_prefixlen] = network

        for match in _V4_BARE_RE.finditer(text):
            ip_str = match.group(1)
            if is_subnet_mask(ip_str) or is_wildcard_mask(ip_str):
                continue
            if ip_str.startswith("1.3.6.1"):
                continue
            try:
                ip = ipaddress.IPv4Address(ip_str)
            except ValueError:
                continue
            if is_special_ipv4(ip):
                continue
            self._collected_bare_v4.add(ip)

        for match in _V6_CIDR_RE.finditer(text):
            try:
                network = ipaddress.IPv6Network(match.group(0), strict=False)
            except ValueError:
                continue
            if is_special_ipv6(network.network_address):
                continue
            self._collected_v6[network.with_prefixlen] = network

        for match in _V6_BARE_RE.finditer(text):
            ip_str = match.group(1)
            try:
                ip = ipaddress.IPv6Address(ip_str)
            except ValueError:
                continue
            if is_special_ipv6(ip):
                continue
            self._collected_bare_v6.add(ip)

    def finalize_allocations(self) -> None:
        if self.mode == "opaque":
            self.save_to_vault()
            return

        collected_v4 = sorted(
            self._collected_v4.values(), key=lambda n: (n.prefixlen, int(n.network_address))
        )
        for network in collected_v4:
            self._ensure_v4_network(network)

        for ip in sorted(self._collected_bare_v4, key=int):
            if any(ip in net for net in collected_v4):
                continue
            parent = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            self._ensure_v4_network(parent)

        collected_v6 = sorted(
            self._collected_v6.values(),
            key=lambda n: (n.prefixlen, int(n.network_address)),
        )
        for network in collected_v6:
            self._ensure_v6_network(network)

        for ip in sorted(self._collected_bare_v6, key=int):
            if any(ip in net for net in collected_v6):
                continue
            parent = ipaddress.IPv6Network(f"{ip}/64", strict=False)
            self._ensure_v6_network(parent)

        self.save_to_vault()

    # ------------------------------------------------------------------
    # Topology allocation internals
    # ------------------------------------------------------------------
    @staticmethod
    def _v4_entry_networks(
        entry: dict[str, str],
    ) -> tuple[ipaddress.IPv4Network, ipaddress.IPv4Network]:
        return (
            ipaddress.IPv4Network(entry["real"]),
            ipaddress.IPv4Network(entry["syn"]),
        )

    @staticmethod
    def _v6_entry_networks(
        entry: dict[str, str],
    ) -> tuple[ipaddress.IPv6Network, ipaddress.IPv6Network]:
        return (
            ipaddress.IPv6Network(entry["real"]),
            ipaddress.IPv6Network(entry["syn"]),
        )

    def _v4_syn_networks(self) -> list[ipaddress.IPv4Network]:
        return [ipaddress.IPv4Network(e["syn"]) for e in self.ipv4_networks]

    def _v4_real_networks(self) -> list[ipaddress.IPv4Network]:
        networks: dict[str, ipaddress.IPv4Network] = {
            net.with_prefixlen: net for net in self._collected_v4.values()
        }
        for entry in self.ipv4_networks:
            real = ipaddress.IPv4Network(entry["real"])
            networks[real.with_prefixlen] = real
        for ip in self._collected_bare_v4:
            parent = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            networks[parent.with_prefixlen] = parent
        return list(networks.values())

    def _v6_syn_networks(self) -> list[ipaddress.IPv6Network]:
        return [ipaddress.IPv6Network(e["syn"]) for e in self.ipv6_networks]

    def _v6_real_networks(self) -> list[ipaddress.IPv6Network]:
        networks: dict[str, ipaddress.IPv6Network] = {
            net.with_prefixlen: net for net in self._collected_v6.values()
        }
        for entry in self.ipv6_networks:
            real = ipaddress.IPv6Network(entry["real"])
            networks[real.with_prefixlen] = real
        for ip in self._collected_bare_v6:
            parent = ipaddress.IPv6Network(f"{ip}/64", strict=False)
            networks[parent.with_prefixlen] = parent
        return list(networks.values())

    def _allocate_v4_block(
        self,
        container: ipaddress.IPv4Network,
        prefixlen: int,
        *,
        extra_real: ipaddress.IPv4Network | None = None,
    ) -> ipaddress.IPv4Network:
        if prefixlen < container.prefixlen or prefixlen > 32:
            raise ValueError("Invalid prefix length for allocation")
        existing = self._v4_syn_networks()
        real_networks = self._v4_real_networks()
        if extra_real is not None:
            real_networks.append(extra_real)
        count = 1 << (prefixlen - container.prefixlen)
        block_size = 1 << (32 - prefixlen)
        base = int(container.network_address)

        def candidate_for(index: int) -> ipaddress.IPv4Network:
            return ipaddress.IPv4Network((base + index * block_size, prefixlen))

        def conflicts(candidate: ipaddress.IPv4Network) -> bool:
            if any(candidate.overlaps(real) for real in real_networks):
                return True
            for net in existing:
                if not candidate.overlaps(net):
                    continue
                if (
                    candidate != net
                    and candidate.subnet_of(net)
                    and container.subnet_of(net)
                ):
                    continue
                return True
            return False

        for _ in range(512):
            candidate = candidate_for(self.rng.randrange(count))
            if not conflicts(candidate):
                return candidate
        for index in range(min(count, 65536)):
            candidate = candidate_for(index)
            if not conflicts(candidate):
                return candidate
        raise RuntimeError("IPv4 synthetic address pool exhausted")

    def _allocate_v4_in_pools(
        self,
        pools: list[ipaddress.IPv4Network],
        network: ipaddress.IPv4Network,
        *,
        min_prefix: int,
    ) -> ipaddress.IPv4Network:
        for pool in pools:
            prefixlen = max(network.prefixlen, min_prefix, pool.prefixlen)
            if prefixlen > 32:
                continue
            try:
                return self._allocate_v4_block(pool, prefixlen, extra_real=network)
            except RuntimeError:
                continue
        raise RuntimeError("IPv4 synthetic address pools exhausted")

    def _allocate_v6_block(
        self,
        container: ipaddress.IPv6Network,
        prefixlen: int,
        *,
        extra_real: ipaddress.IPv6Network | None = None,
    ) -> ipaddress.IPv6Network:
        if prefixlen < container.prefixlen or prefixlen > 128:
            raise ValueError("Invalid prefix length for allocation")
        existing = self._v6_syn_networks()
        real_networks = self._v6_real_networks()
        if extra_real is not None:
            real_networks.append(extra_real)
        count = 1 << (prefixlen - container.prefixlen)
        block_size = 1 << (128 - prefixlen)
        base = int(container.network_address)

        def candidate_for(index: int) -> ipaddress.IPv6Network:
            return ipaddress.IPv6Network((base + index * block_size, prefixlen))

        def conflicts(candidate: ipaddress.IPv6Network) -> bool:
            if any(candidate.overlaps(real) for real in real_networks):
                return True
            for net in existing:
                if not candidate.overlaps(net):
                    continue
                if (
                    candidate != net
                    and candidate.subnet_of(net)
                    and container.subnet_of(net)
                ):
                    continue
                return True
            return False

        for _ in range(512):
            candidate = candidate_for(self.rng.randrange(count))
            if not conflicts(candidate):
                return candidate
        for index in range(min(count, 65536)):
            candidate = candidate_for(index)
            if not conflicts(candidate):
                return candidate
        raise RuntimeError("IPv6 synthetic address pool exhausted")

    def _allocate_v6_in_pools(
        self,
        pools: list[ipaddress.IPv6Network],
        network: ipaddress.IPv6Network,
        *,
        min_prefix: int,
    ) -> ipaddress.IPv6Network:
        for pool in pools:
            prefixlen = max(network.prefixlen, min_prefix, pool.prefixlen)
            if prefixlen > 128:
                continue
            try:
                return self._allocate_v6_block(pool, prefixlen, extra_real=network)
            except RuntimeError:
                continue
        raise RuntimeError("IPv6 synthetic address pools exhausted")

    def _find_v4_parent(
        self, network: ipaddress.IPv4Network
    ) -> tuple[ipaddress.IPv4Network, ipaddress.IPv4Network] | None:
        best: tuple[ipaddress.IPv4Network, ipaddress.IPv4Network] | None = None
        for entry in self.ipv4_networks:
            real, syn = self._v4_entry_networks(entry)
            if real.prefixlen >= network.prefixlen:
                continue
            if network.subnet_of(real):
                if best is None or real.prefixlen > best[0].prefixlen:
                    best = (real, syn)
        return best

    def _find_v6_parent(
        self, network: ipaddress.IPv6Network
    ) -> tuple[ipaddress.IPv6Network, ipaddress.IPv6Network] | None:
        best: tuple[ipaddress.IPv6Network, ipaddress.IPv6Network] | None = None
        for entry in self.ipv6_networks:
            real, syn = self._v6_entry_networks(entry)
            if real.prefixlen >= network.prefixlen:
                continue
            if network.subnet_of(real):
                if best is None or real.prefixlen > best[0].prefixlen:
                    best = (real, syn)
        return best

    def _ensure_v4_network(
        self, network: ipaddress.IPv4Network
    ) -> ipaddress.IPv4Network:
        network = ipaddress.IPv4Network(network.with_prefixlen)
        for entry in self.ipv4_networks:
            if entry["real"] == network.with_prefixlen:
                return ipaddress.IPv4Network(entry["syn"])

        parent = self._find_v4_parent(network)
        syn_network: ipaddress.IPv4Network | None = None
        if parent is not None:
            real_parent, syn_parent = parent
            if real_parent.prefixlen == syn_parent.prefixlen:
                offset = int(network.network_address) - int(real_parent.network_address)
                syn_network = ipaddress.IPv4Network(
                    (int(syn_parent.network_address) + offset, network.prefixlen)
                )
                if not syn_network.subnet_of(syn_parent):
                    syn_network = None
            if syn_network is None and network.prefixlen >= syn_parent.prefixlen:
                syn_network = self._allocate_v4_block(
                    syn_parent, network.prefixlen, extra_real=network
                )

        if syn_network is None:
            private = _is_private_v4(network.network_address)
            pools = self.private_pools if private else self.public_pools
            min_prefix = 12 if private else 17
            syn_network = self._allocate_v4_in_pools(
                pools, network, min_prefix=min_prefix
            )

        self.ipv4_networks.append(
            {"real": network.with_prefixlen, "syn": syn_network.with_prefixlen}
        )
        self.reverse_cidrs[syn_network.with_prefixlen] = network.with_prefixlen
        return syn_network

    def _ensure_v6_network(
        self, network: ipaddress.IPv6Network
    ) -> ipaddress.IPv6Network:
        network = ipaddress.IPv6Network(network.with_prefixlen)
        for entry in self.ipv6_networks:
            if entry["real"] == network.with_prefixlen:
                return ipaddress.IPv6Network(entry["syn"])

        parent = self._find_v6_parent(network)
        syn_network: ipaddress.IPv6Network | None = None
        if parent is not None:
            real_parent, syn_parent = parent
            if real_parent.prefixlen == syn_parent.prefixlen:
                offset = int(network.network_address) - int(real_parent.network_address)
                syn_network = ipaddress.IPv6Network(
                    (int(syn_parent.network_address) + offset, network.prefixlen)
                )
                if not syn_network.subnet_of(syn_parent):
                    syn_network = None
            if syn_network is None and network.prefixlen >= syn_parent.prefixlen:
                syn_network = self._allocate_v6_block(
                    syn_parent, network.prefixlen, extra_real=network
                )

        if syn_network is None:
            private = _is_private_v6(network.network_address)
            pools = (
                self.ipv6_private_pools if private else self.ipv6_public_pools
            )
            syn_network = self._allocate_v6_in_pools(
                pools, network, min_prefix=48
            )

        self.ipv6_networks.append(
            {"real": network.with_prefixlen, "syn": syn_network.with_prefixlen}
        )
        self.reverse_cidrs[syn_network.with_prefixlen] = network.with_prefixlen
        return syn_network

    def _find_v4_mapping(
        self, ip: ipaddress.IPv4Address
    ) -> tuple[ipaddress.IPv4Network, ipaddress.IPv4Network] | None:
        best: tuple[ipaddress.IPv4Network, ipaddress.IPv4Network] | None = None
        for entry in self.ipv4_networks:
            real, syn = self._v4_entry_networks(entry)
            if ip in real:
                if best is None or real.prefixlen > best[0].prefixlen:
                    best = (real, syn)
        return best

    def _find_v6_mapping(
        self, ip: ipaddress.IPv6Address
    ) -> tuple[ipaddress.IPv6Network, ipaddress.IPv6Network] | None:
        best: tuple[ipaddress.IPv6Network, ipaddress.IPv6Network] | None = None
        for entry in self.ipv6_networks:
            real, syn = self._v6_entry_networks(entry)
            if ip in real:
                if best is None or real.prefixlen > best[0].prefixlen:
                    best = (real, syn)
        return best

    # ------------------------------------------------------------------
    # Public mapping API
    # ------------------------------------------------------------------
    def map_ipv4(self, ip_str: str, *, allow_mask: bool = True) -> str:
        if allow_mask and (is_subnet_mask(ip_str) or is_wildcard_mask(ip_str)):
            return ip_str
        try:
            ip = ipaddress.IPv4Address(ip_str)
        except ValueError:
            return ip_str
        if is_special_ipv4(ip):
            return ip_str

        if self.mode == "opaque":
            result = self.vault.get_or_create("IP", ip_str)
            self.save_to_vault()
            return result

        mapping = self._find_v4_mapping(ip)
        syn_ip: ipaddress.IPv4Address
        if mapping is None:
            net24 = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            syn_net = self._ensure_v4_network(net24)
            offset = int(ip) - int(net24.network_address)
            syn_ip = ipaddress.IPv4Address(int(syn_net.network_address) + offset)
        else:
            real_net, syn_net = mapping
            offset = int(ip) - int(real_net.network_address)
            if offset < syn_net.num_addresses:
                syn_ip = ipaddress.IPv4Address(int(syn_net.network_address) + offset)
            else:
                net24 = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                syn_net = self._ensure_v4_network(net24)
                offset = int(ip) - int(net24.network_address)
                syn_ip = ipaddress.IPv4Address(int(syn_net.network_address) + offset)

        result = str(syn_ip)
        self.reverse_ips[result] = ip_str
        self.save_to_vault()
        return result

    def map_ipv4_cidr(self, cidr_str: str) -> str:
        try:
            interface = ipaddress.IPv4Interface(cidr_str)
        except ValueError:
            return self.map_ipv4(cidr_str)

        if interface.network.prefixlen == 0 and interface.ip == ipaddress.IPv4Address(
            "0.0.0.0"
        ):
            return cidr_str
        if is_special_ipv4(interface.ip):
            return cidr_str

        if self.mode == "opaque":
            result = self.vault.get_or_create("NET", cidr_str)
            self.save_to_vault()
            return result

        network = interface.network
        syn_net = self._ensure_v4_network(network)
        offset = int(interface.ip) - int(network.network_address)
        prefix = syn_net.prefixlen
        if offset >= syn_net.num_addresses:
            net24 = ipaddress.IPv4Network(f"{interface.ip}/24", strict=False)
            child_syn = self._ensure_v4_network(net24)
            child_offset = int(interface.ip) - int(net24.network_address)
            syn_ip = ipaddress.IPv4Address(
                int(child_syn.network_address) + child_offset
            )
            if child_syn.subnet_of(syn_net):
                prefix = syn_net.prefixlen
            else:
                prefix = child_syn.prefixlen
        else:
            syn_ip = ipaddress.IPv4Address(int(syn_net.network_address) + offset)
        result = f"{syn_ip}/{prefix}"
        self.reverse_cidrs[result] = cidr_str
        self.reverse_ips[str(syn_ip)] = str(interface.ip)
        self.save_to_vault()
        return result

    def map_ipv6(self, ip_str: str) -> str:
        try:
            ip = ipaddress.IPv6Address(ip_str)
        except ValueError:
            return ip_str
        if is_special_ipv6(ip):
            return ip_str

        if self.mode == "opaque":
            result = self.vault.get_or_create("IP", ip_str)
            self.save_to_vault()
            return result

        mapping = self._find_v6_mapping(ip)
        if mapping is None:
            net64 = ipaddress.IPv6Network(f"{ip}/64", strict=False)
            syn_net = self._ensure_v6_network(net64)
            offset = int(ip) - int(net64.network_address)
            syn_ip = ipaddress.IPv6Address(int(syn_net.network_address) + offset)
        else:
            real_net, syn_net = mapping
            offset = int(ip) - int(real_net.network_address)
            if offset < syn_net.num_addresses:
                syn_ip = ipaddress.IPv6Address(int(syn_net.network_address) + offset)
            else:
                net64 = ipaddress.IPv6Network(f"{ip}/64", strict=False)
                syn_net = self._ensure_v6_network(net64)
                offset = int(ip) - int(net64.network_address)
                syn_ip = ipaddress.IPv6Address(int(syn_net.network_address) + offset)

        result = str(syn_ip)
        self.reverse_ips[result] = ip_str
        self.save_to_vault()
        return result

    def map_ipv6_cidr(self, cidr_str: str) -> str:
        try:
            interface = ipaddress.IPv6Interface(cidr_str)
        except ValueError:
            return self.map_ipv6(cidr_str)
        if is_special_ipv6(interface.ip):
            return cidr_str

        if self.mode == "opaque":
            result = self.vault.get_or_create("NET", cidr_str)
            self.save_to_vault()
            return result

        network = interface.network
        syn_net = self._ensure_v6_network(network)
        offset = int(interface.ip) - int(network.network_address)
        prefix = syn_net.prefixlen
        if offset >= syn_net.num_addresses:
            net64 = ipaddress.IPv6Network(f"{interface.ip}/64", strict=False)
            child_syn = self._ensure_v6_network(net64)
            child_offset = int(interface.ip) - int(net64.network_address)
            syn_ip = ipaddress.IPv6Address(
                int(child_syn.network_address) + child_offset
            )
            if child_syn.subnet_of(syn_net):
                prefix = syn_net.prefixlen
            else:
                prefix = child_syn.prefixlen
        else:
            syn_ip = ipaddress.IPv6Address(int(syn_net.network_address) + offset)
        result = f"{syn_ip}/{prefix}"
        self.reverse_cidrs[result] = cidr_str
        self.reverse_ips[str(syn_ip)] = str(interface.ip)
        self.save_to_vault()
        return result

    # ------------------------------------------------------------------
    # Text scrubbing
    # ------------------------------------------------------------------
    def scrub_ips_in_text(self, text: str) -> str:
        def replace_v4_cidr(match: re.Match[str]) -> str:
            original = match.group(0)
            try:
                interface = ipaddress.IPv4Interface(original)
            except ValueError:
                return original
            if is_special_ipv4(interface.ip):
                return original
            return self.map_ipv4_cidr(original)

        def replace_v4_bare(match: re.Match[str]) -> str:
            original = match.group(1)
            if is_subnet_mask(original) or is_wildcard_mask(original):
                return match.group(0)
            try:
                ip = ipaddress.IPv4Address(original)
            except ValueError:
                return match.group(0)
            if is_special_ipv4(ip):
                return match.group(0)
            return self.map_ipv4(original)

        def replace_v6_cidr(match: re.Match[str]) -> str:
            original = match.group(0)
            try:
                interface = ipaddress.IPv6Interface(original)
            except ValueError:
                return original
            if is_special_ipv6(interface.ip):
                return original
            return self.map_ipv6_cidr(original)

        def replace_v6_bare(match: re.Match[str]) -> str:
            original = match.group(1)
            try:
                ip = ipaddress.IPv6Address(original)
            except ValueError:
                return match.group(0)
            if is_special_ipv6(ip):
                return match.group(0)
            return self.map_ipv6(original)

        def replace_v4_slash_mask(match: re.Match[str]) -> str:
            ip_str, mask_str = match.group(1), match.group(2)
            prefix = _mask_to_prefix(mask_str)
            if prefix is None:
                return match.group(0)
            try:
                ip = ipaddress.IPv4Address(ip_str)
            except ValueError:
                return match.group(0)
            if is_special_ipv4(ip):
                return match.group(0)
            mapped = self.map_ipv4_cidr(f"{ip_str}/{prefix}")
            if "/" not in mapped:
                return mapped
            syn_ip = mapped.rsplit("/", 1)[0]
            return f"{syn_ip}/{mask_str}"

        text = _V4_SLASH_MASK_RE.sub(replace_v4_slash_mask, text)
        text = _V4_CIDR_RE.sub(replace_v4_cidr, text)
        text = _V6_CIDR_RE.sub(replace_v6_cidr, text)
        text = _V6_BARE_RE.sub(replace_v6_bare, text)
        text = _V4_BARE_RE.sub(replace_v4_bare, text)
        return text
