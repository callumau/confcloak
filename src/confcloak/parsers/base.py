"""Shared sanitization context, base parser, and vendor detection."""

from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod

from confcloak.audit import SAFE_VENDOR_KEYWORDS
from confcloak.config import CloakConfig
from confcloak.ip_mapper import (
    IPMapper,
    is_special_ipv4,
    is_special_ipv6,
    is_synthetic_ipv4,
    is_synthetic_ipv6,
)
from confcloak.secrets import (
    FQDN_RE,
    INTERFACE_TOKEN_RE,
    is_fqdn_like,
    is_high_entropy_secret,
)
from confcloak.vault import Vault

WELL_KNOWN_SERVICES: frozenset[str] = frozenset(
    {
        "all",
        "any",
        "http",
        "https",
        "ssh",
        "dns",
        "ping",
        "icmp",
        "ntp",
        "snmp",
        "smtp",
        "smtps",
        "bgp",
        "ldap",
        "ldaps",
        "syslog",
        "ftp",
        "sftp",
        "telnet",
        "rdp",
        "smb",
        "nfs",
        "kerberos",
        "radius",
        "tacacs",
        "dhcp",
        "tftp",
        "traceroute",
        "esp",
        "ah",
        "ike",
        "gre",
        "ospf",
        "vrrp",
        "tcp",
        "udp",
        "ip",
        "www",
        "domain",
        "isakmp",
        "non500-isakmp",
        "echo",
        "echo-reply",
        "tcp-udp",
        "any-service",
    }
)

BUILTIN_ZONES: frozenset[str] = frozenset(
    {
        "trust",
        "untrust",
        "dmz",
        "local",
        "outside",
        "inside",
        "any",
        "wan",
        "lan",
    }
)

_SAFE_LOWER = frozenset(word.lower() for word in SAFE_VENDOR_KEYWORDS)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_MAC_RE = re.compile(
    r"(?<![\w:])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:])"
    r"|(?<![\w.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![\w.])"
)
_PEM_RE = re.compile(
    r"-----BEGIN [^\r\n-]+-----.*?-----END [^\r\n-]+-----",
    re.DOTALL,
)
_INLINE_SECRET_RE = re.compile(r"[A-Za-z0-9+/=_.\-:@]+")
_PURE_NUMBER_RE = re.compile(r"\d+(?:[-,]\d+)*")
_BGP_ASN_LINE_RE = re.compile(
    r"(?i)\b(?:route-target|route-distinguisher|vpn-target|vrf-target|extcommunity|soo|rd|bgp|evpn)\b"
)
_ASN_COLON_RE = re.compile(
    r"(?<![0-9A-Za-z_.:-])(\d{1,10}):(\d+)(?![0-9A-Za-z_.:])"
)
_URL_USERINFO_RE = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)"
    r"(?P<userinfo>[^/\s@]+)@(?P<host>[^/\s?#;]+)"
)
_AUTH_HEADER_RE = re.compile(
    r"(?P<prefix>\bAuthorization\s*:\s*(?:Basic|Bearer)\s+)(?P<token>\S+)",
    re.IGNORECASE,
)


def _is_network_or_synthetic(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    try:
        if "/" in stripped:
            net = ipaddress.ip_network(stripped, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                return is_synthetic_ipv4(net.network_address) or is_special_ipv4(
                    net.network_address
                )
            return is_synthetic_ipv6(net.network_address) or is_special_ipv6(
                net.network_address
            )
        ip = ipaddress.ip_address(stripped)
        if isinstance(ip, ipaddress.IPv4Address):
            return is_synthetic_ipv4(ip) or is_special_ipv4(ip)
        return is_synthetic_ipv6(ip) or is_special_ipv6(ip)
    except ValueError:
        return False


class SanitizeContext:
    """Shared state passed to every vendor grammar parser."""

    def __init__(
        self,
        vault: Vault,
        ip_mapper: IPMapper,
        config: CloakConfig,
        known_symbols: dict[str, str] | None = None,
        harvest_only: bool = False,
        input_literals: set[str] | None = None,
    ) -> None:
        self.vault = vault
        self.ip_mapper = ip_mapper
        self.config = config
        self.known_symbols: dict[str, str] = known_symbols if known_symbols is not None else {}
        self.harvest_only = harvest_only
        self.input_literals: set[str] = (
            set(input_literals) if input_literals is not None else set()
        )
        self._compiled_force_patterns = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in config.force_redact_patterns
        ]
        self._known_symbols_re: re.Pattern[str] | None = None
        self._known_symbols_count: int = 0

    def is_known_placeholder(self, value: str) -> bool:
        stripped = value.strip()
        return (
            stripped in self.vault.placeholder_index
            and stripped not in self.input_literals
        )

    def is_allowlisted(self, value: str) -> bool:
        lowered = value.lower()
        return any(word.lower() == lowered for word in self.config.allowlist_words)

    def _scrub_embedded_credentials(self, value: str) -> str:
        if _URL_USERINFO_RE.search(value):
            value = self._scrub_url_credentials(value)
        if _AUTH_HEADER_RE.search(value):
            value = self._scrub_auth_headers(value)
        return value

    def map_entity(
        self,
        category: str,
        value: str,
        *,
        reversible: bool = True,
        remember: bool = True,
    ) -> str:
        if self.harvest_only and not remember:
            return "__CONFCLOAK_HARVEST_MASK__"
        if self.is_known_placeholder(value):
            return value
        if not self.harvest_only:
            value = self._scrub_embedded_credentials(value)
        if self.is_allowlisted(value):
            return value
        if (
            category == "SVC"
            and self.config.preserve_well_known_services
            and value.lower() in WELL_KNOWN_SERVICES
        ):
            return value
        if (
            category == "ZONE"
            and self.config.profile != "max-sec"
            and value.lower() in BUILTIN_ZONES
        ):
            return value
        placeholder = self.vault.get_or_create(
            category,
            value,
            reversible=reversible,
            store_secret=self.config.store_secrets_in_vault,
        )
        if remember and reversible and len(value) >= 3 and not value.isdigit():
            lower_value = value.lower()
            generic_token = (
                lower_value in WELL_KNOWN_SERVICES
                or lower_value in BUILTIN_ZONES
                or lower_value in _SAFE_LOWER
            )
            if not generic_token:
                self.known_symbols[value] = placeholder
        return placeholder

    def map_secret(self, value: str) -> str:
        if self.harvest_only:
            return "__CONFCLOAK_HARVEST_MASK__"
        if self.is_known_placeholder(value):
            return value
        return self.vault.get_or_create(
            "SECRET",
            value,
            reversible=False,
            store_secret=self.config.store_secrets_in_vault,
        )

    def map_asn(self, asn: str) -> str:
        if not self.config.redact_asns:
            return asn
        return self.map_entity("ASN", asn, remember=False)

    def map_interface(self, iface: str) -> str:
        if not self.config.redact_interface_names:
            return iface
        return self.map_entity("IFACE", iface)

    def scrub_bgp_asns(self, line: str) -> str:
        if not self.config.redact_asns or not _BGP_ASN_LINE_RE.search(line):
            return line
        return _ASN_COLON_RE.sub(
            lambda m: f"{self.map_asn(m.group(1))}:{m.group(2)}", line
        )

    def scrub_interface_tokens(self, line: str) -> str:
        if not self.config.redact_interface_names:
            return line
        return INTERFACE_TOKEN_RE.sub(
            lambda m: self.map_interface(m.group(1)), line
        )

    def _scrub_url_host(self, host: str) -> str:
        if not host:
            return host
        host_core = host
        port_suffix = ""
        if host.startswith("["):
            end = host.find("]")
            if end != -1:
                host_core = host[: end + 1]
                port_suffix = host[end + 1 :]
        elif host.count(":") == 1:
            core, port = host.rsplit(":", 1)
            if port.isdigit():
                host_core = core
                port_suffix = f":{port}"
        if self.is_known_placeholder(host_core) or self.is_allowlisted(host_core):
            return host
        candidate_ip = host_core
        if candidate_ip.startswith("[") and candidate_ip.endswith("]"):
            candidate_ip = candidate_ip[1:-1]
        scrubbed_ip = self.ip_mapper.scrub_ips_in_text(candidate_ip)
        if scrubbed_ip != candidate_ip:
            return scrubbed_ip + port_suffix
        if is_fqdn_like(host_core):
            mapped = self.map_entity("FQDN", host_core, remember=False)
        else:
            mapped = self.map_entity("HOST", host_core, remember=False)
        return mapped + port_suffix

    def _scrub_url_credentials(self, line: str) -> str:
        def replace_url(match: re.Match[str]) -> str:
            scheme = match.group("scheme")
            userinfo = match.group("userinfo")
            host = match.group("host")
            return f"{scheme}{self.map_secret(userinfo)}@{self._scrub_url_host(host)}"

        return _URL_USERINFO_RE.sub(replace_url, line)

    def _scrub_auth_headers(self, line: str) -> str:
        return _AUTH_HEADER_RE.sub(
            lambda m: m.group("prefix") + self.map_secret(m.group("token")),
            line,
        )

    def scrub_pem_blocks(self, text: str) -> str:
        def replace_block(match: re.Match[str]) -> str:
            return self.map_secret(match.group(0))

        return _PEM_RE.sub(replace_block, text)

    def scrub_inline_tokens(self, line: str) -> str:
        if self.harvest_only:
            return line
        line = self.scrub_bgp_asns(line)
        line = self._scrub_url_credentials(line)
        line = self._scrub_auth_headers(line)
        line = self.scrub_interface_tokens(line)
        # 1. User supplied force-redact patterns.
        inline_token_chars = frozenset(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            "0123456789+/=_.-:@"
        )
        for compiled in self._compiled_force_patterns:
            spans: list[tuple[int, int]] = []
            last_end = 0
            for match in compiled.finditer(line):
                if match.start() < last_end:
                    continue
                start, end = match.span()
                while start > 0 and line[start - 1] in inline_token_chars:
                    start -= 1
                while end < len(line) and line[end] in inline_token_chars:
                    end += 1
                if start < last_end:
                    continue
                spans.append((start, end))
                last_end = end
            if not spans:
                continue
            pieces: list[str] = []
            cursor = 0
            for start, end in spans:
                pieces.append(line[cursor:start])
                token = line[start:end]
                if token:
                    if is_high_entropy_secret(token):
                        pieces.append(self.map_secret(token))
                    else:
                        pieces.append(
                            self.map_entity("CUSTOM", token, remember=False)
                        )
                cursor = end
            pieces.append(line[cursor:])
            line = "".join(pieces)

        # 2. Email addresses.
        line = _EMAIL_RE.sub(
            lambda m: self.map_entity("EMAIL", m.group(0), remember=False), line
        )

        # 3. MAC addresses.
        line = _MAC_RE.sub(lambda m: self.map_entity("MAC", m.group(0), remember=False), line)

        # 4. FQDNs / domains.
        def replace_fqdn(match: re.Match[str]) -> str:
            fqdn = match.group(0)
            if self.is_known_placeholder(fqdn) or self.is_allowlisted(fqdn):
                return fqdn
            if not is_fqdn_like(fqdn):
                return fqdn
            return self.map_entity("FQDN", fqdn, remember=False)

        line = FQDN_RE.sub(replace_fqdn, line)

        # 5. IP addresses and networks.
        line = self.ip_mapper.scrub_ips_in_text(line)

        # 6. Remaining high-entropy opaque tokens.
        def maybe_secret(token: str) -> bool:
            return is_high_entropy_secret(token)

        def replace_token(match: re.Match[str]) -> str:
            token = match.group(0)
            if maybe_secret(token):
                return self.map_secret(token)
            if "/" not in token:
                return token
            parts = token.split("/")
            changed = False
            for index, part in enumerate(parts):
                if maybe_secret(part):
                    parts[index] = self.map_secret(part)
                    changed = True
            return "/".join(parts) if changed else token

        line = _INLINE_SECRET_RE.sub(replace_token, line)
        return line

    def replace_known_symbols(self, line: str) -> str:
        if self.harvest_only or not self.known_symbols:
            return line
        if (
            self._known_symbols_re is None
            or self._known_symbols_count != len(self.known_symbols)
        ):
            alternation = "|".join(
                re.escape(key)
                for key in sorted(self.known_symbols, key=len, reverse=True)
            )
            self._known_symbols_re = re.compile(
                r"(?<![A-Za-z0-9_-])(?:" + alternation + r")(?![A-Za-z0-9_-])"
            )
            self._known_symbols_count = len(self.known_symbols)
        return self._known_symbols_re.sub(
            lambda match: self.known_symbols[match.group(0)], line
        )

    def scrub_quoted_strings(self, line: str, category: str = "DESC") -> str:
        if self.harvest_only:
            return line

        def replace_quoted(match: re.Match[str]) -> str:
            inner = match.group(1) if match.group(1) is not None else match.group(2)
            stripped = inner.strip()
            if not stripped:
                return match.group(0)
            if self.is_known_placeholder(stripped):
                return match.group(0)
            if self.is_allowlisted(stripped):
                return match.group(0)
            lowered = stripped.lower()
            if (
                lowered in _SAFE_LOWER
                or lowered in WELL_KNOWN_SERVICES
                or lowered in BUILTIN_ZONES
            ):
                return match.group(0)
            if _PURE_NUMBER_RE.fullmatch(stripped):
                return match.group(0)
            if _is_network_or_synthetic(stripped):
                return match.group(0)
            try:
                if "/" in stripped:
                    ipaddress.ip_network(stripped, strict=False)
                    return match.group(0)
                ipaddress.ip_address(stripped)
                return match.group(0)
            except ValueError:
                pass
            if _URL_USERINFO_RE.search(stripped) or _AUTH_HEADER_RE.search(stripped):
                scrubbed = self._scrub_embedded_credentials(stripped)
                placeholder = self.map_entity(category, scrubbed, remember=False)
                quote = match.group(0)[0]
                return f"{quote}{placeholder}{quote}"
            placeholder = self.map_entity(category, stripped, remember=False)
            quote = match.group(0)[0]
            return f"{quote}{placeholder}{quote}"

        return re.sub(
            r'"((?:[^"\\\n]|\\.)*)"|(?<!\w)\'(?P<single>(?:[^\'\\\n]|\\.)*)\'(?!\w)',
            replace_quoted,
            line,
        )


class BaseParser(ABC):
    """Base interface for all vendor configuration grammar parsers."""

    name: str = "base"

    @abstractmethod
    def sanitize(self, text: str, ctx: SanitizeContext) -> str:
        raise NotImplementedError


_VENDOR_PRIORITY = [
    "fortigate",
    "watchguard",
    "sophos",
    "paloalto",
    "f5",
    "juniper",
    "vyos_edgeos",
    "nokia_sros",
    "checkpoint",
    "mikrotik",
    "extreme",
    "cisco_asa",
    "cisco_nxos",
    "arista",
    "aruba",
    "dell_os10",
    "sonicwall",
    "huawei",
    "h3c_comware",
    "cisco_ios",
]


def detect_vendor(text: str, filename: str = "") -> str:
    """Detect one of the 20 supported network vendors from config content/name."""
    lower = text.lower()
    fname = filename.lower()
    scores: dict[str, int] = dict.fromkeys(_VENDOR_PRIORITY, 0)

    def score(vendor: str, points: int, *needles: str) -> None:
        if any(needle in lower for needle in needles):
            scores[vendor] += points

    # Filename hints.
    name_map = {
        "fortigate": ("forti", "fgt"),
        "watchguard": ("watchguard", "firebox", "wg"),
        "sophos": ("sophos", "sfos", "xg"),
        "paloalto": ("palo", "panos", "pan-os", "panorama"),
        "f5": ("bigip", "big-ip", "f5", "tmsh"),
        "juniper": ("juniper", "junos", "juniper.conf"),
        "vyos_edgeos": ("vyos", "edgeos", "config.boot", "ubiquiti"),
        "nokia_sros": ("nokia", "sros", "timos"),
        "checkpoint": ("checkpoint", "gaia"),
        "mikrotik": ("mikrotik", "routeros", "rsc"),
        "extreme": ("exos", "extreme"),
        "cisco_asa": ("ciscoasa", ".asa", "asa"),
        "cisco_nxos": ("nxos", "nx-os", "nexus"),
        "arista": ("arista", "eos"),
        "aruba": ("aruba", "aoscx", "aos-cx"),
        "dell_os10": ("os10", "dell"),
        "sonicwall": ("sonicwall", "sonicos", "sonic"),
        "huawei": ("huawei", "cloudengine", "usg"),
        "h3c_comware": ("h3c", "comware", "hp"),
        "cisco_ios": ("cisco", "ios"),
    }
    for vendor, hints in name_map.items():
        if any(hint in fname for hint in hints):
            scores[vendor] += 4

    # FortiGate.
    score("fortigate", 12, "#config-version=", "config firewall policy", "config system global")
    score("fortigate", 6, "config firewall ", "config system ", "config vdom", "config router ")
    score("fortigate", 3, 'edit "', "set hostname", "next\n", "end\n")

    # WatchGuard.
    score("watchguard", 12, "<firebox", "<watchguard", "watchguard", "fireware")
    score("watchguard", 5, "<policy name=", "<device name=", "<service name=", "<alias name=")

    # Sophos.
    score("sophos", 12, "sophos", "sfos", "<sophosutm", "<firewallrule", "<sophos")
    score("sophos", 4, "<conf>", "<configuration>", "<interface>", "<gateway>")

    # Palo Alto.
    score("paloalto", 12, "set deviceconfig ", "set rulebase ", "<devices>", "pan-os", "panorama")
    score("paloalto", 8, "deviceconfig {", "rulebase {", "vsys {", "<vsys", "<rulebase")
    score(
        "paloalto",
        5,
        "set network interface ",
        "set zone ",
        "set address ",
        "set address-group ",
    )

    # F5 BIG-IP.
    score("f5", 12, "ltm virtual", "ltm pool", "sys global-settings", "big-ip", "/common/")
    score("f5", 8, "tmsh", "cm device", "net self", "auth user", "ltm node", "ltm rule")
    score("f5", 5, "ltm snatpool", "sys management-ip", "net vlan", "net route")

    # Nokia SR OS.
    score(
        "nokia_sros",
        12,
        "timos",
        "configure system",
        "configure router",
        "configure service vprn",
    )
    score("nokia_sros", 7, "configure port", "configure router interface", "exit all", "a:admin@")
    score("nokia_sros", 4, "vprn ", "peer-as ", "authentication-key ")

    # Juniper JunOS.
    score(
        "juniper",
        12,
        "junos",
        "from-zone",
        "security-zone",
        "root-authentication",
        "## last commit",
    )
    score("juniper", 8, "set system host-name", "set security policies", "set security zones")
    score("juniper", 5, "routing-options {", "address-book {", "family inet", "ge-0/", "xe-0/")
    score("juniper", 3, "protocols {", "interfaces {", "system {", "host-name ")

    # VyOS / EdgeOS.
    score("vyos_edgeos", 12, "vyos", "edgeos", "ubiquiti", "config.boot")
    score(
        "vyos_edgeos",
        12,
        "ethernet eth",
        "set interfaces ethernet eth",
        "show configuration commands",
    )
    score(
        "vyos_edgeos",
        5,
        "firewall {\n    name ",
        "service ssh {",
        "set system config-management",
    )

    # Check Point Gaia clish.
    score("checkpoint", 12, "check point", "checkpoint", "gaia", "add access-rule", "cpconfig")
    score("checkpoint", 8, "install policy", "fw ctl", "set hostname ", "password-hash")
    score("checkpoint", 4, "set bgp external", "set snmp community", "set user ")

    # MikroTik RouterOS.
    score("mikrotik", 12, "mikrotik", "routeros", "/system identity", "/interface wireless")
    score("mikrotik", 8, "/ip address", "/ip firewall", "/ip route", "/ip ipsec", "/ppp secret")
    score("mikrotik", 4, " name=", " address=", " comment=", "/user add", "/routing bgp")

    # Extreme EXOS.
    score("extreme", 12, "exos", "extreme networks", "create vlan", "configure snmp sysname")
    score("extreme", 7, "configure snmp syslocation", "configure vlan ", "configure bgp as-number")
    score("extreme", 5, "create account ", "enable sharing ", "configure snmp add community")

    # Cisco ASA/FTD.
    score(
        "cisco_asa",
        12,
        "asa version",
        "ciscoasa",
        "cryptochecksum",
        "nameif ",
        "security-level ",
    )
    score("cisco_asa", 8, "object network ", "nat (", "aaa-server ", "same-security-traffic")
    score("cisco_asa", 5, ": saved", "firewall transparent", "asdm image", "access-group ")

    # Cisco NX-OS.
    score(
        "cisco_nxos",
        12,
        "nx-os",
        "nexus",
        "vrf context",
        "boot nxos",
        "!command: show running-config",
    )
    score("cisco_nxos", 8, "feature bgp", "feature interface-vlan", "feature ospf", "vdc ")
    score("cisco_nxos", 4, "interface ethernet1/", "system:admin", "version 9.")

    # Arista EOS.
    score("arista", 12, "arista", "! device:", "vrf instance", "management api ", "transceiver ")
    score("arista", 7, "! command: show running-config", "eos", "spanning-tree mode mstp")
    score("arista", 4, "interface ethernet", "switchport mode trunk")

    # Aruba.
    score("aruba", 12, "aruba", "os-cx", "aos-cx", "arubaos")
    score("aruba", 8, "wlan ssid-profile", "ap-group", "!export-password", "interface 1/1/")
    score("aruba", 5, "arubainstant", "mobility", "wlan virtual-ap", "ids rate-limits")

    # Dell OS10.
    score(
        "dell_os10",
        12,
        "os10",
        "dell emc",
        "dell networking",
        "dell ",
        "interface ethernet1/1/1",
    )
    score("dell_os10", 7, "! version", "system:os10", "vlt-domain", "interface mgmt1/1/1")
    score("dell_os10", 4, "interface ethernet1/", "control-plane", "switchport mode trunk")

    # SonicWall.
    score("sonicwall", 12, "sonicwall", "sonicos", "address-object", "access-rule", "nat-policy")
    score("sonicwall", 7, "service-object", "interface x0", "interface x1", "config sonicwall")
    score("sonicwall", 4, "zone security ", "gateway antivirus", "firewall access-rule")

    # Huawei VRP/USG/CloudEngine.
    score("huawei", 12, "huawei", "vrp", "cloudengine", "ip address-set", "usg")
    score(
        "huawei",
        7,
        "sysname ",
        "display current-configuration",
        "acl number ",
        "authentication-scheme",
    )
    score("huawei", 4, "local-user ", "interface gigabitethernet", "header login", "undo ")

    # HPE / H3C Comware.
    score(
        "h3c_comware",
        12,
        "h3c",
        "comware",
        "object-group ip",
        "object-group service",
        "security-zone",
    )
    score("h3c_comware", 8, "zone-pair", "acl basic ", "acl advanced ", "security-zone name")
    score(
        "h3c_comware",
        5,
        "sysname ",
        "display current-configuration",
        "local-user ",
        "address-group",
    )

    # Cisco IOS / IOS-XE.
    score("cisco_ios", 12, "building configuration", "current configuration", "boot-start-marker")
    score("cisco_ios", 8, "service timestamps", "line vty", "enable secret", "ip domain-name")
    score(
        "cisco_ios",
        6,
        "interface gigabitethernet",
        "router ospf",
        "router bgp",
        "version 15.",
        "version 16.",
    )
    score("cisco_ios", 3, "hostname ", "end\n", "interface vlan", "ip route ")

    best = max(_VENDOR_PRIORITY, key=lambda vendor: scores[vendor])
    if scores[best] == 0:
        return "generic"
    return best
