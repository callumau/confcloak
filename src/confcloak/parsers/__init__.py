"""Vendor parser registry and multi-file orchestration for confcloak."""

from __future__ import annotations

from confcloak.config import CloakConfig
from confcloak.ip_mapper import IPMapper
from confcloak.parsers.base import (
    BaseParser,
    SanitizeContext,
    detect_vendor,
)
from confcloak.parsers.brace import BraceConfigParser
from confcloak.parsers.fortigate import FortiGateParser
from confcloak.parsers.generic import GenericParser
from confcloak.parsers.huawei_comware import HuaweiComwareParser
from confcloak.parsers.ios_family import IosFamilyParser
from confcloak.parsers.set_cli import SetCliParser
from confcloak.secrets import PLACEHOLDER_RE
from confcloak.vault import Vault

_PARSER_CLASSES: dict[str, type[BaseParser]] = {
    "fortigate": FortiGateParser,
    "huawei": HuaweiComwareParser,
    "h3c_comware": HuaweiComwareParser,
    "f5": BraceConfigParser,
    "juniper": BraceConfigParser,
    "paloalto": SetCliParser,
    "vyos_edgeos": BraceConfigParser,
    "nokia_sros": BraceConfigParser,
    "checkpoint": SetCliParser,
    "mikrotik": SetCliParser,
    "extreme": SetCliParser,
    "cisco_asa": IosFamilyParser,
    "cisco_nxos": IosFamilyParser,
    "arista": IosFamilyParser,
    "aruba": IosFamilyParser,
    "dell_os10": IosFamilyParser,
    "sonicwall": IosFamilyParser,
    "sophos": IosFamilyParser,
    "watchguard": GenericParser,
    "cisco_ios": IosFamilyParser,
    "generic": GenericParser,
}


def get_parser(vendor: str) -> BaseParser:
    """Return the grammar parser instance for a vendor identifier."""
    key = vendor.strip().lower()
    parser_class = _PARSER_CLASSES.get(key)
    if parser_class is None:
        raise ValueError(f"Unknown vendor: {vendor!r}")
    return parser_class()


def sanitize_files(
    files: dict[str, str],
    vault: Vault,
    config: CloakConfig,
    vendor: str = "auto",
    detection_filenames: dict[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Sanitise a set of configuration files using shared IP and symbol state."""
    ip_mapper = IPMapper(
        vault,
        mode=config.ip_mode,
        private_pools=config.synthetic_private_pools,
        public_pools=config.synthetic_public_pools,
        ipv6_private_pools=config.synthetic_ipv6_private_pools,
        ipv6_public_pools=config.synthetic_ipv6_public_pools,
    )
    for text in files.values():
        ip_mapper.collect_from_text(text)
    ip_mapper.finalize_allocations()

    input_literals: set[str] = set()
    for text in files.values():
        input_literals.update(PLACEHOLDER_RE.findall(text))
    vault.reserved_placeholders.update(input_literals)

    ctx = SanitizeContext(
        vault=vault,
        ip_mapper=ip_mapper,
        config=config,
        known_symbols={},
        input_literals=input_literals,
    )

    prepared_files: list[tuple[str, str, BaseParser, str]] = []
    detected_vendors: dict[str, str] = {}
    for filename, text in files.items():
        detect_name = (
            detection_filenames.get(filename, filename)
            if detection_filenames is not None
            else filename
        )
        file_vendor = (
            detect_vendor(text, detect_name) if vendor.strip().lower() == "auto" else vendor
        )
        detected_vendors[filename] = file_vendor
        parser = get_parser(file_vendor)
        prepared = ctx.scrub_pem_blocks(text)
        prepared_files.append((filename, file_vendor, parser, prepared))

    # Pass 1: harvest symbol definitions across all files without emitting output.
    ctx.harvest_only = True
    for _filename, _file_vendor, parser, prepared in prepared_files:
        parser.sanitize(prepared, ctx)

    # Pass 2: emit sanitised output using the complete symbol table.
    ctx.harvest_only = False
    sanitized: dict[str, str] = {}
    for filename, _file_vendor, parser, prepared in prepared_files:
        sanitized[filename] = parser.sanitize(prepared, ctx)

    ip_mapper.save_to_vault()
    return sanitized, detected_vendors
