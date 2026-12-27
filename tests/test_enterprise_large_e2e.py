# ruff: noqa: E501
"""End-to-end stress test for the large 7-device AcmeGlobal enterprise suite."""

from __future__ import annotations

import ipaddress
import re
import time
from pathlib import Path

import pytest

from confcloak.audit import audit_files
from confcloak.config import CloakConfig
from confcloak.crypto import FAST_TEST_KDF_PARAMS
from confcloak.ip_mapper import (
    is_special_ipv4,
    is_subnet_mask,
    is_wildcard_mask,
)
from confcloak.parsers import sanitize_files
from confcloak.restore import render_restore_report_markdown, restore_text
from confcloak.vault import Vault

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "enterprise_large"
FIXTURE_NAMES = (
    "01_mel_perimeter_fortigate.conf",
    "02_mel_core_cisco_iosxe.cfg",
    "03_syd_fw_cisco_asa.cfg",
    "04_sgp_edge_juniper_junos.conf",
    "05_mel_dist_huawei_vrp.cfg",
    "06_syd_fw_paloalto_set.set",
    "07_mel_adc_f5_bigip.tmsh",
)
FORCE_REDACT_PATTERNS = ["AcmeGlobal", "MEL01", "SYD02", "SGP03", r"CHG\d+"]
_SECRET_TOKEN_RE = re.compile(r"REDACTED_SECRET_\d{4}")

SITE_AND_COMPANY_CANARIES = (
    "AcmeGlobal",
    "acmeglobal",
    "MEL01",
    "SYD02",
    "SGP03",
    "CHG104821",
    "CHG104822",
    "CHG104823",
    "CHG104824",
    "CHG104825",
    "CHG104826",
    "CHG104827",
    "CHG104828",
    "CHG104829",
    "CHG104830",
    "CHG104831",
    "CHG104832",
    "CHG104833",
    "CHG104834",
    "CHG104835",
    "CHG104836",
    "CHG104837",
    "CHG104838",
    "CHG104839",
    "CHG104840",
)

HOSTNAME_CANARIES = (
    "FGT-MEL01-PERIM",
    "MEL01-CORE-IOSXE",
    "SYD02-FW-ASA",
    "SGP03-JUNOS-EDGE",
    "MEL01-DIST-HUAWEI",
    "SYD02-PA-VM",
    "MEL01-ADC-F5",
    "mel01-adc-f5.acmeglobal.internal",
)

IPV6_CANARIES = (
    "2001:db8:cafe::/48",
    "2001:db8:cafe:1::/64",
    "2001:db8:cafe:1::1",
    "2001:db8:cafe:1::10",
    "2001:db8:cafe:10::/64",
    "2001:db8:cafe:10::1",
    "2001:db8:cafe:20::1",
    "2001:db8:cafe:20::ffff",
    "2001:db8:cafe:30::/64",
    "2001:db8:cafe:30::1",
    "2001:db8:cafe:40::/64",
    "2001:db8:cafe:40::1",
    "fd12:3456:789a::/48",
    "fd12:3456:789a:1::/64",
    "fd12:3456:789a:1::20",
    "fd12:3456:789a:10::1",
    "fd12:3456:789a:30::/64",
    "fd12:3456:789a:30::1",
    "fd12:3456:789a:40::/64",
    "fd12:3456:789a:40::1",
)

FQDN_CANARIES = (
    "acmeglobal.internal",
    "mel01-adc-f5.acmeglobal.internal",
    "ntp.acmeglobal.internal",
    "smtp.acmeglobal.internal",
    "tacacs.acmeglobal.internal",
    "portal.acmeglobal.internal",
)

EMAIL_CANARIES = (
    "apiteam@acmeglobal.internal",
    "backup@acmeglobal.internal",
    "fgt-mel01@acmeglobal.internal",
    "netops@acmeglobal.internal",
    "noc@acmeglobal.internal",
    "secops@acmeglobal.internal",
    "siem@acmeglobal.internal",
    "soc@acmeglobal.internal",
    "webops@acmeglobal.internal",
)

MAC_CANARIES = (
    "00:1a:2b:3c:4d:01",
    "00:1a:2b:3c:4d:02",
    "00:1a:2b:3c:4d:03",
    "00:1a:2b:3c:4d:04",
    "00:1c:2d:3e:4f:5a",
)

USERNAME_CANARIES = (
    "netops-admin",
    "secops-automation",
    "backup-svc",
    "netops-syd",
    "secops-syd",
    "backup-syd",
    "netops-sgp",
    "secops-sgp",
    "automation-sgp",
    "netops-hw",
    "secops-hw",
    "backup-hw",
    "admin-hw",
    "netops-hw-snmp",
    "netops-v3",
    "secops-v3",
    "netops-f5",
    "secops-f5",
    "backup-f5",
    "admin-mel",
    "automation-chg",
)

BANNER_CANARIES = (
    "ACMEGLOBAL INTERNAL USE ONLY",
    "Site: MEL01 Perimeter Security Gateway",
    "Unauthorized access is strictly prohibited and monitored",
    "AcmeGlobal MEL01 Core IOS-XE Router",
    "Authorized personnel only",
    "AcmeGlobal SYD02 Cisco ASA Firewall",
    "AcmeGlobal SYD02 Security Perimeter",
    "AcmeGlobal authorized access only",
    "AcmeGlobal MEL01 Distribution Switch",
    "Unauthorized access prohibited",
    "AcmeGlobal SYD02 Palo Alto Firewall",
    "AcmeGlobal SYD02 Security Gateway",
    "AcmeGlobal MEL01 ADC",
    "AcmeGlobal MEL01 HTTP redirect",
    "AcmeGlobal MEL01 security header",
    "AcmeGlobal-MEL01-ADC",
)

CUSTOM_NAME_CANARIES = (
    # FortiGate
    "tun-mel-syd",
    "tun-mel-sgp",
    "MEL01_WAN_ZONE",
    "MEL01_USER_ZONE",
    "MEL01_DC_ZONE",
    "MEL01_MGMT_ZONE",
    "MEL01-USER-LAN-NET",
    "MEL01-DC-NET",
    "SYD02-LAN-NET",
    "MEL01-MGMT-NET",
    "MEL01-CORE-TRANSIT-NET",
    "MEL01-HQ-SUPERNET",
    "MEL01-WAN-PUBLIC-NET",
    "MEL01-ISP-GATEWAY",
    "MEL01-DNS-01",
    "MEL01-NTP-01",
    "MEL01-SIEM-01",
    "MEL01-BACKUP-01",
    "MEL01-PROXY-01",
    "MEL01-ADMIN-WS",
    "MEL01-CORE-LOOPBACK",
    "MEL01-FGT-LOOPBACK",
    "MEL01-CORE-HSRP-VIP",
    "MEL01-VOICE-NET",
    "MEL01-CAMERA-NET",
    "MEL01-IPV6-GLOBAL",
    "MEL01-IPV6-ULA",
    "MEL01-IPV6-DMZ",
    "MEL01-IPV6-PROXY",
    "MEL01-IPV6-ULA-HOST",
    "MEL01-SYD-ASA-PUBLIC",
    "MEL01-WEBVIP-01",
    "MEL01-WEBVIP-02",
    "MEL01-PARTNER-01",
    "MEL01-INTERNAL-NETS",
    "MEL01-SERVERS",
    "MEL01-MGMT-ALL",
    "MEL01-PUBLIC-VIPS",
    "MEL01-VIP-WEB-HTTPS",
    "MEL01-VIP-API-HTTPS",
    "MEL01-VIP-SYD-WEB",
    "MEL01-VIP-MGMT-SSH",
    "MEL01-SNAT-POOL",
    "MEL01-DMZ-SNAT-POOL",
    "MEL01-SVC-APP-8443",
    "MEL01-SVC-API-9443",
    "MEL01-SVC-SIEM-6514",
    "MEL01-SVC-DNS-5353",
    "MEL01-SVC-RDP-MGMT",
    "MEL01-SVC-IPSEC-UDP",
    "MEL01-SVC-BACKUP-10022",
    "MEL01-SVC-ICMP-ECHO",
    "MEL01-SVC-WEB-GROUP",
    "MEL01-SVC-MGMT-GROUP",
    "MEL01-SVC-MON-GROUP",
    "tun-mel-syd-p2",
    "tun-mel-sgp-p2",
    "MEL01-CERT-WEB",
    "MEL01-CERT-VPN",
    "MEL01-ALLOW-USER-OUTBOUND-WEB",
    "MEL01-ALLOW-DC-TO-DNS",
    "MEL01-ALLOW-DC-TO-NTP",
    "MEL01-ALLOW-SIEM-INGEST",
    "MEL01-ALLOW-BACKUP-NIGHTLY",
    "MEL01-ALLOW-MGMT-ADMIN",
    "MEL01-ALLOW-MGMT-SNMP",
    "MEL01-ALLOW-SYD-IPSEC-IN",
    "MEL01-ALLOW-SGP-IPSEC-IN",
    "MEL01-PUBLISH-WEB-VIP",
    "MEL01-PUBLISH-API-VIP",
    "MEL01-PUBLISH-SYD-WEB-VIP",
    "MEL01-ALLOW-ICMP-WAN",
    "MEL01-DENY-USER-TO-MGMT",
    "MEL01-DENY-PARTNER-SSH",
    "MEL01-ALLOW-IPV6-WEB",
    "MEL01-ALLOW-ULA-MGMT",
    "MEL01-IMPLICIT-DENY-LOG",
    "MEL01-SNMP-RO",
    "MEL01-SNMP-RW",
    "MEL01-SNMPV3-ADMIN",
    "admin-mel",
    "automation-chg",
    "AV-CORP",
    "IPS-STRICT",
    "IPS-WEB",
    # Cisco IOS-XE
    "MGMT-VRF",
    "CUSTOMER-VRF",
    "GUEST-VRF",
    "TACACS-MEL01",
    "TACACS-MEL01-01",
    "RADIUS-MEL01-01",
    "MEL01-ROOT-CA",
    "MEL01-CORE-KEY",
    "IKEV2-MEL-KEYRING",
    "IKEV2-MEL-PROFILE",
    "MEL-TS-ESP-AES256-SHA256",
    "MEL01-IPSEC-PROFILE",
    "MEL01-IPSEC-MAP",
    "ACL-MEL-IPSEC-INTERESTING",
    "ACL-MEL-SYD-INTERESTING",
    "ACL-MEL-CORE-IN",
    "ACL-MEL-USER-IN",
    "ACL-MEL-SERVERS-IN",
    "ACL-MEL-CUSTOMER-IN",
    "ACL-MEL-MGMT-ONLY",
    "ACL-MEL-BGP-PEERS",
    "PL-MEL-INTERNAL-LOOPBACKS",
    "PL-MEL-SUPERNET",
    "PL-MEL-TRANSITS",
    "PL-MEL-ISP-DEFAULT",
    "PL-MEL-PARTNER",
    "MEL01-PBR-VOICE",
    "MEL01-PERIM-IN",
    "MEL01-PERIM-OUT",
    "MEL01-HUAWEI-IN",
    "MEL01-HUAWEI-OUT",
    "MEL01-SYD-IN",
    "MEL01-SYD-OUT",
    "MEL01-ISP-IN",
    "MEL01-ISP-OUT",
    "MEL01-SGP-IN",
    "MEL01-SGP-OUT",
    "MEL01-CUSTOMER-IN",
    "MEL01-CUSTOMER-OUT",
    "MEL01-MGMT-IN",
    "MEL01-CM-VOICE",
    "MEL01-CM-BULK",
    "MEL01-CM-MGMT",
    "MEL01-QOS-WAN-OUT",
    "MEL01-QOS-TEN-IN",
    "MEL01-SNMP-GROUP",
    "MEL01-SNMP-VIEW",
    "AcmeGlobalNtpKeyMel01",
    # ASA
    "OBJ-SYD-LAN",
    "OBJ-SYD-DMZ-HOST",
    "OBJ-SYD-APP-01",
    "OBJ-SYD-APP-02",
    "OBJ-SYD-DB-01",
    "OBJ-SYD-DB-02",
    "OBJ-SYD-DNS-01",
    "OBJ-SYD-NTP-01",
    "OBJ-SYD-ISP-DNS",
    "OBJ-SYD-SIEM-01",
    "OBJ-SYD-CORE-TRANSIT",
    "OBJ-SYD-CORE-TRANSIT-2",
    "OBJ-SYD-MGMT-NET",
    "OBJ-SYD-PUBLIC-OUTSIDE",
    "OBJ-SYD-VPN-POOL",
    "OBJ-SYD-PARTNER-NET",
    "OBJ-SYD-IPV6-LAN",
    "OBJ-SVC-SYD-HTTPS",
    "OBJ-SVC-SYD-HTTP",
    "OBJ-SVC-SYD-SSH",
    "OBJ-SVC-SYD-RDP",
    "OBJ-SVC-SYD-SQL",
    "OBJ-SVC-SYD-ORACLE",
    "OBJ-SVC-SYD-SNMP",
    "OBJ-SVC-SYD-SYSLOG",
    "OBJ-SVC-SYD-NTP",
    "OBJ-SVC-SYD-BACKUP",
    "GRP-SYD-APP-SERVERS",
    "GRP-SYD-DB-SERVERS",
    "GRP-SYD-INTERNAL-HOSTS",
    "GRP-SYD-REMOTE-VPN",
    "GRP-SYD-PARTNERS",
    "GRP-SYD-WEB-SERVICES",
    "GRP-SYD-ADMIN-SERVICES",
    "GRP-SYD-DB-SERVICES",
    "GRP-SYD-MON-SERVICES",
    "ACL-SYD-OUTSIDE-IN",
    "ACL-SYD-INSIDE-IN",
    "ACL-SYD-DMZ-IN",
    "ACL-SYD-MGMT-IN",
    "ACL-SYD-VPN-IN",
    "ACL-SYD-TRANSIT-IN",
    "ACL-SYD-PARTNER-IN",
    "SYD02-RA-VPN",
    "SYD02-RA-POLICY",
    "TACACS-SYD",
    "RADIUS-SYD",
    "SYD02-IPSEC-PROP",
    "SYD02-DYNMAP",
    "SYD02-MAP",
    # JunOS
    "SGP03-LAN-NET",
    "SGP03-USERS-NET",
    "SGP03-SERVERS-NET",
    "SGP03-DMZ-WEB",
    "SGP03-DMZ-API",
    "SGP03-DB-01",
    "SGP03-DB-02",
    "SGP03-APP-01",
    "SGP03-APP-02",
    "SGP03-DNS",
    "SGP03-NTP",
    "SGP03-SIEM",
    "SGP03-MGMT-NET",
    "SGP03-PARTNER-NET",
    "MEL01-USER-NET",
    "MEL01-DC-NET",
    "SGP03-IPV6-LAN",
    "SGP03-IPV6-ULA",
    "SGP03-APP-GROUP",
    "SGP03-DB-GROUP",
    "SGP03-WEB-GROUP",
    "SGP03-INFRA-GROUP",
    "SGP03-INTERNAL-GROUP",
    "IKE-PROP-AES256-SHA256",
    "IKE-PROP-AES256-GCM",
    "IKE-POL-SYD02",
    "IKE-POL-MEL01",
    "GW-SYD02-ASA",
    "GW-MEL01-FGT",
    "IPSEC-PROP-AES256-SHA256",
    "IPSEC-PROP-AES256-GCM",
    "IPSEC-POL-SYD02",
    "IPSEC-POL-MEL01",
    "VPN-SYD02-ASA",
    "VPN-MEL01-FGT",
    "SGP03-TRUST",
    "SGP03-UNTRUST",
    "SGP03-MGMT",
    "SGP03-VPN",
    "SGP03-TRUST-BOOK",
    "ALLOW-SGP03-OUTBOUND-WEB",
    "ALLOW-SGP03-OUTBOUND-INFRA",
    "DENY-SGP03-TO-MGMT",
    "DENY-SGP03-DEFAULT",
    "ALLOW-SGP03-INBOUND-WEB",
    "ALLOW-SGP03-INBOUND-API",
    "ALLOW-SGP03-VPN-TRAFFIC",
    "DENY-SGP03-PARTNER-ADMIN",
    "DENY-SGP03-UNTRUST-DEFAULT",
    "ALLOW-SGP03-VPN-IN",
    "ALLOW-SGP03-MGMT-ADMIN",
    "RS-SGP03-TO-UNTRUST",
    "RULE-SGP03-SNAT",
    "RS-SGP03-INBOUND",
    "RULE-SGP03-DNAT-WEB",
    "PL-SGP03-SUPERNET",
    "PL-SGP03-LOOPBACKS",
    "PL-SGP03-TRANSITS",
    "PL-SGP03-PARTNER",
    "PS-SGP03-EXPORT-INTERNAL",
    "PS-SGP03-IMPORT-SYD02",
    "PS-SGP03-IMPORT-ISP",
    "COMM-SGP03-INTERNAL",
    "COMM-SGP03-PARTNER",
    "BGP-SGP03-UNDERLAY",
    "BGP-SGP03-ISP",
    "BGP-SGP03-MEL01",
    "BGP-SGP03-SYD02",
    "SGP03-TRAPS",
    "vlan-sgp-users",
    "vlan-sgp-servers",
    "vlan-sgp-mgmt",
    # Huawei
    "VRF-MEL-MGMT",
    "VRF-MEL-GUEST",
    "MEL01-VLAN10-USERS",
    "MEL01-VLAN20-VOICE",
    "MEL01-VLAN30-CAMERA",
    "MEL01-VLAN40-DMZ",
    "MEL01-VLAN50-GUEST",
    "MEL01-VLAN60-IOT",
    "MEL01-VLAN70-PRINTER",
    "MEL01-VLAN80-WIFI-CORP",
    "MEL01-VLAN90-WIFI-GUEST",
    "MEL01-VLAN100-SERVERS",
    "MEL01-VLAN110-STORAGE",
    "MEL01-VLAN120-OOB-MGMT",
    "RADIUS-MEL01-HW",
    "TACACS-MEL01-HW",
    "ADDR-MEL-USERS",
    "ADDR-MEL-SERVERS",
    "ADDR-MEL-MGMT",
    "ADDR-MEL-GROUP-INTERNAL",
    "ADDR-MEL-PARTNER",
    "PL-MEL-HW-SUPERNET",
    "PL-MEL-HW-LOOPBACKS",
    "PL-MEL-HW-TRANSITS",
    "PL-MEL-HW-PARTNER",
    "SVC-MEL-WEB",
    "SVC-MEL-DB",
    "SVC-MEL-MGMT",
    "SVC-MEL-MON",
    "RULE-ALLOW-WEB-TO-DMZ",
    "RULE-ALLOW-DNS",
    "RULE-DENY-TO-MGMT",
    "RULE-ALLOW-REST",
    "RULE-PARTNER-HTTPS",
    "RULE-PARTNER-DENY",
    "RULE-PERMIT-OTHERS",
    "MEL01-TRUST",
    "MEL01-UNTRUST",
    "MEL01-DMZ",
    "MEL01-GUEST",
    "MEL01-MGMT",
    "POLICY-MEL-ALLOW-USERS-OUTBOUND",
    "POLICY-MEL-ALLOW-SERVERS-TO-DC",
    "POLICY-MEL-ALLOW-DMZ-TO-MON",
    "POLICY-MEL-ALLOW-MGMT-ADMIN",
    "POLICY-MEL-DENY-USERS-TO-MGMT",
    "POLICY-MEL-DENY-GUEST-TO-INTERNAL",
    "POLICY-MEL-ALLOW-GUEST-WEB",
    "POLICY-MEL-DENY-PARTNER-ADMIN",
    "POLICY-MEL-DEFAULT-DENY",
    "IKE-PEER-MEL-SYD",
    "IKE-PEER-MEL-SGP",
    "IPSEC-PROP-MEL-SYD",
    "IPSEC-TPL-MEL",
    "IPSEC-POL-MEL-SYD",
    "RP-MEL-BGP-IN",
    "RP-MEL-BGP-OUT",
    "MEL01-SNMP-GROUP",
    # Palo Alto
    "PEER-MEL01",
    "PEER-ISP",
    "IMPORT-INTERNAL",
    "EXPORT-INTERNAL",
    "GW-SGP03-JUNOS",
    "IKE-PROFILE-MEL01",
    "IKE-PROFILE-SGP03",
    "IKE-PROP-AES256",
    "IKE-PROP-GCM",
    "IPSEC-PROFILE-SYD02",
    "TUNNEL-MEL01-FGT",
    "TUNNEL-SGP03",
    "IPV6-INSIDE",
    "ADDR-SYD-LAN",
    "ADDR-SYD-DMZ-WEB",
    "ADDR-SYD-DMZ-API",
    "ADDR-SYD-APP-01",
    "ADDR-SYD-APP-02",
    "ADDR-SYD-DB-01",
    "ADDR-SYD-DB-02",
    "ADDR-SYD-DNS",
    "ADDR-SYD-NTP",
    "ADDR-SYD-SIEM",
    "ADDR-MEL-USERS",
    "ADDR-MEL-DC",
    "ADDR-SYD-MGMT",
    "ADDR-SYD-PARTNER",
    "ADDR-SYD-PUBLIC-OUTSIDE",
    "ADDR-SYD-VPN-POOL",
    "ADDR-SYD-IPV6-LAN",
    "ADDR-SYD-IPV6-ULA",
    "ADDR-SYD-MGMT-HOST",
    "ADDR-SYD-MGMT-PA",
    "ADDR-SYD-DC-TRANSIT",
    "ADDR-SYD-WAN-NEXT-HOP",
    "ADDR-SYD-ROUTER-ID",
    "ADDR-SYD-CLOUD-PARTNER",
    "ADDR-SYD-REMOTE-SUPPORT",
    "GRP-SYD-APP-SERVERS",
    "GRP-SYD-DB-SERVERS",
    "GRP-SYD-WEB",
    "GRP-SYD-INTERNAL",
    "GRP-SYD-INFRA",
    "GRP-SYD-MGMT",
    "GRP-SYD-MEL-DC",
    "GRP-SYD-MEL-USERS",
    "GRP-SYD-PARTNERS",
    "SVC-SYD-HTTPS",
    "SVC-SYD-HTTP",
    "SVC-SYD-SSH",
    "SVC-SYD-RDP",
    "SVC-SYD-SQL",
    "SVC-SYD-ORACLE",
    "SVC-SYD-DNS",
    "SVC-SYD-NTP",
    "SVC-SYD-SNMP",
    "SVC-SYD-SYSLOG",
    "SVC-SYD-BACKUP",
    "SVC-SYD-APP-8443",
    "SVC-SYD-ICMP",
    "GRP-SYD-DB",
    "GRP-SYD-ADMIN",
    "ALLOW-SYD-OUTBOUND-WEB",
    "ALLOW-SYD-APP-TO-DB",
    "ALLOW-SYD-INFRA-DNS",
    "ALLOW-SYD-INFRA-NTP",
    "ALLOW-SYD-INFRA-SIEM",
    "ALLOW-SYD-INBOUND-WEB",
    "ALLOW-SYD-INBOUND-API",
    "ALLOW-SYD-PARTNER-WEB",
    "ALLOW-SYD-VPN-MEL-USERS",
    "ALLOW-SYD-VPN-MEL-DC",
    "ALLOW-SYD-MGMT-ADMIN",
    "ALLOW-SYD-MGMT-MON",
    "ALLOW-SYD-IPV6-WEB",
    "DENY-SYD-USER-TO-MGMT",
    "DENY-SYD-PARTNER-ADMIN",
    "DENY-SYD-DEFAULT",
    "automation-syd",
    "LIST-SNMP-RO",
    "LIST-SNMP-RW",
    "LIST-SIEM",
    "INSIDE-MGMT",
    "OUTSIDE-MGMT",
    "TRANSIT-MGMT",
    # F5 BIG-IP
    "MEL01-ADC-PARTITION",
    "MEL01-ADC-SNMP-RO",
    "MEL01-ADC-SNMP-RW",
    "MEL01-SIEM-TRAP",
    "VLAN-MEL01-EXTERNAL",
    "VLAN-MEL01-INTERNAL",
    "VLAN-MEL01-SERVERS",
    "VLAN-MEL01-MGMT",
    "self-100.64.10.40",
    "self-10.50.30.100",
    "self-10.50.30.101",
    "self-10.50.10.100",
    "route-MEL01-DEFAULT",
    "route-MEL01-DC",
    "route-SYD02-LAN",
    "route-MGMT",
    "route-PARTNER",
    "rd-MEL01-ADC",
    "MEL01-NODE-WEB-01",
    "MEL01-NODE-WEB-02",
    "MEL01-NODE-API-01",
    "MEL01-NODE-API-02",
    "MEL01-NODE-PORTAL-01",
    "MEL01-NODE-PORTAL-02",
    "MEL01-NODE-AUTH-01",
    "MEL01-NODE-AUTH-02",
    "MEL01-NODE-REPORT-01",
    "MEL01-NODE-REPORT-02",
    "MEL01-NODE-BACKUP-01",
    "MEL01-NODE-SIEM-01",
    "POOL-MEL01-WEB",
    "POOL-MEL01-API",
    "POOL-MEL01-PORTAL",
    "POOL-MEL01-AUTH",
    "POOL-MEL01-REPORT",
    "POOL-MEL01-BACKUP",
    "SNATPOOL-MEL01-WEB",
    "SNATPOOL-MEL01-API",
    "VS-MEL01-WEB-HTTPS",
    "VS-MEL01-API-HTTPS",
    "VS-MEL01-PORTAL-HTTPS",
    "VS-MEL01-AUTH-HTTPS",
    "VS-MEL01-REPORT-HTTPS",
    "VS-MEL01-BACKUP-TCP",
    "IRULE-MEL01-HTTP-REWRITE",
    "IRULE-MEL01-SECURITY-HEADERS",
    "MEL01-SIEM-SYSLOG",
)

SECRET_CANARIES = (
    # FortiGate
    "SH2AcmeGlobalPskMelSyd0123456789ABCDEF==",
    "SH2AcmeGlobalPskMelSgp9876543210ZYXWVU==",
    "SH2CertPassphraseMel01ABCDEFGHIJKLMN==",
    "SH2CertPassphraseMel01VPN9876543210ABCDEF==",
    "MIIFHzBJBgkqhkiG9w0BBQ0wPDAb",
    "AcmeGlobalPrivateKey",
    "MEL01CERTPRIVATEKEYMATERIAL",
    "MIIDXTCCAkWgAwIBAgIJAJ8",
    "AcmeGlobalMEL01CertRealistic",
    "MEL01CERTPUBLICCERTMATERIAL",
    "MIIEowIBAAKCAQEAacmeGlobal",
    "AcmeGlobalMel01VpnPrivateKeyMaterial",
    "MIIDAcmeGlobalMel01VpnPublicCert",
    "SH2BgpPeerPasswordMelCore0123456789ABCDEF==",
    "SH2BgpPeerPasswordIsp0123456789ABCDEFGH==",
    "SH2SnmpV3AuthPasswordMel010123456789AB==",
    "SH2SnmpV3PrivPasswordMel010123456789AB==",
    "SH2AdminPasswordMel01FortiGate0123456789ABCDEF==",
    "SH2AutomationPasswordMel01FortiGate98765432ABCD==",
    "SH2SmtpPasswordMel01AcmeGlobal0123456789ABCDEF==",
    "MEL01-SNMP-RO",
    "MEL01-SNMP-RW",
    # IOS-XE
    "$9$AcmeGlobalMel01UserSecretHash1234567890abc",
    "$9$AcmeGlobalMel01AutomationSecretHash0987654321xyz",
    "$9$AcmeGlobalMel01BackupSvcSecretHashABCDEFGHIJKLM",
    "$9$AcmeGlobalMel01EmergencySecretHash0123456789abc",
    "14141B180F0B0A0B0C0D0E0F101112131415161718191A1B1C",
    "121A0C0411041D1E1F202122232425262728292A2B2C2D2E2F30",
    "308203AcmeGlobalMel01RootCARealisticCertificateBase64MaterialLine1",
    "308203AcmeGlobalMel01RootCARealisticCertificateBase64MaterialLine2",
    "308203AcmeGlobalMel01RootCARealisticCertificateBase64MaterialLine3",
    "151A0B031D0E1F202122232425262728292A2B2C2D2E2F303132333435",
    "161B0C041E0F202122232425262728292A2B2C2D2E2F3031323334353637",
    "171C0D051F102122232425262728292A2B2C2D2E2F303132333435363738",
    "02030405060708090A0B0C0D0E0F101112131415161718191A1B",
    "0708090A0B0C0D0E0F101112131415161718191A1B1C1D",
    "08090A0B0C0D0E0F101112131415161718191A1B1C1D1E",
    "090A0B0C0D0E0F101112131415161718191A1B1C1D1E",
    "090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
    "0A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
    "030405060708090A0B0C0D0E0F101112131415161718",
    "0405060708090A0B0C0D0E0F10111213141516171819",
    "05060708090A0B0C0D0E0F101112131415161718191A",
    "060708090A0B0C0D0E0F101112131415161718191A1B",
    "0708090A0B0C0D0E0F101112131415161718191A1B1C",
    "08090A0B0C0D0E0F101112131415161718191A1B1C1D",
    "AuthPassMel01V3AcmeGlobal123",
    "PrivPassMel01V3AcmeGlobal456",
    "AuthPassSecOpsV3AcmeGlobal789",
    "PrivPassSecOpsV3AcmeGlobal012",
    "AcmeGlobalNtpKeyMel01",
    # ASA
    "$2$AcmeGlobalSyd02EnableHashEncryptedRealisticValue",
    "AcmeGlobalSyd02ToMel01PskSecret123",
    "AcmeGlobalSyd02LocalPskSecret456",
    "AcmeGlobalSyd02ToSgp03PskSecret789",
    "AcmeGlobalSyd02LocalPskSecret012",
    "AcmeGlobalSyd02RemoteAccessPsk123",
    "AcmeGlobalSyd02TacacsKey123",
    "AcmeGlobalSyd02RadiusKey456",
    "$2$AcmeGlobalSyd02NetopsPasswordHash",
    "$2$AcmeGlobalSyd02SecopsPasswordHash",
    "$2$AcmeGlobalSyd02BackupPasswordHash",
    "$2$AcmeGlobalSyd02EmergencyPasswordHash",
    "SYD02-SNMP-RO",
    "SYD02-SNMP-RW",
    # JunOS
    "$6$AcmeGlobalSgp03RootHashRealisticValue",
    "$6$AcmeGlobalSgp03NetopsHashRealisticValue",
    "$6$AcmeGlobalSgp03SecopsHashRealisticValue",
    "$6$AcmeGlobalSgp03AutomationHashRealistic",
    "$9$AcmeGlobalSgp03ToSyd02Psk",
    "$9$AcmeGlobalSgp03ToMel01Psk",
    "$9$AcmeGlobalSgp03BgpAuthKey",
    "$9$AcmeGlobalSgp03BgpNeighborKey",
    "$9$AcmeGlobalSgp03BgpIspKey",
    "$9$AcmeGlobalSgp03BgpIspNeighborKey",
    "$9$AcmeGlobalSgp03BgpMelKey",
    "$9$AcmeGlobalSgp03BgpMelNeighborKey",
    "$9$AcmeGlobalSgp03BgpSydKey",
    "$9$AcmeGlobalSgp03BgpSydNeighborKey",
    "$9$AcmeGlobalSgp03OspfKey1",
    "$9$AcmeGlobalSgp03OspfKey2",
    "SGP03-SNMP-RO",
    "SGP03-SNMP-RW",
    # Huawei
    "$1c$AcmeGlobalMel01HuaweiNetopsHash1234567890",
    "$1c$AcmeGlobalMel01HuaweiSecopsHash0987654321",
    "$1c$AcmeGlobalMel01HuaweiBackupHashABCDEFGHIJ",
    "$1c$AcmeGlobalMel01HuaweiAdminHash0123456789",
    "$1c$AcmeGlobalMel01RadiusSharedKey123456",
    "$1c$AcmeGlobalMel01TacacsSharedKey789012",
    "$1c$AcmeGlobalMel01OspfKey1234567890",
    "$1c$AcmeGlobalMel01OspfKeySgp12345",
    "$1c$AcmeGlobalMel01IkePskToSyd02ABC123456",
    "$1c$AcmeGlobalMel01IkePskToSgp03DEF789012",
    "$1c$AcmeGlobalMel01BgpPasswordCore01234567",
    "$1c$AcmeGlobalMel01BgpPasswordSgp03ABC89",
    "$1c$AcmeGlobalMel01BgpPasswordSyd02DEF01",
    "$1c$AcmeGlobalMel01SnmpCommunityRO12345678",
    "$1c$AcmeGlobalMel01SnmpCommunityRW87654321",
    "$1c$AcmeGlobalMel01SnmpCommunityNMSABCDEFGH",
    "$1c$AcmeGlobalMel01SnmpV3Auth123456",
    "$1c$AcmeGlobalMel01SnmpV3Priv789012",
    # Palo Alto
    "$1$AcmeGlobalSyd02PaloNetopsPhashRealistic",
    "$1$AcmeGlobalSyd02PaloSecopsPhashRealistic",
    "$1$AcmeGlobalSyd02PaloAutomationPhashReal",
    "$1$AcmeGlobalSyd02PaloEmergencyPhashRealistic",
    "AcmeGlobalSyd02PaBgpPasswordPeer123",
    "AcmeGlobalSyd02PaBgpPasswordIsp456",
    "AcmeGlobalSyd02OspfMd5Key123456",
    "AcmeGlobalSyd02PaPskToMel01ABC123",
    "AcmeGlobalSyd02PaPskToSgp03XYZ789",
    "SYD02-PA-SNMP-RO",
    "SYD02-PA-SNMP-RW",
    # F5 BIG-IP
    "$6$AcmeGlobalMel01F5NetopsPasswordHash1234567890",
    "$6$AcmeGlobalMel01F5SecopsPasswordHash0987654321",
    "$6$AcmeGlobalMel01F5BackupPasswordHashABCDEFGHIJ",
    "MEL01-ADC-SNMP-RO",
    "MEL01-ADC-SNMP-RW",
    # PEM markers
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN CERTIFICATE-----",
    "-----BEGIN RSA PRIVATE KEY-----",
)


def _fixture_files() -> dict[str, str]:
    return {
        name: (FIXTURE_DIR / name).read_text(encoding="utf-8")
        for name in FIXTURE_NAMES
    }


def _new_vault(tmp_path: Path, name: str) -> Vault:
    return Vault.create(
        tmp_path / name,
        "test-pass",
        kdf_params=FAST_TEST_KDF_PARAMS,
    )


def _config(profile: str, ip_mode: str = "topology") -> CloakConfig:
    config = CloakConfig.from_profile(profile)
    config.ip_mode = ip_mode
    config.force_redact_patterns = list(FORCE_REDACT_PATTERNS)
    return config


def _audit_sanitized(
    sanitized: dict[str, str], config: CloakConfig, vault: Vault
):
    ip_state = vault.ip_state
    return audit_files(
        sanitized,
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )


def _original_ipv4_canaries() -> list[str]:
    text = "\n".join(_fixture_files().values())
    canaries: list[str] = []
    for token in sorted(
        set(
            re.findall(
                r"(?<![A-Za-z0-9.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?",
                text,
            )
        )
    ):
        ip_text = token.split("/", 1)[0]
        if is_subnet_mask(ip_text) or is_wildcard_mask(ip_text):
            continue
        ip = ipaddress.IPv4Address(ip_text)
        if is_special_ipv4(ip):
            continue
        canaries.append(token)
    return canaries


def _sensitive_canaries() -> list[str]:
    return list(
        {
            *SITE_AND_COMPANY_CANARIES,
            *HOSTNAME_CANARIES,
            *_original_ipv4_canaries(),
            *IPV6_CANARIES,
            *FQDN_CANARIES,
            *EMAIL_CANARIES,
            *MAC_CANARIES,
            *USERNAME_CANARIES,
            *BANNER_CANARIES,
            *CUSTOM_NAME_CANARIES,
            *SECRET_CANARIES,
        }
    )


def _pem_original_lines(original_text: str) -> set[int]:
    secret_line_numbers: set[int] = set()
    in_pem = False
    for index, line in enumerate(original_text.splitlines(), start=1):
        if "-----BEGIN" in line:
            in_pem = True
        if in_pem:
            secret_line_numbers.add(index)
        if in_pem and "-----END" in line:
            in_pem = False
    return secret_line_numbers


def _looks_like_secret_line(line: str) -> bool:
    if "REDACTED_SECRET_" in line:
        return True
    lowered = line.lower()
    return any(secret.lower() in lowered for secret in SECRET_CANARIES)


def _non_secret_lines(text: str, *, original: bool) -> list[str]:
    skip_lines = _pem_original_lines(text) if original else set()
    filtered: list[str] = []
    for index, line in enumerate(text.splitlines(), start=1):
        if index in skip_lines:
            continue
        if _looks_like_secret_line(line):
            continue
        filtered.append(line)
    return filtered


@pytest.mark.parametrize(
    ("profile", "ip_mode"),
    [
        ("balanced", "topology"),
        ("max-sec", "topology"),
        ("balanced", "opaque"),
    ],
)
def test_strict_clean_all_seven_devices(
    profile: str, ip_mode: str, tmp_path: Path
) -> None:
    files = _fixture_files()
    assert sum(len(text.splitlines()) for text in files.values()) >= 2000
    vault = _new_vault(tmp_path, f"{profile}-{ip_mode}.vault")
    config = _config(profile, ip_mode)
    sanitized, vendors = sanitize_files(files, vault, config)
    assert set(sanitized) == set(files)
    assert vendors == {
        "01_mel_perimeter_fortigate.conf": "fortigate",
        "02_mel_core_cisco_iosxe.cfg": "cisco_ios",
        "03_syd_fw_cisco_asa.cfg": "cisco_asa",
        "04_sgp_edge_juniper_junos.conf": "juniper",
        "05_mel_dist_huawei_vrp.cfg": "huawei",
        "06_syd_fw_paloalto_set.set": "paloalto",
        "07_mel_adc_f5_bigip.tmsh": "f5",
    }
    report = _audit_sanitized(sanitized, config, vault)
    assert report.findings == []
    assert report.passed is True


@pytest.mark.parametrize("profile", ["balanced", "max-sec"])
def test_zero_canary_leaks_across_all_sanitized_files(
    profile: str, tmp_path: Path
) -> None:
    files = _fixture_files()
    vault = _new_vault(tmp_path, f"canary-{profile}.vault")
    config = _config(profile)
    sanitized, _vendors = sanitize_files(files, vault, config)
    canaries = _sensitive_canaries()
    assert len(canaries) > 300
    combined = "\n".join(sanitized.values()).lower()
    leaks = [canary for canary in canaries if canary.lower() in combined]
    assert leaks == [], f"Leaked canaries: {leaks[:20]}"
    for filename, output in sanitized.items():
        assert re.search(r"CHG\d+", output) is None, filename


def test_cross_device_topology_coherence(tmp_path: Path) -> None:
    files = _fixture_files()
    vault = _new_vault(tmp_path, "topology.vault")
    config = _config("balanced")
    sanitized, _vendors = sanitize_files(files, vault, config)
    reverse_ips = vault.ip_state["reverse_ips"]
    reverse_cidrs = vault.ip_state["reverse_cidrs"]
    real_to_syn_ip = {real: syn for syn, real in reverse_ips.items()}
    real_to_syn_cidr = {real: syn for syn, real in reverse_cidrs.items()}

    def mapped_ip(real: str) -> str:
        assert real in real_to_syn_ip, f"Missing IP mapping for {real}"
        return real_to_syn_ip[real]

    transit_pairs = [
        (
            "01_mel_perimeter_fortigate.conf",
            "02_mel_core_cisco_iosxe.cfg",
            "10.99.0.1",
            "10.99.0.2",
            "10.99.0.0/30",
        ),
        (
            "02_mel_core_cisco_iosxe.cfg",
            "05_mel_dist_huawei_vrp.cfg",
            "10.99.0.5",
            "10.99.0.6",
            "10.99.0.4/30",
        ),
        (
            "05_mel_dist_huawei_vrp.cfg",
            "04_sgp_edge_juniper_junos.conf",
            "10.99.0.9",
            "10.99.0.10",
            "10.99.0.8/30",
        ),
        (
            "04_sgp_edge_juniper_junos.conf",
            "03_syd_fw_cisco_asa.cfg",
            "10.99.0.13",
            "10.99.0.14",
            "10.99.0.12/30",
        ),
    ]
    for file_a, file_b, real_a, real_b, real_net in transit_pairs:
        syn_a = mapped_ip(real_a)
        syn_b = mapped_ip(real_b)
        assert real_net in real_to_syn_cidr, f"Missing subnet mapping for {real_net}"
        syn_net = ipaddress.IPv4Network(real_to_syn_cidr[real_net])
        assert ipaddress.IPv4Address(syn_a) in syn_net
        assert ipaddress.IPv4Address(syn_b) in syn_net
        assert syn_a in sanitized[file_a]
        assert syn_b in sanitized[file_b]
        for output in sanitized.values():
            assert real_a not in output
            assert real_b not in output
            assert real_net not in output

    assert "10.50.0.0/16" in real_to_syn_cidr
    syn_super = ipaddress.IPv4Network(real_to_syn_cidr["10.50.0.0/16"])
    assert syn_super.prefixlen == 16
    for child_cidr in (
        "10.50.10.0/24",
        "10.50.20.0/24",
        "10.50.30.0/24",
        "10.50.40.0/24",
    ):
        assert child_cidr in real_to_syn_cidr
        syn_child = ipaddress.IPv4Network(real_to_syn_cidr[child_cidr])
        assert syn_child.prefixlen == 24
        assert syn_child.subnet_of(syn_super)

    syn_users_host = mapped_ip("10.50.10.1")
    assert syn_users_host in sanitized["01_mel_perimeter_fortigate.conf"]
    assert ipaddress.IPv4Address(syn_users_host) in ipaddress.IPv4Network(
        real_to_syn_cidr["10.50.10.0/24"]
    )


def test_unmodified_restore_round_trip(tmp_path: Path) -> None:
    files = _fixture_files()
    vault = _new_vault(tmp_path, "restore.vault")
    config = _config("balanced")
    sanitized, _vendors = sanitize_files(files, vault, config)
    all_secret_tokens: set[str] = set()
    for filename in FIXTURE_NAMES:
        secret_tokens = set(_SECRET_TOKEN_RE.findall(sanitized[filename]))
        all_secret_tokens.update(secret_tokens)
        assert secret_tokens, filename
        result = restore_text(sanitized[filename], vault)
        assert result.unknown_placeholders == [], filename
        assert set(result.redacted_secrets_untouched) == secret_tokens, filename
        assert result.new_ips_to_assign == [], filename
        restored_secret_tokens = set(_SECRET_TOKEN_RE.findall(result.text))
        assert restored_secret_tokens == secret_tokens, filename
        original_lines = _non_secret_lines(files[filename], original=True)
        restored_lines = _non_secret_lines(result.text, original=False)
        assert restored_lines == original_lines, filename
        for secret in SECRET_CANARIES:
            if secret in CUSTOM_NAME_CANARIES:
                # Some SNMP community strings double as F5 object path names;
                # the bearer value itself is still replaced by a REDACTED token.
                continue
            assert secret.lower() not in result.text.lower(), (filename, secret)
    assert len(all_secret_tokens) >= 1


def test_simulated_ai_edit_and_restore_report(tmp_path: Path) -> None:
    files = _fixture_files()
    vault = _new_vault(tmp_path, "ai-edit.vault")
    config = _config("balanced")
    sanitized, _vendors = sanitize_files(files, vault, config)
    target = "01_mel_perimeter_fortigate.conf"
    target_text = sanitized[target]
    lines = target_text.splitlines()
    src_line = next(line for line in lines if 'set srcaddr "' in line)
    service_line = next(line for line in lines if 'set service "' in line)
    existing_src_token = re.search(r'"(OBJ_\d{4})"', src_line)
    existing_svc_token = re.search(r'"(SVC_\d{4})"', service_line)
    assert existing_src_token is not None
    assert existing_svc_token is not None
    src_token = existing_src_token.group(1)
    svc_token = existing_svc_token.group(1)
    src_real = vault.lookup_placeholder(src_token)["real"]
    svc_real = vault.lookup_placeholder(svc_token)["real"]
    assert isinstance(src_real, str)
    assert isinstance(svc_real, str)

    ai_addition = f"""
config firewall address
    edit "AI-PROPOSED-PARTNER-NET"
        set subnet 192.0.2.0 255.255.255.0
        set comment "AI proposed new subnet 192.0.2.0/24 for partner access"
    next
    edit "AI-PROPOSED-PARTNER-HOST"
        set subnet 192.0.2.10 255.255.255.255
        set comment "AI proposed new host 192.0.2.10"
    next
end
config firewall policy
    edit 99
        set name "AI-PROPOSED-PARTNER-POLICY"
        set srcintf "port3"
        set dstintf "port1"
        set srcaddr "{src_token}"
        set dstaddr "AI-PROPOSED-PARTNER-NET"
        set service "{svc_token}"
        set action accept
        set comments "AI policy using existing tokens {src_token} {svc_token}"
    next
end
"""
    modified = dict(sanitized)
    modified[target] = target_text + ai_addition

    restore_results = {
        filename: restore_text(modified[filename], vault)
        for filename in FIXTURE_NAMES
    }
    restored_target = restore_results[target].text
    assert src_token not in restored_target
    assert svc_token not in restored_target
    assert src_real in restored_target
    assert svc_real in restored_target
    assert "192.0.2.0/24" in restored_target
    assert "192.0.2.10" in restored_target
    for entry in restore_results[target].new_ips_to_assign:
        assert entry["ip"] in {"192.0.2.0/24", "192.0.2.0", "192.0.2.10"}
    new_ips = {entry["ip"] for entry in restore_results[target].new_ips_to_assign}
    assert {"192.0.2.0/24", "192.0.2.10"} <= new_ips

    all_secret_tokens = set(_SECRET_TOKEN_RE.findall(target_text))
    for token in all_secret_tokens:
        assert token in restored_target
    for filename, result in restore_results.items():
        for token in set(_SECRET_TOKEN_RE.findall(sanitized[filename])):
            assert token in result.text
    report = render_restore_report_markdown(restore_results)
    assert "# ConfCloak Restore Report" in report
    assert "## Secrets Requiring Re-Insertion" in report
    assert "## New / Untranslated IPs Requiring Real IPAM Assignment" in report
    assert "192.0.2.0/24" in report
    assert "192.0.2.10" in report
    for filename in FIXTURE_NAMES:
        for token in set(_SECRET_TOKEN_RE.findall(sanitized[filename])):
            assert token in report
    report_path = tmp_path / "RESTORE_REPORT.md"
    report_path.write_text(report, encoding="utf-8")
    assert "192.0.2.0/24" in report_path.read_text(encoding="utf-8")


def test_large_suite_sanitize_and_audit_performance(tmp_path: Path) -> None:
    files = _fixture_files()
    vault = _new_vault(tmp_path, "perf.vault")
    config = _config("balanced")
    start = time.perf_counter()
    sanitized, _vendors = sanitize_files(files, vault, config)
    report = _audit_sanitized(sanitized, config, vault)
    elapsed = time.perf_counter() - start
    assert report.passed is True
    assert report.findings == []
    assert elapsed < 10.0, f"Sanitize + audit took {elapsed:.2f}s"
