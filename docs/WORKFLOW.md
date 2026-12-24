# End-to-End Workflow & Examples

A complete walkthrough from raw FortiGate + Huawei configs to AI-assisted design, safe restoration, and lab/production deployment.

## Recommended folder structure (multiple projects)

Keep **one folder and one vault per project** so tokens and synthetic IPs never correlate across unrelated networks or projects. `.confcloak.json` stays right next to `.confcloak.vault` (never inside `configs/` or `sanitized/`) because it often holds sensitive org/site names in `force_redact_patterns`.

```text
projects/
├── acme-dc-migration/
│   ├── .confcloak.vault        # LOCAL ONLY (0600) — encrypted mapping vault
│   ├── .confcloak.json         # LOCAL ONLY (0600) — auto-loaded by `clean`
│   ├── audit.json              # LOCAL ONLY (0600) — optional leak audit report
│   ├── configs/                # raw configs pulled from devices
│   │   ├── fw01_fortigate.conf
│   │   └── sw01_huawei.cfg
│   ├── sanitized/              # SAFE TO SHARE WITH AI
│   │   ├── AI_CONTEXT.md
│   │   ├── FILE_0001.conf
│   │   └── FILE_0002.cfg
│   ├── ai_modified/            # configs edited by AI
│   │   ├── FILE_0001.conf
│   │   └── FILE_0002.cfg
│   └── lab_ready/              # restored for lab/production validation
│       ├── RESTORE_REPORT.md   # LOCAL ONLY (0600) — secrets + new IPAM checklist
│       ├── fw01_fortigate.conf
│       └── sw01_huawei.cfg
│
├── contoso-fw-audit/           # separate project, separate vault
│   ├── .confcloak.vault
│   ├── .confcloak.json
│   ├── configs/
│   └── sanitized/
│
└── branch-wan-refresh/         # another project, separate vault
    ├── .confcloak.vault
    ├── .confcloak.json
    ├── configs/
    └── sanitized/
```

## Workflow at a glance

```text
  ./configs/  (fw01_fortigate.conf + sw01_huawei.cfg)
       │
       ▼  confcloak clean ./configs --vault ./.confcloak.vault -o ./sanitized
  ┌────────────────────────────────────────────────────────┐
  │ 1. Global IP Pre-Pass (aligns subnets & next-hops)     │
  │ 2. Vendor-Aware Structural Parsers (20 vendors)        │
  │ 3. Encrypted Vault (.confcloak.vault, Argon2id+AES256) │
  │ 4. Independent Fail-Closed Leak Audit Gate             │
  └────────────────────────────────────────────────────────┘
       │
       ├──► .confcloak.vault   (LOCAL ONLY — passphrase in password manager)
       └──► ./sanitized/       (SAFE TO SHARE WITH AI)
              ├── AI_CONTEXT.md
              ├── FILE_0001.conf
              └── FILE_0002.cfg
                    │
                    ▼  AI designs changes (uses RFC 5737 192.0.2.0/24 for NEW ranges)
             ./ai_modified/
                    │
                    ▼  confcloak restore ./ai_modified --vault ./.confcloak.vault -o ./lab_ready
             ./lab_ready/
              ├── RESTORE_REPORT.md   (Secrets + new IPAM checklist)
              ├── fw01_fortigate.conf (Original filename, IPs & names restored)
              └── sw01_huawei.cfg     (Original filename, IPs & names restored)
```

---

## 1. Initialize the vault

Create one vault per engagement and store its passphrase in your password manager:

```bash
uv run confcloak init --dir ./project-dc-migration --profile balanced --write-config
```

This creates `.confcloak.vault` (`0600`) and `.confcloak.json` (add your company/site names to `force_redact_patterns`).

---

## 2. Raw enterprise configs (`./configs/`)

A FortiGate firewall and Huawei switch sharing a transit `/30` (`10.99.0.0/30`) and finance subnet (`10.50.10.0/24`):

### `configs/fw01_fortigate.conf`
```text
#config-version=FG200F-7.4.3-FW-build2573
config system global
    set hostname "ACME-MEL-FW01"
end
config system interface
    edit "port1"
        set ip 10.99.0.1 255.255.255.252
        set alias "Transit-to-Core-SW01"
    next
    edit "wan1"
        set ip 203.0.113.10 255.255.255.248
    next
end
config firewall address
    edit "CORP_FINANCE_NET"
        set subnet 10.50.10.0 255.255.255.0
    next
end
config vpn ipsec phase1-interface
    edit "VPN_SYD_BRANCH"
        set interface "wan1"
        set remote-gw 198.51.100.42
        set psksecret ENC AAAA1234supersecretencryptedblob9999==
    next
end
config firewall policy
    edit 1
        set name "Allow-Finance-SAP"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "CORP_FINANCE_NET"
        set dstaddr "all"
        set action accept
        set service "HTTPS" "SVC_SAP_8443"
        set comments "Approved by Jane Doe (jane.doe@acme.corp) - CHG00421"
    next
end
config router static
    edit 1
        set dst 10.50.0.0 255.255.0.0
        set gateway 10.99.0.2
        set device "port1"
    next
end
```

### `configs/sw01_huawei.cfg`
```text
sysname ACME-MEL-CORE-SW01
vlan 20
 name CORP_FINANCE_VLAN
interface Vlanif20
 description Finance Production Servers
 ip address 10.50.10.1 255.255.255.0
interface GigabitEthernet0/0/1
 description Uplink to ACME-MEL-FW01
 ip address 10.99.0.2 255.255.255.252
aaa
 local-user netadmin password irreversible-cipher $1c$SuperSecretHashValue$
ip route-static 0.0.0.0 0.0.0.0 10.99.0.1
```

---

## 3. Sanitize (`confcloak clean`)

```bash
uv run confcloak clean ./configs \
  --vault ./project-dc-migration/.confcloak.vault \
  -o ./sanitized \
  --report ./audit.json
```

ConfCloak aligns subnets and next-hops across both files, runs the fail-closed Leak Audit Gate, and writes neutral filenames (`FILE_0001.conf`, `FILE_0002.cfg`; pass `--preserve-filenames` to keep original names):

### `sanitized/FILE_0001.conf` (FortiGate — safe for AI)
```text
#config-version=FG200F-7.4.3-FW-build2573
config system global
    set hostname "HOST_0001"
end
config system interface
    edit "port1"
        set ip 100.88.14.1 255.255.255.252
        set alias "DESC_0001"
    next
    edit "wan1"
        set ip 198.19.44.10 255.255.255.248
    next
end
config firewall address
    edit "OBJ_0001"
        set subnet 100.72.10.0 255.255.255.0
    next
end
config vpn ipsec phase1-interface
    edit "OBJ_0002"
        set interface "wan1"
        set remote-gw 198.18.91.42
        set psksecret REDACTED_SECRET_0001
    next
end
config firewall policy
    edit 1
        set name "POL_0001"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "OBJ_0001"
        set dstaddr "all"
        set action accept
        set service "HTTPS" "SVC_0001"
        set comments "DESC_0002"
    next
end
config router static
    edit 1
        set dst 100.72.0.0 255.255.0.0
        set gateway 100.88.14.2
        set device "port1"
    next
end
```

### `sanitized/FILE_0002.cfg` (Huawei — safe for AI)
```text
sysname HOST_0002
vlan 20
 name VLAN_0001
interface Vlanif20
 description DESC_0003
 ip address 100.72.10.1 255.255.255.0
interface GigabitEthernet0/0/1
 description DESC_0004
 ip address 100.88.14.2 255.255.255.252
aaa
 local-user USER_0001 password irreversible-cipher REDACTED_SECRET_0002
ip route-static 0.0.0.0 0.0.0.0 100.88.14.1
```

Routing stays completely coherent: `100.72.0.0/16` via `100.88.14.2` points to Huawei's `100.88.14.2/30` uplink, which owns `100.72.10.0/24` (strictly inside `100.72.0.0/16`) and routes default traffic back to `100.88.14.1`.

---

## 4. Feed `./sanitized/` to your AI

Upload `./sanitized/` — including the auto-generated `AI_CONTEXT.md`, which briefs the AI on:
- The active profile and synthetic IP pools (`100.64.0.0/10`, `198.18.0.0/15`, etc.).
- Keeping existing tokens (`HOST_0001`, `OBJ_0001`, `REDACTED_SECRET_0001`) verbatim.
- Allocating **brand-new** ranges from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) instead of guessing unused IPs inside synthetic pools.

Save the AI's updated configs into `./ai_modified/`.

---

## 5. Restore (`confcloak restore`)

```bash
uv run confcloak restore ./ai_modified \
  --vault ./project-dc-migration/.confcloak.vault \
  -o ./lab_ready
```

ConfCloak restores original filenames, hostnames, objects, and mapped IPs, leaves `REDACTED_SECRET_*` and brand-new RFC 5737 IPs untouched, and generates `lab_ready/RESTORE_REPORT.md`:

```markdown
# ConfCloak Restore Report

## Summary
| Metric | Count |
|---|---|
| Files restored | 2 |
| Reversible replacements made | 18 |
| Secrets requiring re-insertion (`REDACTED_SECRET_*`) | 2 |
| New / untranslated IPs requiring IPAM assignment | 2 |
| Unknown / hallucinated placeholders | 0 |

## Secrets Requiring Re-Insertion
- [ ] `fw01_fortigate.conf:23` — `REDACTED_SECRET_0001`
- [ ] `sw01_huawei.cfg:11` — `REDACTED_SECRET_0002`

## New / Untranslated IPs Requiring Real IPAM Assignment
- [ ] `fw01_fortigate.conf:22` — `192.0.2.0/24`
- [ ] `sw01_huawei.cfg:12` — `192.0.2.1`
```

---

## 6. Lab validate & deploy

1. Complete every checkbox in `lab_ready/RESTORE_REPORT.md` (assign real IPAM ranges for `192.0.2.0/24` and plug in lab credentials for `REDACTED_SECRET_*`).
2. Test `./lab_ready/` in a lab (EVE-NG, GNS3, Containerlab, or hardware).
3. Swap in production credentials and deploy via change control.
