# ConfCloak — Full End-to-End Workflow & Examples

This guide walks through a complete real-world enterprise workflow—from raw multi-vendor configs to AI-assisted design, safe restoration, and lab/production deployment—showing the exact **Before**, **After**, **`AI_CONTEXT.md`**, and **`RESTORE_REPORT.md`** files at every step.

---

## Architecture at a Glance

```text
  ./configs/  (FortiGate + Huawei + Cisco + F5 ...)
       │
       ▼  confcloak clean ./configs -o ./sanitized
  ┌────────────────────────────────────────────────────────┐
  │ 1. Global IP Pre-Pass (aligns all subnets & next-hops) │
  │ 2. Vendor-Aware Structural Parsers (20 vendors)        │
  │ 3. Encrypted Vault (.confcloak.vault, Argon2id+AES256) │
  │ 4. Independent Fail-Closed Leak Audit Gate             │
  └────────────────────────────────────────────────────────┘
       │
       ├──► .confcloak.vault   (STAYS LOCAL — passphrase in password manager)
       └──► ./sanitized/       (SAFE TO SHARE WITH AI)
              ├── AI_CONTEXT.md
              ├── fw01_fortigate.conf
              └── sw01_huawei.cfg
                    │
                    ▼  AI analyzes & designs changes (uses 192.0.2.0/24 for NEW ranges)
             ./ai_modified/
                    │
                    ▼  confcloak restore ./ai_modified -o ./lab_ready
             ./lab_ready/
              ├── RESTORE_REPORT.md   (Secrets checklist + New IPAM checklist)
              ├── fw01_fortigate.conf (Real IPs & names restored!)
              └── sw01_huawei.cfg     (Real IPs & names restored!)
```

---

## Step 1: Initialize Your Encrypted Vault

Keep your vault passphrase in your team password manager (1Password, Bitwarden, KeePassXC, etc.). Never commit `.confcloak.vault` to a public repo or send it to an AI.

```bash
uv run confcloak init --dir ./project-dc-migration --profile balanced --write-config
```

This creates:
- `./project-dc-migration/.confcloak.vault` (`0600` permissions, Argon2id 256 MiB + AES-256-GCM)
- `./project-dc-migration/.confcloak.json` (editable team profile + optional `force_redact_patterns`)

---

## Step 2: Before — Raw Enterprise Configs (`./configs/`)

Suppose you have a FortiGate firewall and a Huawei switch sharing a transit `/30` link (`10.99.0.0/30`) and an internal finance subnet (`10.50.10.0/24`):

### `configs/fw01_fortigate.conf` (RAW — Sensitive!)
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
    edit "SAP_ERP_PROD"
        set subnet 10.50.10.25 255.255.255.255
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

### `configs/sw01_huawei.cfg` (RAW — Sensitive!)
```text
#
sysname ACME-MEL-CORE-SW01
#
vlan 20
 name CORP_FINANCE_VLAN
#
interface Vlanif20
 description Finance Production Servers
 ip address 10.50.10.1 255.255.255.0
#
interface GigabitEthernet0/0/1
 description Uplink to ACME-MEL-FW01
 ip address 10.99.0.2 255.255.255.252
#
aaa
 local-user netadmin password irreversible-cipher $1c$SuperSecretHashValue$
#
ip route-static 0.0.0.0 0.0.0.0 10.99.0.1
#
```

---

## Step 3: Clean the Folder (`confcloak clean`)

```bash
uv run confcloak clean ./configs \
  --vault ./project-dc-migration/.confcloak.vault \
  -o ./sanitized \
  --report ./audit.json
```

ConfCloak pre-scans **both** files together, aligns every subnet and next-hop globally, runs the independent **Leak Audit Gate**, and only writes `./sanitized/` if zero leaks remain.

### After — `sanitized/fw01_fortigate.conf` (Safe for AI)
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
    edit "OBJ_0002"
        set subnet 100.72.10.25 255.255.255.255
    next
end
config vpn ipsec phase1-interface
    edit "OBJ_0003"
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

### After — `sanitized/sw01_huawei.cfg` (Safe for AI)
```text
#
sysname HOST_0002
#
vlan 20
 name VLAN_0001
#
interface Vlanif20
 description DESC_0003
 ip address 100.72.10.1 255.255.255.0
#
interface GigabitEthernet0/0/1
 description DESC_0004
 ip address 100.88.14.2 255.255.255.252
#
aaa
 local-user USER_0001 password irreversible-cipher REDACTED_SECRET_0002
#
ip route-static 0.0.0.0 0.0.0.0 100.88.14.1
#
```

Notice how **routing still makes 100% sense to the AI**:
- FortiGate static route `100.72.0.0/16` via `100.88.14.2` points directly to Huawei `GigabitEthernet0/0/1` (`100.88.14.2/30`), which owns `100.72.10.0/24` (inside `100.72.0.0/16`) and routes default traffic back to `100.88.14.1`!
- Zero real IPs, hostnames, employee names, emails, ticket numbers, or secrets exist anywhere in `./sanitized/`.

---

## Step 4: Auto-Generated `sanitized/AI_CONTEXT.md`

Alongside the sanitized configs, `confcloak clean` writes `sanitized/AI_CONTEXT.md` so you can feed the entire `./sanitized/` folder directly to your AI assistant:

```markdown
# AI Analysis Context — ConfCloak Sanitized Network Configurations

> Read this file before analyzing or modifying any configuration in this folder.

## 1. Purpose & Workflow
The network configuration files in this folder have been deterministically sanitized with
ConfCloak (profile: balanced)...

## 2. How IP Addressing Works (Topology-Preserving Mode)
- Internal / Private networks are mapped into: `100.64.0.0/10`, `240.0.0.0/5`
- External / Public networks are mapped into: `198.18.0.0/15`, `248.0.0.0/6`, `252.0.0.0/7`
- Proposing NEW IP ranges, subnets, or host IPs: Do not guess unused IPs inside
  existing synthetic pools. Allocate brand-new ranges from RFC 5737 (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`) so `confcloak restore` flags them in
  `RESTORE_REPORT.md` for verified IPAM assignment.
...
```

---

## Step 5: AI Designs Changes (`./ai_modified/`)

You ask the AI: *"Add a new DMZ web subnet behind `HOST_0002` and allow `OBJ_0001` to reach it over HTTPS on `HOST_0001`."*

Following `AI_CONTEXT.md`, the AI:
- Keeps all existing tokens (`HOST_0001`, `OBJ_0001`, `100.88.14.2`, `REDACTED_SECRET_0001`) verbatim.
- Allocates the **brand-new** DMZ subnet from RFC 5737 (`192.0.2.0/24` and gateway `192.0.2.1`), using a clear descriptive name `NEW_DMZ_WEB_NET` instead of faking an `OBJ_####` token.

---

## Step 6: Reverse Back for Lab & Production (`confcloak restore`)

```bash
uv run confcloak restore ./ai_modified \
  --vault ./project-dc-migration/.confcloak.vault \
  -o ./lab_ready
```

ConfCloak:
1. Restores every original hostname, object name, policy name, and IP/subnet back to your real production values (`HOST_0001` → `ACME-MEL-FW01`, `100.72.10.0` → `10.50.10.0`, `100.88.14.2` → `10.99.0.2`).
2. Leaves `REDACTED_SECRET_0001` / `REDACTED_SECRET_0002` untouched so you plug in lab/production credentials intentionally.
3. Leaves the AI's new `192.0.2.0/24` range untouched (zero risk of IPAM collision!).
4. Writes `./lab_ready/RESTORE_REPORT.md`:

### Example `lab_ready/RESTORE_REPORT.md`
```markdown
# ConfCloak Restore Report

## Summary
| Metric | Count |
|---|---|
| Files restored | 2 |
| Reversible replacements made | 19 |
| Secrets requiring re-insertion (`REDACTED_SECRET_*`) | 2 |
| New / untranslated IPs requiring IPAM assignment | 2 |
| Unknown / hallucinated placeholders | 0 |

## Secrets Requiring Re-Insertion
Re-insert lab or production credentials at each location before deploying:

- [ ] `fw01_fortigate.conf:27` — `REDACTED_SECRET_0001`
- [ ] `sw01_huawei.cfg:16` — `REDACTED_SECRET_0002`

| File | Line | Token | Redacted Config Line |
|---|---|---|---|
| `fw01_fortigate.conf` | 27 | `REDACTED_SECRET_0001` | `set psksecret REDACTED_SECRET_0001` |
| `sw01_huawei.cfg` | 16 | `REDACTED_SECRET_0002` | `local-user USER_0001 password irreversible-cipher REDACTED_SECRET_0002` |

## New / Untranslated IPs Requiring Real IPAM Assignment
The following IPs/CIDRs were not present in the original configs and were **intentionally left untranslated** to prevent IPAM collisions. Assign verified free ranges from IPAM before lab/production deployment:

- [ ] `fw01_fortigate.conf:22` — `192.0.2.0/24`
- [ ] `sw01_huawei.cfg:12` — `192.0.2.1`

| File | Line | IP / CIDR | Note |
|---|---|---|---|
| `fw01_fortigate.conf` | 22 | `192.0.2.0/24` | New AI-proposed IP/range outside synthetic pools — assign free IP/range from IPAM |
| `sw01_huawei.cfg` | 12 | `192.0.2.1` | New AI-proposed IP/range outside synthetic pools — assign free IP/range from IPAM |
```

---

## Step 7: Lab Test → Production

1. Open `lab_ready/RESTORE_REPORT.md` and tick off:
   - Your free IPAM range replacing `192.0.2.0/24`
   - Your lab credentials replacing `REDACTED_SECRET_0001` / `REDACTED_SECRET_0002`
2. Load `./lab_ready/` into your lab (EVE-NG, GNS3, Containerlab, or hardware lab) and validate routing, NAT, and firewall policies.
3. Swap in production credentials and deploy through your standard change-management process.
