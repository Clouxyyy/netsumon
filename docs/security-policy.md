# Security Policy — Network Flow Watch

Owner: Member 6 (with Member 3). This file is the **reference** for the *Accuracy*
rubric: every alert must match a rule written here. Thresholds mirror
`engine/config.py`; change both together.

## Detection thresholds

| Card | Rule id | MITRE ATT&CK | Condition (`engine/config.py`) | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| Night upload | `night_upload` | `T1041` (Exfiltration Over C2 Channel) | `orig_bytes >= max(20 MB, 3 x p95)` **and** hour outside `06:00–22:00` WIB (`WORK_START=6`, `WORK_END=22`) | Big outbound transfer at night is rare in this lab |
| DNS smuggling | `dns_smuggling` | `T1048.003` (Exfiltration Over Unencrypted Non-C2 Protocol) | label length `> 50` (`DNS_LABEL_MAX`) **or** Shannon entropy `> 3.5` (`DNS_ENTROPY_MAX`) **or** `> 50` queries / `300 s` (`DNS_RATE_MAX`, `DNS_WINDOW`) per `(src, registrable_domain)` | Tunnels need long/high-entropy labels and high query rate |
| Beaconing | `beaconing` | `T1071` (Application Layer Protocol) | `>= 20` connections (`BEACON_MIN_CONNS`) to same `dst` within a `3600 s` sliding window (`BEACON_WINDOW`) with inter-arrival CV `< 0.2` (`BEACON_CV_MAX`) | Low jitter within an active window is the signature of automated C2 callbacks |
| New device | `new_device` | `T1200` (Hardware Additions) | source MAC (`orig_l2_addr`) unseen in baseline after `freeze_ts` | MAC survives DHCP; IP does not |

## Scoping & false-positive exclusions

Rules below mirror `engine/config.py` so infrastructure traffic does not cause false positives:

- **Multi-label public suffixes (`MULTI_LABEL_SUFFIXES`):** two-label suffixes such as `.ac.id`, `.co.id`, `.go.id`, `.co.uk` are preserved when grouping registrable domains for DNS rate counting (so `mail.its.ac.id` groups under `its.ac.id`, not `ac.id`).
- **DNS resolver exclusion (`DNS_IGNORE_SRC = 172.16.10.53`):** the `rtr` ingress mirror sees each DNS query twice (client → resolver, then resolver → upstream). Excluding `172.16.10.53` ensures alerts attribute the real client IP, not the lab resolver.
- **Infrastructure IP exclusion (`NEW_DEVICE_IGNORE_SRC`):** router, edge, resolver, sensor, and engine addresses (`10.255.0.1`, `10.255.0.2`, `10.255.255.2`, `10.255.255.10`, `10.255.255.30`, `10.255.255.254`, `172.16.10.1`, `172.16.10.53`, `172.16.20.1`, `192.168.10.1`, `203.0.113.1`) never trigger `new_device`.
- **Optional endpoint prefix allowlist (`NEW_DEVICE_PREFIXES`):** empty by default (all non-infrastructure sources eligible).

## Anti-flood (all rules)

One alert per `(rule, src, dst)` per **15-minute bucket** (`COOLDOWN_SECONDS = 900` in
`engine/config.py`). `new_device` is stricter: one alert per unseen MAC for its first
sighting only. A second `detect` on the same data returns the same alerts (no growth).

## Lab network & zone properties (for live validation)

Mirrors `policy/zones.yaml` (v2):

| Zone | Subnet | Trust Level | Role | Mirrored (`mon0p`) | Key hosts |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `internet` | `203.0.113.0/24` | `untrusted` | External network | Yes | `edge` (`.1`), `attacker` (`.66`), `inet` (`.80`), `ext` (`.81`) |
| `transit` | `10.255.0.0/29` | `infrastructure` | Router–Edge link | Yes | `rtr` (`.1`), `edge` (`.2`) |
| `office` | `192.168.10.0/24` | `internal_user` | Workstation LAN | Yes | `rtr` (`.1`), `staff` (`.10`) |
| `dmz` | `172.16.10.0/24` | `semi_trusted` | Public services & DNS | Yes | `rtr` (`.1`), `web` (`.10`), `dns` (`.53`) |
| `data` | `172.16.20.0/24` | `restricted` | Database tier | Yes | `rtr` (`.1`), `db` (`.10`) |
| `mgmt` | `10.255.255.0/24` | `management_isolated` | Monitoring & SIEM | No | `rtr` (`.2`), `sensor` (`.10`, +ntopng `:3000`), `engine` (`.30`) |

Hours are evaluated in `Asia/Jakarta` (`NETSUMON_TZ`), regardless of the host clock (the
VM and CI run in UTC). Capture is pre-NAT, so `NETSUMON_IGNORE_SRC_IPS` is empty.

## Per-zone rule scope (`rule × zone`)

Defines which source and destination zones are valid for each detection rule (`policy/zones.yaml` `rule_scope`). Alerts firing outside the valid scope are classified as **false positives**:

| Rule id | Valid `src_zone` | Valid `dst_zone` | Excluded `src_zone` | Zone-based FP tuning |
| :--- | :--- | :--- | :--- | :--- |
| `night_upload` | `office`, `data`, `dmz` | `internet` | `internet`, `transit`, `mgmt` | Only internal-to-external outbound transfers count as exfiltration |
| `dns_smuggling` | `office`, `data`, `dmz` | `dmz`, `internet` | `internet`, `transit`, `mgmt` | Exclude resolver `172.16.10.53` (`NETSUMON_DNS_IGNORE_SRC`) |
| `beaconing` | `office`, `data`, `dmz` | `internet` | `internet`, `transit`, `mgmt` | Ignore periodic monitoring traffic originating from `mgmt` |
| `new_device` | `office` | `dmz`, `data`, `internet` | `internet`, `transit`, `mgmt` | Set `NETSUMON_NEW_DEVICE_PREFIXES=192.168.10.` so external/infra IPs never trigger `new_device` |

## Triage matrix (`rule × zone`) & real false-positive case

| Rule | `src_zone` → `dst_zone` | Verdict | Rationale |
| :--- | :--- | :--- | :--- |
| `night_upload` | `office` / `data` → `internet` | **True Positive** | Large outbound transfer outside work hours (`benign_but_expected` only for approved backup) |
| `night_upload` | `internet` → any | **False Positive** | Source is external, not internal exfiltration |
| `dns_smuggling` | `office` → `dmz` (`172.16.10.53`) | **True Positive** | High-entropy / long-label tunneling query from internal client |
| `dns_smuggling` | `dmz` (`172.16.10.53`) → `internet` | **False Positive** | Resolver upstream copy (prevented by `DNS_IGNORE_SRC`) |
| `beaconing` | `office` / `data` / `dmz` → `internet` | **True Positive** | Low-jitter (`CV < 0.2`) automated C2 callback to external host |
| `beaconing` | `mgmt` → any | **False Positive** | Scheduled monitoring / healthcheck polling |
| `new_device` | `office` → `dmz` / `data` / `internet` | **True Positive** | Unseen MAC appearing on internal LAN after baseline freeze |
| `new_device` | `internet` → `dmz` | **False Positive** | External host (e.g., `attacker` `203.0.113.66`) is not a new internal LAN device |
| `new_device` | `mgmt` / `transit` → any | **False Positive** | Infrastructure component (prevented by `NEW_DEVICE_IGNORE_SRC`) |

> **Documented live False Positive case:** During VM validation (`2026-12-17T20:31:29+07:00`), `new_device` fired for `src=203.0.113.66` (`attacker`, zone `internet`) → `dst=172.16.10.10:22` (`web`, zone `dmz`). Because `NEW_DEVICE_IGNORE_SRC` only lists infrastructure IPs and `NEW_DEVICE_PREFIXES` defaults to empty, an external Internet source slipped through. Under the per-zone rule scope (`new_device.valid_src_zones: [office]`), this alert is deterministically triaged as **False Positive**; setting `NETSUMON_NEW_DEVICE_PREFIXES=192.168.10.` in `docker-compose.yml` prevents it in production.

## Zone segmentation policy (per-zone matrix)

Mirrors `policy/zones.yaml` (v2) and `infra/firewall.nft` (`table inet fw`, default-deny
`policy drop` + `FW-DROP` logging on `rtr`):

| From Zone | To Zone | Protocol & Ports | Action | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `office` (`192.168.10.0/24`) | `dmz` (`172.16.10.0/24`) | TCP `53, 80, 443`; UDP `53` | **ALLOW** | Internal web & lab DNS (`172.16.10.53`) |
| `office` (`192.168.10.0/24`) | `data` (`172.16.20.0/24`) | TCP `5432` | **ALLOW** | PostgreSQL access for lab testing |
| `office` (`192.168.10.0/24`) | `internet` (`203.0.113.0/24`) | Any | **ALLOW** | Normal outbound & attack card demo |
| `dmz` (`172.16.10.0/24`) | `data` (`172.16.20.0/24`) | TCP `5432` | **ALLOW** | `web` -> PostgreSQL database |
| `dmz` (`172.16.10.0/24`) | `internet` (`203.0.113.0/24`) | UDP `53` | **ALLOW** | DMZ resolver -> upstream DNS |
| `internet` (`203.0.113.0/24`) | `dmz` (`172.16.10.0/24`) | TCP `80, 443` | **ALLOW** | Public web service via `edge` DNAT |
| `mgmt` (`10.255.255.0/24`) | Any zone | Any | **ALLOW** | Operational management & monitoring |
| `internet` | `office`, `data`, or non-`80/443` on `dmz` | Any | **DROP (`FW-DROP`)** | Prevent inbound intrusion |
| Any data zone (`office`/`dmz`/`data`/`internet`/`transit`) | `mgmt` (`10.255.255.0/24`) | Any | **DROP (`FW-DROP`)** | Management plane isolation |
| All other cross-zone flows (incl. cross-zone ICMP) | Any | Any | **DROP (`FW-DROP`)** | Default-deny posture |

## Expected result

- Normal sample (`tests/sample/*.normal.log`): **0 alerts**.
- Attack sample (`tests/sample/*.attack.log`): **exactly 4 alerts**, one per card.
- Live run: same, after >= 60 minutes of normal traffic and one `baseline --freeze`.

## Baseline procedure

1. Generate normal traffic for **>= 60 minutes**.
2. Ingest, then `python3 -m engine.cli baseline --freeze`.
3. Do **not** re-freeze after the cards start; a re-freeze hides the anomaly.

## Expected triage per card

| Card | Rule id | ATT&CK | Expected verdict | Evidence required |
| :--- | :--- | :--- | :--- | :--- |
| Night upload | `night_upload` | `T1041` | True positive | `conn.log` line + dashboard screenshot + byte count (`orig_bytes`) |
| DNS smuggling | `dns_smuggling` | `T1048.003` | True positive | `dns.log` lines + label length / Shannon entropy calculation |
| Beaconing | `beaconing` | `T1071` | True positive | Connection count + mean interval + CV value (`< 0.2`) |
| New device | `new_device` | `T1200` | True positive | Unseen `orig_l2_addr` (MAC) + cross-zone `conn.log` line |

A **false positive** is allowed only if it is explained in the report with the
reason it fired and the tuning that would prevent it.

## Alert lifecycle & triage note format

`pending` -> `true_positive` | `false_positive` | `benign_but_expected`.
Each change is recorded as a triage note following the module contract (`docs/kontrak.md`):

```text
alert | verdict | alasan | ATT&CK | TI
```

Every alert JSON produced by `engine` must validate against `schema/alert.schema.json`
using `python3 tools/validate_alerts.py alerts.jsonl` (and `--final` once triage is complete).
