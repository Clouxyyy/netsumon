# Security Policy — Network Flow Watch

Owner: Member 6 (with Member 3). This file is the **reference** for the *Accuracy*
rubric: every alert must match a rule written here. Thresholds mirror
`engine/config.py`; change both together.

## Detection thresholds

| Card | Rule id | Condition | Rationale |
| :--- | :--- | :--- | :--- |
| Night upload | `night_upload` | `orig_bytes >= max(20 MB, 3 x p95)` **and** hour outside 06:00–22:00 | Big outbound transfer at night is rare in this lab |
| DNS smuggling | `dns_smuggling` | label length > 50 **or** Shannon entropy > 3.5 **or** > 50 queries / 300 s per (src, domain) | Tunnels need long/high-entropy labels and high query rate |
| Beaconing | `beaconing` | >= 20 connections to same dst with inter-arrival CV < 0.2 | Low jitter is the signature of automated callbacks |
| New device | `new_device` | source MAC unseen in baseline after freeze | MAC survives DHCP; IP does not |

## Anti-flood (all rules)

One alert per `(rule, src, dst)` per **15-minute bucket** (`COOLDOWN_SECONDS = 900` in
`engine/config.py`). `new_device` is stricter: one alert per unseen MAC for its first
sighting only. A second `detect` on the same data returns the same alerts (no growth).

## Lab network (for live validation)

| Zone | Subnet | Key hosts |
| :--- | :--- | :--- |
| internet | `203.0.113.0/24` | edge `.1`, attacker `.66`, inet `.80`, ext `.81` |
| transit | `10.255.0.0/29` | rtr `.1`, edge `.2` |
| office | `192.168.10.0/24` | rtr `.1`, staff `.10` |
| dmz | `172.16.10.0/24` | rtr `.1`, web `.10`, dns `.53` |
| data | `172.16.20.0/24` | rtr `.1`, db `.10` |
| mgmt | `10.255.255.0/24` | rtr `.2`, sensor `.10`, ntopng `.21` |

Hours are evaluated in `Asia/Jakarta` (`NETSUMON_TZ`), regardless of the host clock (the
VM and CI run in UTC). Arsitektur v2 menangkap trafik **sebelum** NAT di `rtr`, jadi
tidak ada salinan post-NAT; `NETSUMON_IGNORE_SRC_IPS` boleh dikosongkan.

## Expected result

- Normal sample (`tests/sample/*.normal.log`): **0 alerts**.
- Attack sample (`tests/sample/*.attack.log`): **exactly 4 alerts**, one per card.
- Live run: same, after >= 60 minutes of normal traffic and one `baseline --freeze`.

## Baseline procedure

1. Generate normal traffic for **>= 60 minutes**.
2. Ingest, then `python3 -m engine.cli baseline --freeze`.
3. Do **not** re-freeze after the cards start; a re-freeze hides the anomaly.

## Expected triage per card

| Card | Expected verdict | Evidence required |
| :--- | :--- | :--- |
| Night upload | True positive | `conn.log` line + dashboard screenshot + byte count |
| DNS smuggling | True positive | `dns.log` lines + entropy calculation |
| Beaconing | True positive | Interval list + CV value |
| New device | True positive | Unseen MAC + DHCP/ARP evidence |

A **false positive** is allowed only if it is explained in the report with the
reason it fired and the tuning that would prevent it.

## Alert lifecycle

`pending` -> `true_positive` | `false_positive` | `benign_but_expected`.
Each change is a triage note (who, when, why), stored with the alert.
