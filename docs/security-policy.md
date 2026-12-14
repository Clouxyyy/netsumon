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
