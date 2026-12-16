# netsumon — Network Flow Watch (Idea 7)

Network Security (ET234302) — ITS. Final project: monitor inter-zone flows, build a
baseline, alert on change, enrich with threat intel, and triage every alert.

> *Know who talks to whom, and when it changes.*

## What this repo is

| Path | Owner (member) | Purpose |
| :--- | :--- | :--- |
| `infra/` | 1 | Docker Compose: 4 zones + router/firewall + sensor wiring |
| `sensor/` | 2 | Zeek config (JSON `conn.log` / `dns.log`) |
| `engine/` | 3 | Flow store + baseline + 4 detectors |
| `siem/` | 4 | Wazuh **or** Loki+Grafana+ntopng, rules, triage note |
| `threat-intel/` | 5 | OTX/AbuseIPDB enrichment + MITRE ATT&CK mapping |
| `tests/` | 6 | Traffic simulation for baseline + 4 cards |
| `docs/` | 6 | Guide, transcripts, security policy, report |

The full brief lives in [`docs/panduan_lengkap_final_project_network_flow_watch.md`](docs/panduan_lengkap_final_project_network_flow_watch.md).
The per-member task split and commit plan is in [`docs/pembagian_tugas.md`](docs/pembagian_tugas.md).
The module interfaces (log/alert formats, lab IPs, commands) are in
[`docs/kontrak.md`](docs/kontrak.md).

Other docs: [`docs/security-policy.md`](docs/security-policy.md) (detection thresholds
and expected verdicts), [`docs/report/REPORT_TEMPLATE.md`](docs/report/REPORT_TEMPLATE.md),
[`infra/README.md`](infra/README.md), [`sensor/README.md`](sensor/README.md),
[`engine/README.md`](engine/README.md), [`siem/README.md`](siem/README.md),
[`threat-intel/README.md`](threat-intel/README.md), [`tests/README.md`](tests/README.md).

## Lab network (Azure VM, Docker)

| Zone | Subnet | Hosts |
| :--- | :--- | :--- |
| internet | `10.10.1.0/24` | router `.2`, zeek `.3`, target kartu `.10` (rencana) |
| dmz | `10.10.2.0/24` | router `.2`, zeek `.3`, `web` `.10` (nginx :80) |
| data | `10.10.3.0/24` | router `.2`, zeek `.3`, `db` `.10` (postgres :5432) |
| office | `10.10.4.0/24` | router `.2`, zeek `.3`, `staff` `.10`, `ntopng` `.11` (:3000) |

Router: `10.10.1.2`, `10.10.2.2`, `10.10.3.2`, `10.10.4.2` (default route via `10.10.1.1`).
Source IPs of the router are skipped during ingest (`NETSUMON_IGNORE_SRC_IPS`) because
Zeek sees NATed packets twice.

## Quick start (local, no Azure yet)

```bash
# create .env yourself (never commit it); see threat-intel/README.md
# 1) baseline from normal traffic, then freeze
python3 -m engine.cli ingest --conn tests/sample/conn.normal.log --dns tests/sample/dns.normal.log
python3 -m engine.cli baseline --freeze
# 2) ingest attack traffic and detect (expect exactly 4 alerts)
python3 -m engine.cli ingest --conn tests/sample/conn.attack.log --dns tests/sample/dns.attack.log
python3 -m engine.cli detect
```

The engine is stdlib-only Python 3.10+ (sqlite3 + json). No pip install needed.

One-command demo (reset -> normal -> freeze -> cards -> detect):

```bash
tests/run_demo.sh
```

Definition of done for the demo:

- `detect` prints **exactly 4 alerts** (one per card) on the attack sample and **0** on
  the normal sample.
- Every alert has `rule`, `time`, `src`, `dst`, `dst_port`, `severity`, `attck`, `detail`,
  `triage` and passes `tools/validate_alerts.py`.
- Live VM: normal traffic >= 60 minutes -> `baseline --freeze` -> four cards -> 4 alerts.

## Deploy on the Azure VM

```bash
docker compose up -d
```

Then follow `docs/security-policy.md`: run normal traffic for >= 60 minutes, freeze the
baseline, and only then fire the four cards.

## The four cards

| Card | Detector | ATT&CK |
| :--- | :--- | :--- |
| Night upload | large outbound outside work hours | T1041 |
| DNS smuggling | long / high-entropy DNS labels | T1048.003 |
| Beaconing | low-jitter periodic callbacks | T1071 |
| New device | unseen source MAC after freeze | T1200 |

## Workflow

- One branch per module (`feat/azure-infra`, `feat/zeek-sensor`, ...).
- Open a PR, link the issue (`Closes #N`), merge with a **merge commit**.
- Never commit `.env`, API keys, SSH keys, or large `.pcap` files.

## Progress & board

Issues, labels and the project board are generated from one manifest. The board has
three columns: **Todo / In Progress / Done**.

```bash
scripts/setup_github.sh --dry-run    # preview
scripts/setup_github.sh              # labels + milestones + issues + board (auto-sync)
scripts/board.sh --sync              # Todo/In Progress/Done from issue state
scripts/board.sh 12 doing            # move issue #12 to In Progress
scripts/progress.sh                  # progress table + kanban from GitHub Issues
scripts/progress.sh --write          # regenerate docs/PROGRESS.md
```

Column rule: `CLOSED -> Done`, `OPEN + assignee -> In Progress`, `OPEN -> Todo`.

- Live board: GitHub → Projects → **netsumon**
- Offline kanban: [`docs/PROGRESS.md`](docs/PROGRESS.md)
- Task split & difficulty: [`docs/pembagian_tugas.md`](docs/pembagian_tugas.md)
