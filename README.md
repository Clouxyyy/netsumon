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

## Quick start (local, no Azure yet)

```bash
# create .env yourself (never commit it); see threat-intel/README.md
python3 -m engine.cli ingest --conn tests/sample/conn.log --dns tests/sample/dns.log
python3 -m engine.cli baseline --freeze
python3 -m engine.cli detect
```

The engine is stdlib-only Python 3.10+ (sqlite3 + json). No pip install needed.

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
