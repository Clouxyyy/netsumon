"""Build a Wazuh CDB reputation list (ip:desc) from cached threat-intel snapshots.

Owner: Member 5.

Usage:
    python3 threat-intel/build_cdb.py
    python3 threat-intel/build_cdb.py --snapshots threat-intel/snapshots --out siem/wazuh/alienvault-reputation
"""
import argparse
import json
from pathlib import Path

DEFAULT_SNAPSHOTS = Path(__file__).with_name("snapshots")
DEFAULT_OUT = Path(__file__).resolve().parent.parent / "siem" / "wazuh" / "alienvault-reputation"


def _describe(record):
    parts = ["malicious" if record.get("malicious") else "clean"]
    for item in record.get("results", []):
        src = item.get("source")
        if not item.get("ok"):
            continue
        if src == "otx":
            parts.append(f"otx_pulses={item.get('pulses', 0)}")
        elif src == "abuseipdb":
            parts.append(f"abuse_score={item.get('score', 0)}")
    return ";".join(parts)


def build_cdb(snapshot_dir=DEFAULT_SNAPSHOTS, out_path=DEFAULT_OUT, include_clean=False):
    snapshot_dir = Path(snapshot_dir)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    entries = []
    if snapshot_dir.exists():
        for file_path in sorted(snapshot_dir.glob("*.json")):
            record = json.loads(file_path.read_text(encoding="utf-8"))
            ip = record.get("ip") or file_path.stem
            if not include_clean and not record.get("malicious"):
                continue
            entries.append(f"{ip}:{_describe(record)}")

    content = "\n".join(entries) + ("\n" if entries else "")
    out_path.write_text(content, encoding="utf-8")
    return entries


def main():
    parser = argparse.ArgumentParser(prog="threat_intel.build_cdb")
    parser.add_argument("--snapshots", default=str(DEFAULT_SNAPSHOTS))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--include-clean", action="store_true")
    args = parser.parse_args()

    entries = build_cdb(args.snapshots, args.out, include_clean=args.include_clean)
    print(f"wrote {len(entries)} CDB entries -> {args.out}")


if __name__ == "__main__":
    main()
