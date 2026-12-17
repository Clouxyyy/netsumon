#!/usr/bin/env python3
"""auto_triage.py — isi field `triage` pada alerts.jsonl dari policy/zones.yaml.

Kenapa terpisah dari engine:
    engine hanya *mendeteksi*. Kalau engine juga memutuskan verdict-nya sendiri,
    penilaian Accuracy menjadi melingkar (alat menilai temuannya sendiri).
    Skrip ini adalah lapisan triage otomatis: menerapkan matriks
    `(rule, src_zone, dst_zone)` dari policy ke setiap alert.

Pemakaian:
    python3 tools/auto_triage.py data/alerts.jsonl                    # lihat saja
    python3 tools/auto_triage.py data/alerts.jsonl --write            # tulis verdict
    python3 tools/auto_triage.py data/alerts.jsonl --write --notes docs/evidence/triage-notes.md
    python3 tools/auto_triage.py data/alerts.jsonl --policy policy/zones.yaml

Hanya field `triage` yang diubah di JSON (validator menolak field tambahan).
Alasan verdict ditulis ke layar dan opsional ke berkas catatan.

Kode keluar:
    0  semua alert dapat verdict
    1  ada alert yang tidak cocok dengan matriks (perlu diperiksa manual)
    2  berkas/policy tidak bisa dibaca
"""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

# --- Pembaca YAML minimal ---------------------------------------------------
# policy/zones.yaml memakai bentuk sederhana: peta skalar->daftar dan daftar
# flow-dict. PyYAML tidak tersedia di image engine, jadi dibaca sendiri.

_TAG_RE = re.compile(r"^\s*(?P<key>[A-Za-z_]+):\s*(?P<rest>.*)$")


def _split_flow_items(text):
    """Pecah isi {...} menjadi potongan 'key: value', menghormati kutip."""
    items, buf, quote = [], [], None
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch == ",":
            items.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        items.append("".join(buf))
    return [i.strip() for i in items if i.strip()]


def _parse_flow_dict(text):
    body = text.strip()
    if body.startswith("{"):
        body = body[1:]
    if body.endswith("}"):
        body = body[:-1]
    out = {}
    for item in _split_flow_items(body):
        if ":" not in item:
            continue
        key, value = item.split(":", 1)
        out[key.strip()] = _coerce(value.strip())
    return out


def _coerce(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    low = value.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_coerce(v.strip()) for v in inner.split(",") if v.strip()]
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def load_policy(path):
    """Ambil `zones`, `default_public_zone`, dan `triage_matrix` dari YAML."""
    text = Path(path).read_text(encoding="utf-8")
    zones, matrix = {}, []
    default_public = "internet"
    section = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith((" ", "\t")):
            section = raw.split(":", 1)[0].strip()
            continue
        line = raw.strip()
        if section == "zones" and line.startswith(tuple("abcdefghijklmnopqrstuvwxyz")):
            m = _TAG_RE.match(raw)
            if m:
                zones[m.group("key")] = _coerce(m.group("rest"))
        elif section == "triage_matrix" and line.startswith("-"):
            payload = line[1:].strip()
            if payload.startswith("{"):
                matrix.append(_parse_flow_dict(payload))
        elif section in ("default_public_zone", None) and ":" in line and section is None:
            pass
        if raw.startswith("default_public_zone:"):
            default_public = raw.split(":", 1)[1].strip() or default_public
    return {"zones": zones, "triage_matrix": matrix, "default_public_zone": default_public}


# --- Zona ------------------------------------------------------------------

def build_networks(zones):
    nets = []
    for name, cidrs in zones.items():
        if isinstance(cidrs, str):
            cidrs = [cidrs]
        for cidr in cidrs or []:
            try:
                nets.append((name, ipaddress.ip_network(str(cidr), strict=False)))
            except ValueError:
                continue
    return nets


def zone_of(ip, nets, default="unknown"):
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return default
    for name, net in nets:
        if addr in net:
            return name
    return default


def resolver_zone(policy, nets, alert):
    """Domain pada port 53 tetap dikirim ke resolver lab, yang berada di DMZ.

    Alert DNS menyimpan *domain* di field dst, bukan IP resolver, sehingga
    pemetaan zona naif akan gagal. Resolver default lab adalah 172.16.10.53;
    zona ditentukan dari alamat itu.
    """
    for candidate in ("172.16.10.53",):
        z = zone_of(candidate, nets, default="")
        if z:
            return z
    return policy.get("default_public_zone", "internet")


# --- Pencocokan matriks ----------------------------------------------------

def match_row(matrix, rule, src_zone, dst_zone):
    """Cari baris paling spesifik: rule cocok, src cocok, dst cocok/any."""
    best, best_score = None, -1
    for row in matrix:
        r = row.get("rule")
        if r != rule and r != "*":
            continue
        if row.get("src_zone") not in (src_zone, "*", "any"):
            continue
        if row.get("dst_zone") not in (dst_zone, "*", "any"):
            continue
        score = 0
        if r == rule:
            score += 2
        if row.get("src_zone") == src_zone:
            score += 1
        if row.get("dst_zone") == dst_zone:
            score += 1
        if score > best_score:
            best, best_score = row, score
    return best


def classify(alert, policy, nets):
    rule = alert.get("rule", "")
    src_zone = zone_of(alert.get("src"), nets)
    if alert.get("dst_port") == 53 and not _is_ip(alert.get("dst")):
        dst_zone = resolver_zone(policy, nets, alert)
    else:
        dst_zone = zone_of(alert.get("dst"), nets, policy.get("default_public_zone", "unknown"))

    row = match_row(policy["triage_matrix"], rule, src_zone, dst_zone)
    if row is None:
        return {
            "verdict": None,
            "src_zone": src_zone,
            "dst_zone": dst_zone,
            "note": "tidak ada baris matriks untuk (rule, src_zone, dst_zone) ini",
        }
    # expected_alert true  -> alert memang seharusnya muncul -> true_positive
    # expected_alert false -> alert seharusnya diam             -> false_positive
    return {
        "verdict": "true_positive" if row.get("expected_alert") else "false_positive",
        "src_zone": src_zone,
        "dst_zone": dst_zone,
        "note": row.get("note", ""),
    }


def _is_ip(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


# --- Pelaporan -------------------------------------------------------------

def coverage(policy, alerts, nets):
    """Konteks expected_alert:true yang tidak menghasilkan alert = kandidat FN."""
    present = set()
    for a in alerts:
        r = classify(a, policy, nets)
        present.add((a.get("rule"), r["src_zone"], r["dst_zone"]))
    missing = []
    for row in policy["triage_matrix"]:
        if not row.get("expected_alert"):
            continue
        if row.get("rule") == "*":
            continue
        key = (row.get("rule"), row.get("src_zone"), row.get("dst_zone"))
        if key not in present:
            missing.append(row)
    return missing


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="auto_triage",
        description="Isi field triage pada alerts.jsonl dari policy/zones.yaml")
    parser.add_argument("alerts", type=Path)
    parser.add_argument("--policy", type=Path,
                        default=Path(__file__).resolve().parent.parent / "policy" / "zones.yaml")
    parser.add_argument("--write", action="store_true",
                        help="tulis verdict ke alerts.jsonl (tanpa ini hanya melihat)")
    parser.add_argument("--notes", type=Path, default=None,
                        help="tulis catatan triage (markdown) ke berkas ini")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
    except OSError as exc:
        print(f"tidak bisa membaca policy: {exc}", file=sys.stderr)
        return 2
    if not policy["triage_matrix"]:
        print("policy tidak punya triage_matrix", file=sys.stderr)
        return 2
    nets = build_networks(policy["zones"])

    try:
        lines = [l for l in args.alerts.read_text(encoding="utf-8").splitlines() if l.strip()]
    except OSError as exc:
        print(f"tidak bisa membaca alerts: {exc}", file=sys.stderr)
        return 2

    alerts, unresolved, notes = [], 0, []
    for line in lines:
        alert = json.loads(line)
        result = classify(alert, policy, nets)
        if result["verdict"] is None:
            unresolved += 1
            alert["triage"] = "pending"
        else:
            alert["triage"] = result["verdict"]
        alerts.append(alert)
        notes.append((alert, result))

    if not args.quiet:
        header = f"{'RULE':<14}{'SUMBER':<22}{'ZONA SRC':<9}{'ZONA DST':<10}{'VERDICT':<14}ALASAN"
        print(header)
        print("-" * len(header))
        for alert, result in notes:
            print(f"{alert.get('rule',''):<14}{alert.get('src',''):<22}"
                  f"{result['src_zone']:<9}{result['dst_zone']:<10}"
                  f"{result['verdict'] or 'BELUM':<14}{result['note'][:58]}")
        tp = sum(1 for _, r in notes if r["verdict"] == "true_positive")
        fp = sum(1 for _, r in notes if r["verdict"] == "false_positive")
        print()
        print(f"total={len(notes)}  true_positive={tp}  false_positive={fp}  "
              f"belum_diputuskan={unresolved}")
        missing = coverage(policy, alerts, nets)
        if missing:
            print("konteks yang HARUS menembak tapi tidak ada alert-nya "
                  "(kandidat false negative / belum diuji):")
            for row in missing:
                print(f"  - {row.get('rule')} {row.get('src_zone')} -> {row.get('dst_zone')}")

    if args.notes:
        args.notes.parent.mkdir(parents=True, exist_ok=True)
        with args.notes.open("w", encoding="utf-8") as handle:
            handle.write("# Catatan triage otomatis\n\n")
            handle.write("Dihasilkan `tools/auto_triage.py` dari `policy/zones.yaml`.\n\n")
            handle.write("| Waktu | Rule | Sumber | Tujuan | ATT&CK | Verdict | Alasan |\n")
            handle.write("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
            for alert, result in notes:
                dst = f"{alert.get('dst')}:{alert.get('dst_port')}"
                handle.write(f"| {alert.get('time')} | {alert.get('rule')} | "
                             f"{alert.get('src')} | {dst} | {alert.get('attck')} | "
                             f"{result['verdict'] or 'pending'} | {result['note']} |\n")
        if not args.quiet:
            print(f"\ncatatan ditulis ke {args.notes}")

    if args.write:
        # PERINGATAN: menulis ulang berkas yang sedang di-tail Promtail dapat
        # menghasilkan baris terpotong di Loki (error 500 JSONParserErr).
        # Engine sudah mengisi triage saat menulis alert, jadi --write hanya
        # diperlukan untuk berkas lama atau di luar lab yang Promtail-nya mati.
        print("PERINGATAN: --write menulis ulang berkas; pastikan Promtail "
              "tidak sedang men-tail berkas ini.", file=sys.stderr)
        args.alerts.write_text(
            "\n".join(json.dumps(a, ensure_ascii=False) for a in alerts) + "\n",
            encoding="utf-8")
        if not args.quiet:
            print(f"verdict ditulis ke {args.alerts}")

    return 2 if unresolved else 0


if __name__ == "__main__":
    raise SystemExit(main())