import os
from zoneinfo import ZoneInfo


def _int(name, default):
    return int(os.environ.get(name, default))


def _float(name, default):
    return float(os.environ.get(name, default))


# Zeek timestamps are UTC epochs. Work hours are a local-time policy, so they are
# evaluated in this zone regardless of the host clock (Azure VMs and CI run in UTC).
TIMEZONE = ZoneInfo(os.environ.get("NETSUMON_TZ", "Asia/Jakarta"))

WORK_START = _int("WORK_START", 6)
WORK_END = _int("WORK_END", 22)

NIGHT_MIN_BYTES = _int("NIGHT_MIN_BYTES", 20 * 1024 * 1024)
UPLOAD_FACTOR = _float("UPLOAD_FACTOR", 3.0)

DNS_LABEL_MAX = _int("DNS_LABEL_MAX", 50)
DNS_ENTROPY_MAX = _float("DNS_ENTROPY_MAX", 3.5)
DNS_RATE_MAX = _int("DNS_RATE_MAX", 50)
DNS_WINDOW = _int("DNS_WINDOW", 300)

# Public suffixes made of two labels. Without them "mail.its.ac.id" collapses to
# "ac.id" and every Indonesian campus shares one DNS rate counter. Not a full
# Public Suffix List; extend with NETSUMON_EXTRA_SUFFIXES="a.b,c.d".
MULTI_LABEL_SUFFIXES = {
    "ac.id", "co.id", "go.id", "or.id", "web.id", "my.id", "sch.id", "net.id",
    "mil.id", "biz.id", "desa.id", "ponpes.id",
    "co.uk", "ac.uk", "org.uk", "gov.uk", "com.au", "net.au", "co.jp", "com.sg",
    "com.my", "com.br", "co.in", "co.kr", "com.cn",
} | {s.strip().lower() for s in os.environ.get("NETSUMON_EXTRA_SUFFIXES", "").split(",") if s.strip()}

# The sensor mirrors rtr ingress, so a DNS query appears twice: once from the
# client to the lab resolver, once from the resolver to the upstream server.
# Counting both would alert with the resolver as the source, which is wrong
# attribution; the client-side copy is always the one to keep.
DNS_IGNORE_SRC = {
    ip.strip() for ip in os.environ.get("NETSUMON_DNS_IGNORE_SRC", "172.16.10.53").split(",")
    if ip.strip()
}

# Infrastructure addresses that show up as `orig_h` only because the mirror sees
# router/resolver traffic that the host itself originated. They are not devices,
# so they must never raise `new_device`. Comma separated.
NEW_DEVICE_IGNORE_SRC = {
    ip.strip() for ip in os.environ.get(
        "NETSUMON_NEW_DEVICE_IGNORE_SRC",
        "10.255.0.1,10.255.0.2,10.255.255.2,10.255.255.10,10.255.255.30,"
        "10.255.255.254,172.16.10.1,172.16.10.53,172.16.20.1,192.168.10.1,"
        "203.0.113.1",
    ).split(",") if ip.strip()
}

# Optional allowlist of endpoint prefixes. Empty = every non-infrastructure
# source is eligible (the default for the sample data and for CI).
NEW_DEVICE_PREFIXES = tuple(
    p.strip() for p in os.environ.get("NETSUMON_NEW_DEVICE_PREFIXES", "").split(",")
    if p.strip()
)

BEACON_MIN_CONNS = _int("BEACON_MIN_CONNS", 20)
# Sliding window in seconds for beaconing evaluation (see engine/detect.py).
BEACON_WINDOW = _int("BEACON_WINDOW", 3600)
BEACON_CV_MAX = _float("BEACON_CV_MAX", 0.2)

# Destination ports that are routine, not C2. DNS ke resolver lab terjadi tiap
# beberapa detik dengan CV ~0 sehingga bentuknya identik dengan beaconing;
# menyaringnya per port lebih murah daripada membaca policy/zones.yaml penuh.
# Port 53 ditangani dns_smuggling, bukan beaconing.
BEACON_IGNORE_PORTS = {
    int(p.strip()) for p in os.environ.get("NETSUMON_BEACON_IGNORE_PORTS", "53,123").split(",")
    if p.strip()
}

COOLDOWN_SECONDS = _int("COOLDOWN_SECONDS", 900)

# Architecture v2 mirrors rtr ingress before NAT and before the firewall, so a
# flow appears once with its real client IP and nothing needs skipping. The
# variable is kept for deployments that still capture post-NAT (v1 style) and
# MUST be empty by default: skipping an address silently deletes evidence.
IGNORE_SRC_IPS = {
    ip.strip() for ip in os.environ.get("NETSUMON_IGNORE_SRC_IPS", "").split(",")
    if ip.strip()
}

# Ambang untuk menaikkan severity ke "critical". Dasar: hanya ketika bukti
# jauh melampaui ambang deteksi normal ATAU tujuan sudah terbukti berbahaya
# (threat intel). Tanpa salah satu, rule tetap high/medium — supaya label
# "critical" tetap berarti sesuatu dan tidak dipakai untuk memeriahkan dashboard.
CRITICAL_UPLOAD_BYTES = _int("CRITICAL_UPLOAD_BYTES", 200 * 1024 * 1024)   # 200 MiB
CRITICAL_DNS_RATE = _int("CRITICAL_DNS_RATE", 200)                        # query / DNS_WINDOW

ATTACK_MAP = {
    "night_upload": "T1041",
    "dns_smuggling": "T1048.003",
    "beaconing": "T1071",
    "new_device": "T1200",
}

# Zona per CIDR, dipakai untuk triage otomatis saat alert ditulis. Sinkron
# dengan policy/zones.yaml; disalin ke sini karena engine tidak boleh bergantung
# pada PyYAML (image hanya stdlib).
ZONE_CIDRS = {
    "internet": ("203.0.113.0/24",),
    "transit": ("10.255.0.0/29",),
    "office": ("192.168.10.0/24",),
    "dmz": ("172.16.10.0/24",),
    "data": ("172.16.20.0/24",),
    "mgmt": ("10.255.255.0/24",),
}

# Matriks triage: (rule, src_zone, dst_zone) -> expected_alert.
# expected_alert True  = konteks ini MEMANG harus memicu alert -> true_positive
# expected_alert False = konteks ini harus diam; alert muncul = false_positive
# Zona "any" dan rule "*" berlaku sebagai wildcard. Salinan dari
# policy/zones.yaml -> triage_matrix (dijaga sinkron oleh tools/test_triage.py).
TRIAGE_MATRIX = (
    ("night_upload", "office", "internet", True),
    ("night_upload", "data", "internet", True),
    ("night_upload", "internet", "any", False),
    ("dns_smuggling", "office", "dmz", True),
    ("dns_smuggling", "dmz", "internet", False),
    ("beaconing", "office", "internet", True),
    ("beaconing", "mgmt", "any", False),
    ("beaconing", "office", "dmz", False),
    ("new_device", "office", "dmz", True),
    ("new_device", "office", "internet", True),
    ("new_device", "office", "data", True),
    ("new_device", "internet", "dmz", False),
    ("new_device", "mgmt", "any", False),
    ("new_device", "dmz", "any", False),
)

# Domain DNS (port 53) dikirim ke resolver lab di DMZ, bukan ke internet.
DNS_RESOLVER_IP = "172.16.10.53"
