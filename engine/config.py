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

BEACON_MIN_CONNS = _int("BEACON_MIN_CONNS", 20)
BEACON_CV_MAX = _float("BEACON_CV_MAX", 0.2)

COOLDOWN_SECONDS = _int("COOLDOWN_SECONDS", 900)

# With Zeek attached to the router namespace a packet is seen twice when the
# router NATs it: once with the real client IP and once with the router's own
# zone IP. Those post-NAT copies would duplicate alerts, so they are skipped.
IGNORE_SRC_IPS = {
    ip.strip() for ip in os.environ.get(
        "NETSUMON_IGNORE_SRC_IPS", "10.10.1.2,10.10.2.2,10.10.3.2,10.10.4.2"
    ).split(",") if ip.strip()
}

ATTACK_MAP = {
    "night_upload": "T1041",
    "dns_smuggling": "T1048.003",
    "beaconing": "T1071",
    "new_device": "T1200",
}
