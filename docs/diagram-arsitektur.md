# Diagram Arsitektur — Network Flow Watch (v1 & v2)

Dokumen ini berisi diagram arsitektur untuk kedua versi desain:
- **Versi 1 (SVG):** [`diagram-arsitektur-v1.svg`](file:///home/zaro/04_KJK/netsumon/docs/diagram-arsitektur-v1.svg)
- **Versi 2 (SVG):** [`diagram-arsitektur-v2.svg`](file:///home/zaro/04_KJK/netsumon/docs/diagram-arsitektur-v2.svg)
- **Analisis & Penilaian Lengkap:** [`hasil-perbandingan.md`](file:///home/zaro/04_KJK/netsumon/docs/hasil-perbandingan.md)

---

## 1. Diagram Arsitektur v1 (`arsitektur.md`)

![Diagram Arsitektur v1](diagram-arsitektur-v1.svg)

### 1.1 Topologi & Pipeline v1 (Mermaid)

```mermaid
flowchart LR
    subgraph VM["Azure VM (Ubuntu, Docker Engine) — 4 Bridge Networks"]
        subgraph INET["internet (10.10.1.0/24 · gw .1)"]
            SINK["sink<br/>10.10.1.10<br/>:80 :443 :5201"]
        end

        subgraph DMZ["dmz (10.10.2.0/24 · gw .1)"]
            WEB["web (nginx)<br/>10.10.2.10 :80"]
        end

        subgraph DATA["data (10.10.3.0/24 · gw .1)"]
            DB["db (postgres)<br/>10.10.3.10 :5432"]
        end

        subgraph OFFICE["office (10.10.4.0/24 · gw .1)"]
            STAFF["staff (alpine)<br/>10.10.4.10<br/>DNS: 8.8.8.8"]
            NTOP["ntopng<br/>10.10.4.11 :3000"]
        end

        subgraph CHK["Choke Point (Shared Network Namespace)"]
            RT["router (alpine, privileged)<br/>.1.2 / .2.2 / .3.2 / .4.2<br/>ip_forward + MASQUERADE<br/>(Tanpa Firewall)"]
            ZK["zeek (service:router)<br/>-i any + mac-logging<br/>Header SLL · 2x NAT Copy"]
            RT -. "berbagi netns" .- ZK
        end

        subgraph PIPE["Pipeline Analitik (Belum Terisolasi di mgmt)"]
            LOGS[("sensor/logs<br/>conn.log + dns.log")]
            ENG["engine (M3)<br/>SQLite + IGNORE_SRC_IPS<br/>baseline + 4 detektor"]
            ALR["alerts.jsonl"]
            DASH["dashboard (M4) +<br/>threat-intel (M5)"]
        end
    end

    STAFF <-->|"eth1"| RT
    WEB <-->|"eth3"| RT
    DB <-->|"eth2"| RT
    RT <-->|"eth0 + SNAT"| SINK
    ZK -->|"tulis JSON"| LOGS
    LOGS --> ENG --> ALR --> DASH
```

---

## 2. Diagram Arsitektur v2 (`arsitektur-v2.md`)

![Diagram Arsitektur v2](diagram-arsitektur-v2.svg)

### 2.1 Topologi & Pemisahan Plane v2 (Mermaid)

```mermaid
flowchart LR
    subgraph VM["Azure VM (Ubuntu, Docker Engine) — 6 Segmen (gw Docker .254 / .6)"]
        subgraph DP["DATA PLANE"]
            subgraph INET["internet (203.0.113.0/24)"]
                ATK["attacker .66"]
                GOOD["inet .80 (good.test)"]
                EVIL["ext .81 (evil.test)"]
            end

            EDGE["edge<br/>203.0.113.1 / 10.255.0.2<br/>SNAT + DNAT demo<br/>(Tanpa firewall stateful)"]

            RTR["rtr (Choke Point)<br/>transit 10.255.0.1 · mgmt .2<br/>office/dmz/data .1<br/>1. tc mirred ingress → mon0<br/>2. nftables default-deny + FW-DROP"]

            subgraph OFF["office (192.168.10.0/24)"]
                STF["staff .10<br/>DNS: 172.16.10.53"]
            end

            subgraph DMZ["dmz (172.16.10.0/24)"]
                WEB["web .10 (:80/:443)"]
                DNS["dns .53 (:53)"]
            end

            subgraph DATA["data (172.16.20.0/24)"]
                DB["db .10 (:5432)"]
            end
        end

        subgraph MP["MANAGEMENT PLANE (mgmt 10.255.255.0/24 · all→mgmt DITOLAK)"]
            SEN["sensor (.10 · netns sendiri)<br/>mon0p (1 NIC, L2 MAC utuh)<br/>Zeek 9 LTS + JA4<br/>ntopng (.21) · Suricata (opsional)"]
            ENG["engine (.30)<br/>Read-only JSON → SQLite<br/>baseline + 4 detektor"]
            DASH["dashboard (.20)<br/>Triage + Threat Intel + ATT&CK"]
        end
    end

    INET <--> EDGE
    EDGE <-->|"transit 10.255.0.0/29"| RTR
    RTR <--> OFF
    RTR <--> DMZ
    RTR <--> DATA
    RTR -. "veth SPAN: mon0 → mon0p<br/>(Pre-NAT, Pre-FW, 1x copy)" .-> SEN
    RTR <-->|"operasional mgmt"| MP
    SEN -->|"conn.log / dns.log"| ENG -->|"alerts.jsonl"| DASH
```

---

## 3. Perbandingan Alur Paket (Sequence Diagram: v1 vs v2)

Perbedaan paling mendasar antara v1 dan v2 terlihat pada urutan **Mirror/Capture**, **Firewall**, dan **NAT** saat memproses paket keluar (`staff → internet`) maupun serangan masuk (`attacker → port 22`):

```mermaid
sequenceDiagram
    autonumber
    participant S as staff / attacker
    participant E as edge (khusus v2)
    participant R as router (v1) / rtr (v2)
    participant Z as Zeek Sensor

    rect rgb(255, 247, 237)
        Note over S,Z: Alur v1 — Shared Netns + NAT di Router + Tanpa Firewall
        S->>R: Paket keluar (src: 10.10.4.10)
        R-->>Z: Salinan #1 (pre-NAT, header SLL, MAC berisiko hilang)
        R->>R: iptables MASQUERADE (src → 10.10.1.2)
        R-->>Z: Salinan #2 (post-NAT, harus disaring IGNORE_SRC_IPS)
        Note over R: Tidak ada pemeriksaan firewall / drop log
    end

    rect rgb(236, 253, 245)
        Note over S,Z: Alur v2 — Out-of-Band Pre-NAT + Pre-Firewall via tc mirred
        S->>E: Paket masuk dari attacker (203.0.113.66 → :22) atau staff keluar
        E->>R: Teruskan ke rtr ingress (IP asli masih utuh)
        R-->>Z: tc mirred → mon0/mon0p (TEPAT 1 salinan, Pre-NAT, Pre-FW, MAC utuh)
        R->>R: Evaluasi nftables (policy drop)
        alt Ditolak (mis. attacker → :22)
            R--xS: DROP + log "FW-DROP" ke dmesg (Zeek tetap mencatat percobaan!)
        else Diizinkan (mis. staff → inet)
            R->>E: Teruskan ke edge
            E->>E: SNAT masquerade (203.0.113.1) ke internet
        end
    end
```
