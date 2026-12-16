# Pembagian Tugas 6 Anggota — Network Flow Watch

Dokumen ini mengikat **siapa mengerjakan apa**, **file mana yang jadi miliknya**, dan
**rencana commit** agar kontribusi di `git log` + contrib graph terbaca **adil dan nyata**.

> Aturan emas: **jangan** commit atas nama orang lain, **jangan** satu commit raksasa di
> akhir, dan **jangan** commit kosong hanya untuk menambah kotak hijau. Dosen membaca
> `git log` — yang dinilai adalah isi commit, bukan jumlahnya.

---

## 1. Peta kepemilikan file (sudah ada di repo)

| Anggota | Peran | File/folder miliknya | Branch |
| :--- | :--- | :--- | :--- |
| **M1** | Azure Infra & Network | `docker-compose.yml`, `infra/` | `feat/azure-infra` |
| **M2** | Network Sensor | `sensor/` | `feat/zeek-sensor` |
| **M3** | Baseline & Anomaly Engine | `engine/` | `feat/anomaly-engine` |
| **M4** | Dashboard & Alerting | `siem/` | `feat/dashboard-siem` |
| **M5** | Threat Intel & ATT&CK | `threat-intel/` | `feat/threat-intel` |
| **M6** | Simulation, Testing & Docs | `tests/`, `docs/` | `feat/sim-and-docs` |

**Milik bersama (wajib review berpasangan):**
- `docs/security-policy.md` → M6 + M3
- `README.md` → M6 (+ pemilik repo)
- `.github/CODEOWNERS` → ganti `@member1..@member6` dengan handle GitHub asli.

---

## 2. Tugas rinci per anggota (dengan commit yang direncanakan)

**Jumlah commit tidak dibatasi** — bebas berapa pun. Yang dinilai bukan jumlah commit,
melainkan **isi dan keterkaitannya**. Commit boleh banyak (commit kecil per langkah) atau
sedikit (per fitur utuh), asal:
- setiap commit berisi perubahan **nyata** yang bisa dijelaskan pemiliknya,
- pesan deskriptif (*Conventional Commits*),
- tersebar wajar sepanjang pengerjaan, bukan seluruhnya di menit terakhir.

Commit di bawah hanyalah **contoh urutan yang wajar**, bukan target jumlah. Tambah/kurangi
sesuai kebutuhan. Wajib tetap: **≥1 PR** + **≥1 review** per anggota.

### M1 — Azure Infra & Network (`feat/azure-infra`)
**Deliverable:** VM Azure hidup, 4 zona + router jalan, sensor bisa melihat trafik.

Tugas:
1. Buat VM `B2s` (plain Ubuntu), catat IP + cara Stop/Deallocate.
2. Lengkapi `docker-compose.yml`: 4 network, container `router` (IP forwarding + NAT).
3. Tulis `infra/README.md`: cara `docker compose up`, cek `ip route`, tes ping antar-zona.
4. Pastikan NTP aktif (`chrony`) dan dokumentasikan.
5. Tulis `infra/notes.md`: **mekanisme sensor di Docker** + blind spot intra-zona.

Commit:
```
feat(infra): add four-zone docker networks and router container
feat(infra): enable ip forwarding and masquerade on router
docs(infra): document deploy, resize and deallocate steps
fix(infra): keep zeek attached to every zone bridge
docs(infra): record sensor blind spot for intra-zone traffic
```

**Harus bisa menjelaskan:** kenapa `sudo shutdown` tidak menghentikan billing, kenapa
sensor di router tidak melihat trafik intra-zona.

---

### M2 — Network Sensor (`feat/zeek-sensor`)
**Deliverable:** `conn.log` + `dns.log` JSON asli dari trafik lab.

Tugas:
1. Lengkapi `sensor/local.zeek` (JSON, rotasi, policy DNS).
2. Tulis `sensor/README.md`: cara jalan, cek log, contoh baris JSON.
3. Validasi field: `orig_bytes`, `id.orig_h`, `orig_l2_addr`, `query`.
4. Dokumentasikan rotasi log + estimasi disk.
5. Simpan contoh log kecil ke `sensor/samples/` (bukan pcap).

Commit:
```
feat(sensor): enable json logging for conn.log and dns.log
feat(sensor): load dns external-name policy
docs(sensor): explain log rotation and disk budget
test(sensor): verify orig_l2_addr present in conn.log
docs(sensor): add sample conn/dns lines
```

**Harus bisa menjelaskan:** arti tiap kolom yang dipakai engine.

---

### M3 — Baseline & Anomaly Engine (`feat/anomaly-engine`)
**Deliverable:** 4 detektor akurat + baseline freeze + dedup.

Tugas:
1. Review/rapikan `engine/` (sudah ada kerangka; **kembangkan**, jangan hanya commit ulang).
2. Perbaiki/pertajam `detect.py`: threshold, dedup, output JSON.
3. Tambah unit test `tests/test_engine.py` untuk tiap detektor.
4. Tulis `engine/README.md`: cara ingest → baseline → detect.
5. Pastikan tidak false-positive pada data normal (`tests/sample/*.normal.log`).

Commit:
```
feat(engine): add flow store and baseline freeze
feat(engine): implement four detectors with numeric thresholds
feat(engine): dedup alerts per rule/src/dst window
test(engine): cover night upload and beaconing detectors
docs(engine): document ingest-baseline-detect flow
```

**Harus bisa menjelaskan:** rumus CV beaconing, entropi DNS, kenapa pakai MAC.

---

### M4 — Dashboard & Alerting (`feat/dashboard-siem`)
**Deliverable:** dashboard *who-talks-to-whom* + alert + triage note.

Tugas:
1. **Hari 1 putuskan:** Opsi 1 (Loki+Grafana+ntopng) atau Opsi 2 (Wazuh). Catat alasannya.
2. Opsi 2: pakai `siem/wazuh/local_rules.xml` + CDB list. Opsi 1: import `alerts.jsonl` ke Loki.
3. Buat panel: top talkers, byte per zona, alert terbaru, tren baseline vs aktual.
4. Tulis `siem/README.md`: langkah setup + screenshot.
5. Definisikan format *triage note* (kolom: alert, verdict, alasan, ATT&CK, TI).

Commit:
```
feat(siem): choose option 2 wazuh and document why
feat(siem): add threat-intel rule 100100 with cdb lookup
feat(siem): add who-talks-to-whom dashboard panel
docs(siem): document triage note format
docs(siem): add setup screenshots
```

**Harus bisa menjelaskan:** kenapa Loki/Grafana butuh ntopng untuk graf alur.

---

### M5 — Threat Intel & ATT&CK (`feat/threat-intel`)
**Deliverable:** enrichment IP + snapshot + label ATT&CK.

Tugas:
1. Pakai `threat-intel/enrich.py` (sudah ada). Uji `--ip 8.8.8.8` tanpa key → harus *degrade*, bukan crash.
2. Buat **snapshot** hasil lookup ke `threat-intel/snapshots/` (jangan commit key).
3. Tambah skrip `threat-intel/build_cdb.py`: snapshot → CDB list untuk Wazuh.
4. Tulis `threat-intel/README.md`: cara isi `.env`, rate limit, snapshot sebelum demo.
5. Lengkapi tabel ATT&CK di `docs/panduan_lengkap...md` bila perlu.
6. **Bantuan ke M3 (penyeimbangan):** tulis `tests/test_engine.py` untuk tiap detektor dan
   validasi label ATT&CK pada alert.

Commit:
```
feat(threat-intel): add otx and abuseipdb enrichment with cache
feat(threat-intel): build wazuh cdb list from snapshot
test(threat-intel): degrade gracefully without api key
docs(threat-intel): document env vars and rate limits
docs(threat-intel): map alerts to att&ck techniques
```

**Harus bisa menjelaskan:** beda data/information/intelligence; kenapa snapshot.

---

### M6 — Simulation, Testing & Docs (`feat/sim-and-docs`)
**Deliverable:** skrip simulasi 4 kartu, validasi TP/FP, laporan PDF.

Tugas:
1. Pakai `tests/gen_sample.py` (sudah ada) sebagai fixture; buat skrip **live**: `tests/cards/night_upload.sh`, `dns_smuggling.py`, `beaconing.sh`, `new_device.sh`.
2. Tulis `docs/security-policy.md` (sudah ada kerangka) → lengkapi ambang + ekspektasi.
3. Buat `tests/README.md`: urutan learning → freeze → kartu.
4. Validasi: tiap kartu menghasilkan **tepat 1** alert, isi tabel bukti.
5. Susun laporan PDF di `docs/report/`.
6. **Bantuan ke M1 (penyeimbangan):** tulis `infra/README.md`, langkah Stop/Deallocate,
   dan kumpulkan screenshot infra.

Commit:
```
test(sim): add live card scripts for four scenarios
docs(policy): finalize detection thresholds and expected verdicts
test(sim): validate one alert per card
docs(report): draft report structure with evidence table
docs(report): add screenshots and log excerpts
```

**Harus bisa menjelaskan:** kenapa baseline harus di-freeze sebelum kartu.

---

## 3. Matriks kerja per hari (agar commit tersebar, bukan menumpuk)

| Hari | M1 | M2 | M3 | M4 | M5 | M6 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Senin** | VM + compose | `local.zeek` | store + baseline | pilih opsi | enrich.py | gen_sample + policy |
| **Selasa** | router + notes | JSON validasi | 4 detektor + test | dashboard | snapshot + cdb | skrip kartu |
| **Rabu** | integrasi + NTP | sample log | dedup + fix | triage note | ATT&CK | validasi + PDF |

> Jumlah commit **tidak dipatok**. Matriks ini hanya memastikan kerja tersebar di tiga hari
> (bukan menumpuk di hari terakhir), apa pun jumlah commit tiap orang.

---

## 4. Rating kesulitan & penyeimbangan beban

Skala 1–5 (5 = paling sulit). "Risiko" = seberapa sering membuat demo gagal.

| # | Peran | Teknis | Waktu | Risiko | Debug | **Rata-rata** | Beban |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **M1** | Azure Infra & Network | 3 | 4 | **5** | 4 | **4.0** | Berat |
| **M2** | Network Sensor (Zeek) | 3 | 3 | 4 | **5** | **3.8** | Sedang-berat |
| **M3** | Baseline & Anomaly Engine | **5** | **5** | 4 | 4 | **4.5** | **Paling berat** |
| **M4** | Dashboard & Alerting | 3 | **5** | 3 | 3 | **3.5** | Sedang |
| **M5** | Threat Intel & ATT&CK | 2 | 3 | 2 | 2 | **2.3** | **Paling ringan** |
| **M6** | Simulation, Testing & Docs | 3 | **5** | 3 | 3 | **3.5** | Sedang |

**Alasan singkat:**
- **M3 paling berat:** logika deteksi (entropi DNS, CV beaconing, threshold, dedup) + harus
  lolos uji tanpa false-positive. Ini inti nilai *Accuracy*.
- **M1 risiko tertinggi:** kalau Docker networking/forwarding salah, **semua** anggota
  terhambat, dan gejalanya menipu ("tampak jalan" tapi sensor buta).
- **M2 debug tertinggi:** `orig_l2_addr` kadang kosong dan format JSON Zeek beda antar versi.
- **M5 paling ringan:** enrichment API + snapshot, sedikit logika.

**Penyeimbangan yang disepakati:**
1. **M5 membantu M3** — ikut menulis unit test detektor (`tests/test_engine.py`) dan
   memvalidasi label ATT&CK. M5 yang paling senggang, jadi menyerap sebagian beban M3.
2. **M6 membantu M1** — dokumentasi infra (`infra/README.md`, screenshot, catatan
   Stop/Deallocate). M6 kuat di docs.
3. **Opsi dashboard menentukan beban M4:**
   - **Opsi 1 (Loki+Grafana+ntopng):** M4 ≈ **3.0** (ringan, cepat, cukup `B2s`).
   - **Opsi 2 (Wazuh):** M4 ≈ **4.0** (sesuai slide, CDB bawaan, butuh `B2ms`, setup lebih lama).

> Kalau M4 memilih **Opsi 2 (Wazuh)**, kurangi beban tambahan M4 dengan memberi M5 tugas
> CDB list (sudah termasuk di lingkup M5). Ini menjaga total beban tetap seimbang.

---

## 5. Aturan kolaborasi yang dinilai (poin Subjective 15)

1. **Setiap PR punya reviewer berbeda.** Pasangan review:
   - M1 ↔ M2 (infra–sensor), M3 ↔ M5 (engine–threat-intel), M4 ↔ M6 (dashboard–docs).
2. **Setiap anggota membuka ≥1 Issue** dan menutupnya lewat PR (`Closes #N`).
3. **Jangan push langsung ke `main`.** Merge pakai *merge commit*.
4. **Identitas git benar** (`git config user.name/email` = akun GitHub masing-masing).
5. **Commit di jam kerja wajar** dan pesannya deskriptif — hindari banyak commit identik di menit yang sama.
6. **Satu commit = satu perubahan logis.** Jangan campur infra + engine dalam satu commit.

### Setup GitHub Projects (dibuat M1 di Hari 1)
- Kolom: `Backlog → In Progress → Review → Done`.
- Label: `infra`, `sensor`, `engine`, `siem`, `threat-intel`, `tests`, `docs`.
- Milestone: `Senin`, `Selasa`, `Rabu`, `Demo`.
- Setiap kartu = satu Issue yang di-assign ke satu orang.

**Otomatis:** semua label, milestone, 43 issue, dan board dibuat dari satu manifest:
```bash
scripts/setup_github.sh --dry-run   # lihat rencana
scripts/setup_github.sh             # buat semuanya (idempotent) + sync kolom
scripts/board.sh --sync             # Todo / In Progress / Done dari state issue
scripts/board.sh 12 doing           # pindahkan issue #12 ke In Progress
scripts/progress.sh --write         # perbarui docs/PROGRESS.md (kanban)
```
Isi handle GitHub asli di `MEMBER_HANDLES` (dalam `scripts/setup_github.sh`) agar issue
langsung ter-assign.

**Kolom board:** `Todo` (OPEN, tanpa assignee) → `In Progress` (OPEN, ada assignee) →
`Done` (CLOSED). Lihat papan lokal di `docs/PROGRESS.md`.

---

## 6. Yang **tidak** boleh dilakukan (bisa dianggap curang)

- Commit atas nama anggota lain / pakai `--author` orang lain.
- Commit file kosong/whitespace berulang untuk menggelembungkan grafik.
- Force-push yang menghapus riwayat orang lain.
- Commit `.env`, API key, SSH key, atau `.pcap` besar.
- Satu orang mengerjakan modul orang lain lalu di-*copy* tanpa jejak PR.

---

## 7. Checklist sebelum submit (Kamis siang)

- [ ] 6 anggota punya commit di folder miliknya masing-masing.
- [ ] Semua PR ter-*merge* dengan merge commit + `Closes #N`.
- [ ] `CODEOWNERS` sudah pakai handle asli.
- [ ] `git log --author="<nama>" --oneline` tiap anggota menunjukkan kerja nyata.
- [ ] `docs/security-policy.md` final dan cocok dengan `engine/config.py`.
- [ ] Laporan PDF ada di `docs/report/`.
- [ ] Repo meng-invite `Arrizki16`.
