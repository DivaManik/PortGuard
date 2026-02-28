# PortGuard — Panduan Lengkap

## TCP Connect Scan & Port Knocking Tool untuk Keamanan Jaringan

---

## Daftar Isi

1. [Tentang Proyek](#1-tentang-proyek)
2. [Struktur Folder](#2-struktur-folder)
3. [Arsitektur & Separation of Concerns](#3-arsitektur--separation-of-concerns)
4. [Algoritma TCP Connect Scan](#4-algoritma-tcp-connect-scan)
5. [Sistem Port Knocking](#5-sistem-port-knocking)
6. [Flow Kerja End-to-End](#6-flow-kerja-end-to-end)
7. [Manajemen State Client](#7-manajemen-state-client)
8. [Abstraksi Firewall](#8-abstraksi-firewall)
9. [Topologi & Setup Jaringan](#9-topologi--setup-jaringan)
10. [Panduan Testing](#10-panduan-testing)
11. [Contoh CLI & Output](#11-contoh-cli--output)
12. [Catatan Penting](#12-catatan-penting)

---

## 1. Tentang Proyek

**Judul Skripsi:**
"Implementasi Algoritma TCP Connect Scan dan Port Knocking dalam Pengembangan Aplikasi Port Scanning dan Modifikasi Port untuk Keamanan Jaringan"

**Deskripsi:**
PortGuard adalah aplikasi CLI berbasis Python yang terdiri dari dua modul utama:

1. **TCP Connect Scanner** — Memindai port TCP pada target untuk mendeteksi port yang terbuka, tertutup, atau terfilter.
2. **Port Knocking** — Sistem keamanan yang melindungi port pada router MikroTik dengan mekanisme "ketukan" port secara berurutan.

**Teknologi:**
- Python 3.10+ (hanya standard library, tanpa paket eksternal)
- Cross-platform (Windows & Linux)
- CLI-based dengan argparse
- Multi-threaded (concurrent.futures & threading)

---

## 2. Struktur Folder

```
Program/
├── main.py                          # Entry point aplikasi
├── config/
│   └── settings.py                  # Konstanta & konfigurasi default
├── cli/
│   ├── app.py                       # Orchestrator (dispatch subcommand)
│   ├── arguments.py                 # Definisi argumen CLI (argparse)
│   └── display.py                   # Fungsi tampilan (banner, progress, hasil)
├── core/
│   ├── scanner/
│   │   ├── models.py                # Data model scanner (PortStatus, ScanTarget, dll)
│   │   └── tcp_connect.py           # Implementasi TCP Connect Scan
│   └── knocking/
│       ├── models.py                # Data model knocking (KnockStatus, KnockSequence, dll)
│       ├── firewall.py              # Abstraksi firewall (iptables, netsh, MikroTik)
│       ├── sequence_manager.py      # State tracking per-client (thread-safe)
│       ├── knock_server.py          # Server port knocking (multi-threaded)
│       └── knock_client.py          # Client pengirim knock sequence
├── utils/
│   ├── network.py                   # Utilitas jaringan (resolve_host, parse_ports)
│   └── timer.py                     # Context manager untuk pengukuran waktu
├── tests/
│   ├── test_tcp_connect.py          # Unit test scanner
│   ├── test_network.py              # Unit test utilitas jaringan
│   └── test_knocking.py             # Unit test port knocking
└── docs/
    └── PANDUAN_PORTGUARD.md         # Dokumen ini
```

---

## 3. Arsitektur & Separation of Concerns

Proyek ini menerapkan prinsip **Separation of Concerns** — setiap folder punya tanggung jawab yang terpisah:

| Folder | Tanggung Jawab |
|--------|----------------|
| `cli/` | Antarmuka pengguna (parsing argumen, tampilan, alur kerja) |
| `core/` | Logika inti (scanning, knocking) — tidak tahu tentang CLI |
| `config/` | Konstanta dan konfigurasi default |
| `utils/` | Utilitas umum yang dipakai di berbagai modul |
| `tests/` | Unit test untuk semua modul |

**Kenapa tidak dicampur?**

Dengan pemisahan ini:
- **Mudah di-test** — Unit test bisa menguji logika inti tanpa berurusan dengan CLI
- **Mudah dipakai ulang** — `TCPConnectScanner` dan `KnockServer` bisa dipanggil dari CLI, GUI, web API, atau test
- **Mudah di-maintain** — Perubahan tampilan tidak mempengaruhi logika scanning

Contoh: `TCPConnectScanner` bisa dipanggil dari mana saja:

```python
# Dari CLI
scanner.scan(target, on_progress=print_progress)

# Dari unit test (tanpa UI)
scanner.scan(target)

# Dari GUI (jika ada di masa depan)
scanner.scan(target, on_progress=update_progress_bar)
```

---

## 4. Algoritma TCP Connect Scan

### 4.1 Prinsip Dasar: TCP Three-Way Handshake

Setiap koneksi TCP normal melewati 3 langkah:

```
Client              Target
  │── SYN ──────────▶│       (1) "Saya mau connect"
  │◀── SYN-ACK ──────│       (2) "Oke, silakan"
  │── ACK ──────────▶│       (3) "Terima kasih, terhubung"
```

Scanner kita **mencoba handshake ini ke setiap port**, lalu melihat hasilnya.

### 4.2 Algoritma Per Port

```
1. Buat socket TCP      →  socket(AF_INET, SOCK_STREAM)
2. Set timeout           →  sock.settimeout(1.0)
3. Coba connect          →  sock.connect_ex((ip, port))
4. Evaluasi hasil:
```

| Hasil | Status | Artinya |
|-------|--------|---------|
| `errno == 0` | **OPEN** | Handshake berhasil, port menerima koneksi |
| `errno != 0` | **CLOSED** | Target kirim RST (menolak koneksi) |
| `socket.timeout` | **FILTERED** | Tidak ada respon (kemungkinan diblokir firewall) |
| `OSError` | **CLOSED** | Error jaringan (host unreachable, dll) |

### 4.3 Concurrency (Multi-threading)

Scanning dilakukan secara paralel menggunakan `ThreadPoolExecutor`:

```
ThreadPoolExecutor(max_workers=100)
    ├── Thread 1  → scan port 1
    ├── Thread 2  → scan port 2
    ├── Thread 3  → scan port 3
    ├── ...
    └── Thread 100 → scan port 100
    (selesai 1 → langsung ambil port 101, dst)
```

- Default **100 thread paralel** — 100 port diperiksa bersamaan
- Hasil dikumpulkan via `as_completed()` — tidak perlu menunggu urutan
- Di akhir, hasil di-sort berdasarkan nomor port

### 4.4 Kenapa TCP Connect Scan?

| Keunggulan | Penjelasan |
|------------|-----------|
| Tidak perlu root/admin | Pakai `connect()` biasa, bukan raw socket |
| Cross-platform | Berjalan sama di Windows & Linux |
| Reliable | Full handshake = hasil akurat |
| Mudah dipahami | Cocok untuk skripsi |

Kelemahan: lebih lambat dari SYN scan dan meninggalkan log di server target (karena koneksi penuh terbentuk).

---

## 5. Sistem Port Knocking

### 5.1 Konsep

Port knocking adalah mekanisme keamanan dimana:
1. Semua port yang dilindungi **diblokir oleh firewall**
2. Untuk membuka port, client harus **mengetuk (knock)** serangkaian port dalam **urutan yang benar**
3. Jika urutan benar, firewall **membuka port** untuk IP client tersebut
4. Setelah timeout, port **otomatis tertutup** kembali

### 5.2 Komponen

**Knock Server** (`knock_server.py`):
- Berjalan di laptop server
- Mendengarkan koneksi pada knock ports (default: 7000, 8000, 9000)
- Melacak progress setiap client IP
- Saat sequence benar: SSH ke MikroTik untuk buka port
- Otomatis tutup port setelah timeout

**Knock Client** (`knock_client.py`):
- Berjalan di laptop client
- Mengirim TCP connect ke setiap knock port secara berurutan
- Delay antara setiap knock (default: 0.5 detik)

**Sequence Manager** (`sequence_manager.py`):
- Melacak state per-client IP (thread-safe)
- Memvalidasi urutan knock
- Reset state jika urutan salah atau timeout

**Firewall Backend** (`firewall.py`):
- Abstraksi untuk kontrol firewall
- Backend: iptables (Linux), netsh (Windows), MikroTik (via SSH)

### 5.3 Threading Model Server

```
┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
│ Thread 1    │ │ Thread 2    │ │ Thread 3    │ │ Thread 4    │
│ Listen      │ │ Listen      │ │ Listen      │ │ Cleanup     │
│ port 7000   │ │ port 8000   │ │ port 9000   │ │ loop (1s)   │
└──────┬──────┘ └──────┬──────┘ └──────┬──────┘ └──────┬──────┘
       │               │               │               │
       └───────────────┼───────────────┘               │
                       ▼                               │
              SequenceManager                          │
              (shared, thread-safe)              Cek expired
                                                 firewall rules
```

---

## 6. Flow Kerja End-to-End

### Fase 1: Scanning (Cari Port Terbuka)

```
User: python main.py scan 192.168.1.1 -p 22,80,8291
                         │
                         ▼
              ┌─────────────────────┐
              │  1. Parse arguments  │
              └──────────┬──────────┘
                         ▼
              ┌─────────────────────┐
              │  2. Resolve host     │
              └──────────┬──────────┘
                         ▼
              ┌─────────────────────┐
              │  3. Scan paralel     │
              │     (100 thread)     │
              └──────────┬──────────┘
                         ▼
              ┌─────────────────────┐
              │  4. Tampilkan hasil  │
              │  PORT   STATE   SVC  │
              │  22     OPEN    SSH  │
              │  80     OPEN    HTTP │
              │  8291   OPEN    ...  │
              └─────────────────────┘
```

### Fase 2: Blokir Port di MikroTik

```
Admin blokir port di MikroTik:
/ip firewall filter add chain=input protocol=tcp dst-port=8291 action=drop
```

### Fase 3: Jalankan Knock Server

```
Admin: python main.py knock-server --sequence 7000,8000,9000 --open-port 8291 --mikrotik 192.168.1.1
                         │
              ┌──────────┼──────────┬──────────────┐
              ▼          ▼          ▼              ▼
        Listen 7000  Listen 8000  Listen 9000  Cleanup loop
```

### Fase 4: Client Kirim Knock

```
Client: python main.py knock-client --target 192.168.1.2 --sequence 7000,8000,9000
              │
    connect(7000) → delay 0.5s → connect(8000) → delay 0.5s → connect(9000)
```

### Fase 5: Server Proses Knock (State Machine)

```
Knock 1: port 7000 ✓ → index 0 → 1
Knock 2: port 8000 ✓ → index 1 → 2
Knock 3: port 9000 ✓ → index 2 → 3 = COMPLETE!
```

### Fase 6: Buka Port di MikroTik (via SSH)

```
knock_server.py ──SSH──▶ MikroTik
    /ip firewall filter add chain=input
        protocol=tcp dst-port=8291
        src-address=192.168.2.2
        action=accept
        comment=PortGuard_knock_192.168.2.2_8291
```

### Fase 7: Auto-Close (setelah timeout)

```
(60 detik kemudian)
knock_server.py ──SSH──▶ MikroTik
    /ip firewall filter remove [find comment=PortGuard_knock_192.168.2.2_8291]
```

### Ringkasan Flow

```
SCAN                      KNOCK SERVER                KNOCK CLIENT
────                      ────────────                ────────────

1. Scan MikroTik     3. Server jalan,           4. Client kirim
   cari port terbuka    listen 7000,8000,9000      knock sequence

2. Port 8291 OPEN    5. Terima knock,           6. Knock 7000 ✓
   → blokir di          lacak per IP               Knock 8000 ✓
   MikroTik                                        Knock 9000 ✓

                     7. Sequence cocok →
                        SSH ke MikroTik
                        buka port 8291 (60s)

                     8. Client bisa akses
                        Winbox port 8291

                     9. Timeout → SSH ke
                        MikroTik tutup port
```

---

## 7. Manajemen State Client

### Data Struktur

```python
# SequenceManager menyimpan state per-IP:
_clients: dict[str, ClientKnockState] = {
    "192.168.2.2": ClientKnockState(
        client_ip="192.168.2.2",
        current_index=2,          # sudah knock 2 port benar
        last_knock_time=1709024731.5,
        completed=False,
    ),
    "192.168.2.3": ClientKnockState(
        client_ip="192.168.2.3",
        current_index=0,          # belum mulai
        last_knock_time=1709024728.0,
        completed=False,
    ),
}
```

### State Machine

```
                    ┌──────────────┐
                    │  Belum ada   │
                    │  state       │
                    └──────┬───────┘
                           │ knock port 7000 (benar)
                           ▼
                    ┌──────────────┐
                    │  index = 1   │
                    └──────┬───────┘
                           │ knock port 8000 (benar)
                           ▼
                    ┌──────────────┐
                    │  index = 2   │
                    └──────┬───────┘
                           │ knock port 9000 (benar)
                           ▼
                    ┌──────────────┐
                    │  COMPLETE!   │──▶ Buka firewall
                    │  Reset state │
                    └──────────────┘

Jika port SALAH di tahap manapun:
                    ┌──────────────┐
                    │  RESET ke 0  │──▶ Mulai dari awal
                    └──────────────┘

Jika idle > 10 detik:
                    ┌──────────────┐
                    │  EXPIRED     │──▶ State dihapus
                    └──────────────┘
```

### Thread Safety

Semua operasi pada `_clients` dilindungi oleh `threading.Lock`:

```python
def register_knock(self, client_ip, port):
    with self._lock:          # <-- hanya 1 thread yang bisa akses
        state = self._clients.get(client_ip)
        # ... proses state ...
        self._clients[client_ip] = new_state
```

---

## 8. Abstraksi Firewall

### Pola Desain

```
         FirewallBackend (ABC)
         ┌──────────────────┐
         │ + open_port()    │
         │ + close_port()   │
         └────────┬─────────┘
                  │
        ┌─────────┼─────────────┐
        ▼         ▼             ▼
  Iptables    NetshBackend   MikroTik
  Backend     (Windows)      Backend
  (Linux)                    (RouterOS)
```

### Perintah Per Backend

**IptablesBackend (Linux):**
```bash
# Buka port
iptables -I INPUT 1 -p tcp -s 192.168.2.2 --dport 8291 -j ACCEPT

# Tutup port
iptables -D INPUT -p tcp -s 192.168.2.2 --dport 8291 -j ACCEPT
```

**NetshBackend (Windows):**
```bash
# Buka port
netsh advfirewall firewall add rule name=PortGuard_knock_192.168.2.2_8291
    dir=in action=allow protocol=tcp localport=8291 remoteip=192.168.2.2

# Tutup port
netsh advfirewall firewall delete rule name=PortGuard_knock_192.168.2.2_8291
```

**MikroTikBackend (RouterOS via SSH):**
```bash
# Buka port
ssh admin@192.168.1.1 "/ip firewall filter add chain=input
    protocol=tcp dst-port=8291 src-address=192.168.2.2
    action=accept comment=PortGuard_knock_192.168.2.2_8291"

# Tutup port
ssh admin@192.168.1.1 "/ip firewall filter remove
    [find comment=PortGuard_knock_192.168.2.2_8291]"
```

### Pemilihan Backend

- `--mikrotik` diberikan di CLI → pakai `MikroTikBackend`
- Tidak ada `--mikrotik` → auto-detect berdasarkan OS (iptables atau netsh)

---

## 9. Topologi & Setup Jaringan

### Topologi

```
┌────────────┐    kabel LAN    ┌──────────┐    kabel LAN    ┌────────────┐
│  Laptop 1  │◀──────────────▶│ MikroTik │◀──────────────▶│  Laptop 2  │
│  (Client)  │     ether2     │  Router  │     ether1     │  (Server)  │
│192.168.2.2 │               │          │               │192.168.1.2 │
│            │               │.2.1  .1.1│               │            │
│ Jalankan:  │               │ Port yg  │               │ Jalankan:  │
│ - scan     │               │ dilindungi│              │ - knock-   │
│ - knock-   │               │          │               │   server   │
│   client   │               │          │               │            │
└────────────┘               └──────────┘               └────────────┘
```

### Yang Dibutuhkan

| Item | Jumlah |
|------|--------|
| Laptop | 2 |
| MikroTik Router | 1 |
| Kabel LAN | 2 |
| Python 3.10+ | Di kedua laptop |

### Konfigurasi MikroTik

```
# IP di kedua interface
/ip address add address=192.168.1.1/24 interface=ether1
/ip address add address=192.168.2.1/24 interface=ether2

# Izinkan forward traffic
/ip firewall filter add chain=forward action=accept

# Aktifkan SSH
/ip service enable ssh
```

### Konfigurasi Laptop 2 (Server)

**IP Address:**
```
IP Address    : 192.168.1.2
Subnet Mask   : 255.255.255.0
Gateway       : 192.168.1.1
```

**Setup SSH key ke MikroTik:**
```bash
# Generate SSH key
ssh-keygen -t rsa -b 2048

# Upload ke MikroTik (copy isi ~/.ssh/id_rsa.pub)
# Di MikroTik: /user ssh-keys import public-key-file=id_rsa.pub user=admin

# Test (harus tanpa password)
ssh admin@192.168.1.1 "/system identity print"
```

### Konfigurasi Laptop 1 (Client)

```
IP Address    : 192.168.2.2
Subnet Mask   : 255.255.255.0
Gateway       : 192.168.2.1
```

### Tes Koneksi

```bash
# Dari Laptop 1
ping 192.168.1.1    # ke MikroTik
ping 192.168.1.2    # ke Laptop 2

# Dari Laptop 2
ping 192.168.2.2    # ke Laptop 1
```

---

## 10. Panduan Testing

### Skenario 1: Scan Port MikroTik

**Laptop 1:**
```bash
python main.py scan 192.168.1.1 -p 22,80,8291
```

**Expected:** Port 22, 80, 8291 semua OPEN.

---

### Skenario 2: Blokir Port di MikroTik

**MikroTik:**
```
/ip firewall filter add chain=input protocol=tcp dst-port=8291 action=drop comment="Block_Winbox"
```

**Laptop 1 — scan lagi:**
```bash
python main.py scan 192.168.1.1 -p 8291
```

**Expected:** Port 8291 = FILTERED.

---

### Skenario 3: Jalankan Knock Server

**Laptop 2:**
```bash
python main.py knock-server \
    --sequence 7000,8000,9000 \
    --open-port 8291 \
    --timeout 60 \
    --mikrotik 192.168.1.1 \
    --mikrotik-user admin
```

**Expected output:**
```
=======================================================
  PortGuard v1.0.0
  TCP Connect Scan & Port Knocking Tool
=======================================================

[*] Server started at : 2026-02-27 10:00:00
[*] Listening on      : 0.0.0.0
[*] Knock sequence    : 7000 -> 8000 -> 9000
[*] Protected port    : 8291
[*] Auto-close after  : 60.0s
[*] Firewall mode     : MikroTik (192.168.1.1)

[*] Waiting for knock sequences...
```

---

### Skenario 4: Knock Sequence BENAR

**Laptop 1:**
```bash
python main.py knock-client --target 192.168.1.2 --sequence 7000,8000,9000
```

**Expected client:**
```
[*] Target            : 192.168.1.2
[*] Knock sequence    : 7000 -> 8000 -> 9000
[*] Delay between     : 0.5s

  [*] Knock 1/3: port 7000 ... sent
  [*] Knock 2/3: port 8000 ... sent
  [*] Knock 3/3: port 9000 ... sent

=======================================================
  [OK] Knock sequence sent successfully
  Duration: 1.05s
=======================================================
```

**Expected server:**
```
  [10:05:30] 192.168.2.2 — Knock on port 7000
  [10:05:31] 192.168.2.2 — Knock on port 8000
  [10:05:31] 192.168.2.2 — Knock on port 9000
  [10:05:31] 192.168.2.2 — Port 8291 opened for 60.0s
```

---

### Skenario 5: Verifikasi Port Terbuka

**Laptop 1:**
```bash
python main.py scan 192.168.1.1 -p 8291
```

**Expected:** Port 8291 = OPEN.

---

### Skenario 6: Tunggu Timeout

**60 detik kemudian, server:**
```
  [10:06:31] 192.168.2.2 — Port 8291 closed (timeout)
```

**Scan lagi:** Port 8291 = FILTERED (tertutup kembali).

---

### Skenario 7: Knock Sequence SALAH

**Laptop 1:**
```bash
python main.py knock-client --target 192.168.1.2 --sequence 7000,9000,8000
```

**Server:**
```
  [10:10:00] 192.168.2.2 — Knock on port 7000    ← benar
  [10:10:01] 192.168.2.2 — Knock on port 9000    ← SALAH, reset
  [10:10:01] 192.168.2.2 — Knock on port 8000    ← salah (expected 7000)
```

**Scan:** Port 8291 tetap FILTERED — akses ditolak.

---

### Checklist Demo Sidang

```
[ ] 1.  Ping Laptop 1 ↔ MikroTik ↔ Laptop 2        → koneksi OK
[ ] 2.  SSH Laptop 2 → MikroTik tanpa password       → SSH key OK
[ ] 3.  Scan MikroTik — port 8291 OPEN               → sebelum diblokir
[ ] 4.  Blokir port 8291 di MikroTik                  → manual via terminal
[ ] 5.  Scan MikroTik — port 8291 FILTERED            → sudah terblokir
[ ] 6.  Jalankan knock-server di Laptop 2              → dengan --mikrotik
[ ] 7.  Kirim knock BENAR dari Laptop 1                → sequence 7000,8000,9000
[ ] 8.  Scan MikroTik — port 8291 OPEN                 → berhasil dibuka!
[ ] 9.  Tunggu 60 detik                                → auto-close
[ ] 10. Scan MikroTik — port 8291 FILTERED             → kembali terblokir
[ ] 11. Kirim knock SALAH dari Laptop 1                → sequence salah
[ ] 12. Scan MikroTik — port 8291 FILTERED             → tetap terblokir
```

**Langkah 3-5** membuktikan scanning bekerja.
**Langkah 7-8** membuktikan port knocking berhasil.
**Langkah 9-10** membuktikan auto-close.
**Langkah 11-12** membuktikan keamanan sequence.

---

## 11. Contoh CLI & Output

### Help

```bash
python main.py --help
```

```
usage: portguard [-h] [-v] {scan,knock-server,knock-client} ...

TCP Connect Scan & Port Knocking Tool for Network Security

positional arguments:
  {scan,knock-server,knock-client}
                        Available commands
    scan                Perform TCP Connect Scan on a target host
    knock-server        Start the port knocking server
    knock-client        Send a port knock sequence to a target host

options:
  -h, --help            show this help message and exit
  -v, --version         show program's version number and exit
```

### Scan

```bash
python main.py scan 192.168.1.1 -p 22,80,443,8291
```

```
=======================================================
  PortGuard v1.0.0
  TCP Connect Scan & Port Knocking Tool
=======================================================

[*] Scan started at : 2026-02-27 10:00:00
[*] Target host     : 192.168.1.1
[*] Ports to scan   : 4
[*] Timeout         : 1.0s per port
[*] Threads         : 100

[*] Progress: [##############################] 4/4 (100.0%)

=======================================================
  SCAN RESULTS — 192.168.1.1
=======================================================

  PORT       STATE        SERVICE              REASON
  ----------------------------------------------------
  22         OPEN         SSH                  syn-ack received, handshake complete
  80         OPEN         HTTP                 syn-ack received, handshake complete
  443        CLOSED       HTTPS                connection refused (errno 111)
  8291       OPEN         unknown              syn-ack received, handshake complete

-------------------------------------------------------
  SUMMARY
-------------------------------------------------------
  Total scanned  : 4
  Open           : 3
  Closed         : 1
  Filtered       : 0
  Scan duration  : 0.15s
-------------------------------------------------------
```

### Knock Server

```bash
python main.py knock-server --sequence 7000,8000,9000 --open-port 8291 --timeout 60 --mikrotik 192.168.1.1
```

### Knock Client

```bash
python main.py knock-client --target 192.168.1.2 --sequence 7000,8000,9000
```

---

## 12. Catatan Penting

### Privilege / Hak Akses

- **Knock Server:** Tidak perlu admin jika menggunakan MikroTik backend (SSH ke router). Perlu admin/root jika menggunakan backend lokal (iptables/netsh).
- **Knock Client:** Tidak perlu privilege khusus.
- **Scanner:** Tidak perlu privilege khusus (TCP Connect Scan menggunakan `connect()` biasa).

### Prasyarat MikroTik

1. SSH harus aktif: `/ip service enable ssh`
2. SSH key-based authentication harus dikonfigurasi
3. User yang digunakan harus punya hak akses firewall (group `full`)

### Keamanan

- Knock sequence bersifat **rahasia** — hanya yang tahu urutan port yang bisa membuka akses
- Port hanya dibuka untuk **IP client tertentu**, bukan untuk semua
- Port otomatis **tertutup setelah timeout** — meminimalkan window of exposure
- Sequence yang salah menyebabkan **reset state** — brute force tidak efektif

### Limitasi

- Knock sequence dikirim dalam **plaintext** (tidak dienkripsi)
- Jika penyerang bisa melihat traffic jaringan (sniffing), mereka bisa mengetahui sequence
- Untuk production, sebaiknya dikombinasikan dengan mekanisme keamanan lain (VPN, SSH key, dll)
- Untuk konteks skripsi, limitasi ini bisa disebutkan sebagai **saran pengembangan**
