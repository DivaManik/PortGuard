# Daftar Library & Teknologi — PortGuard

Dokumen ini mencatat seluruh library, modul, dan teknologi yang digunakan
dalam proyek PortGuard beserta penjelasan fungsinya masing-masing.

---

## Daftar Isi

1. [Python — Standard Library](#1-python--standard-library)
2. [Python — Third-Party Library](#2-python--third-party-library)
3. [JavaScript — Browser Built-in API](#3-javascript--browser-built-in-api)
4. [Teknologi & Protokol Web](#4-teknologi--protokol-web)

---

## 1. Python — Standard Library

Modul-modul ini sudah **bawaan Python**, tidak perlu instalasi tambahan.

---

### `argparse`
- **Dipakai di:** `cli/arguments.py`
- **Fungsi:** Membangun antarmuka command-line (CLI) secara otomatis. Menangani parsing argumen seperti `--target`, `--ports`, `--password`, validasi tipe data, dan menampilkan pesan `--help`.

---

### `concurrent.futures`
- **Dipakai di:** `core/scanner/tcp_connect.py`
- **Fungsi:** Menyediakan `ThreadPoolExecutor` untuk menjalankan banyak koneksi TCP secara paralel. `as_completed()` digunakan untuk mengumpulkan hasil scan sesuai urutan selesainya, bukan urutan pengiriman.

---

### `dataclasses`
- **Dipakai di:** `core/scanner/models.py`, `core/knocking/models.py`
- **Fungsi:** Membuat kelas data (`@dataclass`) secara ringkas — otomatis menghasilkan `__init__`, `__repr__`, dll. Digunakan untuk model data seperti `ScanTarget`, `PortResult`, `ScanResult`, `KnockResult`.

---

### `datetime`
- **Dipakai di:** `cli/display.py`
- **Fungsi:** Mengambil waktu saat ini untuk ditampilkan di header output scan dan knock server, misalnya `2024-01-01 12:00:00`.

---

### `enum`
- **Dipakai di:** `core/scanner/models.py`, `core/knocking/models.py`
- **Fungsi:** Membuat enumerasi bertipe seperti `PortStatus` (OPEN, CLOSED, FILTERED) dan `KnockStatus` (SUCCESS, FAILED, IN_PROGRESS, TIMEOUT) agar status bersifat konstan dan aman dari typo.

---

### `hashlib`
- **Dipakai di:** `utils/crypto.py`
- **Fungsi:** Mengimplementasikan algoritma hash kriptografi. Digunakan khusus untuk **SHA-256** — mengubah password plaintext menjadi digest hexadecimal 64 karakter yang kemudian dipotong menjadi urutan port knock.

---

### `ipaddress`
- **Dipakai di:** `utils/network.py`
- **Fungsi:** Memvalidasi apakah sebuah string merupakan alamat IPv4 atau IPv6 yang valid. Digunakan di fungsi `validate_ip()`.

---

### `json`
- **Dipakai di:** `web_server.py`
- **Fungsi:** Meng-encode data Python menjadi format JSON untuk dikirim sebagai payload SSE (Server-Sent Events) dari server ke browser. Contoh: `json.dumps({"line": "output text"})`.

---

### `logging`
- **Dipakai di:** `core/scanner/tcp_connect.py`, `core/knocking/knock_client.py`, `core/knocking/knock_server.py`
- **Fungsi:** Mencatat log internal program (debug, info, error) ke konsol atau file. Memisahkan log teknis dari output yang ditampilkan ke user.

---

### `os`
- **Dipakai di:** `web_server.py`
- **Fungsi:** Mengambil path direktori (`os.path.dirname`, `os.path.abspath`) untuk menentukan lokasi `main.py` dan folder `web/` secara dinamis, serta membaca environment variable `PORT`.

---

### `socket`
- **Dipakai di:** `utils/network.py`, `core/scanner/tcp_connect.py`, `core/knocking/knock_client.py`, `core/knocking/knock_server.py`
- **Fungsi:** Inti dari seluruh komunikasi jaringan dalam program ini.
  - **TCP Scan:** Membuka socket `AF_INET/SOCK_STREAM`, memanggil `connect_ex()` untuk mendeteksi status port.
  - **Knock Client:** Mengirim paket SYN ke port target sebagai "ketukan".
  - **Knock Server:** Membuka socket listener di setiap port knock untuk mendeteksi koneksi masuk.
  - **Resolve Host:** `socket.gethostbyname()` untuk resolusi DNS hostname → IP.

---

### `subprocess`
- **Dipakai di:** `web_server.py`
- **Fungsi:** Menjalankan `main.py` sebagai proses terpisah dari web server. Output dari proses (`stdout`) dibaca secara streaming dan diteruskan ke browser via SSE. Untuk knock server, proses berjalan di background dan bisa dihentikan dengan `proc.terminate()`.

---

### `sys`
- **Dipakai di:** `main.py`, `cli/app.py`, `cli/display.py`, `web_server.py`
- **Fungsi:** Mengakses interpreter Python (`sys.executable` untuk menjalankan subprocess dengan Python yang sama), menulis output ke `sys.stdout`/`sys.stderr`, dan keluar dari program dengan `sys.exit()`.

---

### `threading`
- **Dipakai di:** `core/knocking/knock_server.py`, `web_server.py`
- **Fungsi:**
  - **Knock Server:** Setiap port knock didengarkan oleh thread tersendiri (`daemon=True`). Thread tambahan menjalankan loop cleanup untuk menutup port yang sudah expired.
  - **Web Server:** `threading.Lock` digunakan untuk mengamankan akses ke variabel `_server_proc` yang diakses dari beberapa request HTTP bersamaan.

---

### `time`
- **Dipakai di:** `utils/timer.py`, `core/knocking/models.py`, `core/knocking/knock_client.py`, `core/knocking/knock_server.py`
- **Fungsi:**
  - `time.perf_counter()` — mengukur durasi scan/knock dengan presisi tinggi.
  - `time.sleep()` — jeda antar knock pada knock client.
  - `time.time()` — mencatat timestamp expiry firewall rule pada knock server.

---

### `typing`
- **Dipakai di:** `core/scanner/tcp_connect.py`, `core/knocking/knock_client.py`, `core/knocking/knock_server.py`
- **Fungsi:** Menyediakan `Callable` untuk mendefinisikan tipe signature callback (progress callback, event callback) agar kode lebih readable dan dapat divalidasi oleh type checker.

---

## 2. Python — Third-Party Library

Library ini **perlu diinstall** secara terpisah dengan `pip`.

---

### `Flask`
- **Instalasi:** `pip install flask`
- **Dipakai di:** `web_server.py`
- **Fungsi:** Framework web ringan untuk Python. Dalam proyek ini digunakan untuk:
  - Menyajikan file `web/index.html` ke browser.
  - Menyediakan endpoint REST API (`/api/scan`, `/api/knock-client`, `/api/knock-server/start`, dll).
  - Mengembalikan response bertipe `text/event-stream` (SSE) untuk streaming output real-time ke browser.
  - Menjalankan HTTP server lokal di `localhost:5000`.

---

## 3. JavaScript — Browser Built-in API

API ini sudah **tersedia di semua browser modern**, tidak perlu install library tambahan.

---

### `Web Crypto API` (`crypto.subtle`)
- **Dipakai di:** `web/index.html`
- **Fungsi:** Mengimplementasikan SHA-256 langsung di browser tanpa library eksternal. Digunakan untuk menghitung sequence port dari password yang diketik user secara real-time (sebelum dikirim ke server). API ini bersifat **asynchronous** (mengembalikan `Promise`).

```javascript
// Contoh penggunaan dalam kode
const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(password));
```

---

### `Fetch API`
- **Dipakai di:** `web/index.html`
- **Fungsi:** Mengirim HTTP POST request dari browser ke Flask backend (`web_server.py`) dengan body JSON. Menggantikan kebutuhan library seperti Axios atau jQuery AJAX.

---

### `ReadableStream` / `getReader()`
- **Dipakai di:** `web/index.html`
- **Fungsi:** Membaca response SSE (Server-Sent Events) yang dikirim Flask secara streaming — baris demi baris — tanpa menunggu seluruh response selesai. Ini yang membuat output terminal di UI muncul secara real-time.

```javascript
// Diakses via response.body.getReader()
const reader = res.body.getReader();
reader.read().then(({ done, value }) => { ... });
```

---

### `TextEncoder` / `TextDecoder`
- **Dipakai di:** `web/index.html`
- **Fungsi:**
  - `TextEncoder` — mengubah string JavaScript menjadi `Uint8Array` (bytes) sebelum diproses oleh Web Crypto API.
  - `TextDecoder` — mengubah bytes dari stream SSE kembali menjadi string UTF-8 yang bisa ditampilkan di terminal UI.

---

## 4. Teknologi & Protokol Web

---

### HTML5
- **Dipakai di:** `web/index.html`
- **Fungsi:** Struktur dasar halaman web. Elemen yang digunakan antara lain: `<input type="password">` untuk field password, `<button>`, `<div>` untuk layout, dan semantic tags untuk header dan navigation.

---

### CSS3
- **Dipakai di:** `web/index.html` (tag `<style>`)
- **Fungsi:** Seluruh tampilan UI dibuat dengan CSS murni tanpa framework. Fitur CSS3 yang digunakan:
  - **CSS Custom Properties** (`--bg`, `--accent`, dll) — sistem design token untuk konsistensi warna.
  - **CSS Grid & Flexbox** — layout form dan komponen.
  - **`@keyframes`** — animasi pulse (indikator server running) dan shake (validasi input).
  - **CSS Transitions** — efek hover, focus, dan perubahan state tombol.

---

### JavaScript ES2018+ (Vanilla JS)
- **Dipakai di:** `web/index.html` (tag `<script>`)
- **Fungsi:** Logika interaktivitas UI tanpa framework. Fitur modern yang dipakai:
  - **`async/await`** — untuk memanggil Web Crypto API (SHA-256) yang bersifat asynchronous.
  - **Arrow functions, template literals, destructuring** — sintaks ES6+.
  - **`Promise`** — menangani operasi asynchronous dari Fetch API dan Web Crypto API.

---

### SSE — Server-Sent Events
- **Dipakai di:** `web_server.py` (server) ↔ `web/index.html` (client)
- **Fungsi:** Protokol komunikasi satu arah dari server ke browser. Flask mengirim output CLI secara streaming dalam format:
  ```
  data: {"line": "teks output"}\n\n
  ```
  Browser membacanya baris per baris dan menampilkan di terminal UI secara real-time. Dipilih karena lebih sederhana dari WebSocket untuk use case satu arah.

---

## Ringkasan

| Kategori | Library / Teknologi | Perlu Install? |
|---|---|---|
| Python Standard | `argparse`, `concurrent.futures`, `dataclasses`, `datetime`, `enum`, `hashlib`, `ipaddress`, `json`, `logging`, `os`, `socket`, `subprocess`, `sys`, `threading`, `time`, `typing` | Tidak |
| Python Third-Party | `Flask` | **Ya** (`pip install flask`) |
| JavaScript | Web Crypto API, Fetch API, ReadableStream, TextEncoder/Decoder | Tidak (built-in browser) |
| Web | HTML5, CSS3, Vanilla JS, SSE | Tidak |
