"""Uji serangan kamus daring terhadap port knocking PortGuard (subbab 3.9.6).

Meniru penyerang yang tidak tahu password. Untuk setiap kata pada daftar:
    1. turunkan tiga port dengan algoritma yang sama (utils.crypto),
    2. kirim tiga knock ke router,
    3. coba terhubung ke port yang dilindungi; jika terbuka, tebakan benar.

Yang dicatat: tebakan ke berapa yang benar, laju tebakan per menit, dan kapan
alamat IP penyerang diduga terblokir (semua knock tidak dijawab sama sekali,
padahal router yang sehat menjawab dengan penolakan koneksi untuk port yang
tertutup).

Contoh:
    python tests/uji_kamus_online.py --target 192.168.50.1 --check-port 23 \
        --source-ip 192.168.50.253 --ramp 5,3,1,0.5 --per-stage 10

Jalankan dari komputer dengan alamat IP BERBEDA dari server PortGuard, karena
alamat server dikecualikan dari aturan penjaga. Hapus alamat penyerang dari
daftar portguard-blocked dan portguard-authorized di router sebelum mengulang
percobaan.
"""

import argparse
import csv
import os
import socket
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.crypto import password_to_ports  # noqa: E402

KNOCK_TIMEOUT = 1.0
CHECK_TIMEOUT = 1.0


def connect_once(target: str, port: int, source_ip: str | None, timeout: float) -> str:
    """Coba satu koneksi TCP. Hasil: 'open', 'refused', atau 'timeout'."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if source_ip:
            sock.bind((source_ip, 0))
        try:
            sock.connect((target, port))
            return "open"
        except ConnectionRefusedError:
            return "refused"
        except (socket.timeout, TimeoutError):
            return "timeout"
        except OSError:
            return "timeout"


def is_blocked(target: str, source_ip: str | None, reference_port: int) -> bool:
    """Deteksi blokir lewat port referensi yang SELALU aktif di router (API).

    MikroTik yang sehat tidak membalas apa pun ke port TCP acak yang tidak
    dibuka layanan/aturan apa pun (bukan "refused", tapi diam/timeout) --
    itu sebabnya knock port TIDAK bisa dipakai untuk mendeteksi blokir.
    Port referensi (default 8728/API) selalu punya layanan, sehingga hanya
    diam total bila aturan guard (drop untuk portguard-blocked) sudah aktif
    untuk alamat ini.
    """
    return connect_once(target, reference_port, source_ip, KNOCK_TIMEOUT) == "timeout"


def guess(word: str, args: argparse.Namespace) -> dict:
    """Satu tebakan: tiga knock lalu pengecekan port yang dilindungi."""
    ports = password_to_ports(word)
    knocks = []
    for i, port in enumerate(ports):
        knocks.append(connect_once(args.target, port, args.source_ip, KNOCK_TIMEOUT))
        if i < len(ports) - 1:
            time.sleep(args.knock_delay)
    time.sleep(args.knock_delay)
    check = connect_once(args.target, args.check_port, args.source_ip, CHECK_TIMEOUT)
    return {
        "word": word,
        "ports": ports,
        "knocks": knocks,
        "found": check == "open",
        "blocked": is_blocked(args.target, args.source_ip, args.reference_port),
    }


def load_words(path: str) -> list[str]:
    with open(path, encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Uji serangan kamus daring PortGuard (subbab 3.9.6)")
    p.add_argument("--target", help="Alamat IP router")
    p.add_argument("--check-port", type=int, help="Port yang dilindungi (untuk cek akses)")
    p.add_argument("--source-ip", help="Alamat IP penyerang (harus berbeda dari IP server PortGuard)")
    p.add_argument("--wordlist", default=os.path.join(os.path.dirname(__file__), "kamus_uji.txt"))
    p.add_argument("--ramp", default="3",
                   help="Daftar jeda antar tebakan (detik), dipisah koma, mis. 5,3,1,0.5")
    p.add_argument("--per-stage", type=int, default=10,
                   help="Jumlah tebakan untuk tiap nilai jeda pada --ramp")
    p.add_argument("--knock-delay", type=float, default=0.2,
                   help="Jeda antar knock dalam satu tebakan (harus jauh di bawah 10 detik)")
    p.add_argument("--max-guesses", type=int, default=0, help="0 = sampai kamus habis")
    p.add_argument("--reference-port", type=int, default=8728,
                   help="Port yang SELALU aktif di router, dipakai untuk deteksi blokir (default 8728/API)")
    p.add_argument("--csv", default="", help="Berkas CSV hasil (default: nama otomatis)")
    p.add_argument("--dry-run", action="store_true",
                   help="Hanya tampilkan port turunan tiap kata, tanpa mengirim apa pun")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    words = load_words(args.wordlist)
    if args.max_guesses:
        words = words[: args.max_guesses]

    if args.dry_run:
        for n, w in enumerate(words, 1):
            print(f"{n:3d}  {w:<20} {password_to_ports(w)}")
        print(f"\n{len(words)} kata. Tidak ada paket yang dikirim.")
        return 0

    if not args.target or not args.check_port:
        print("--target dan --check-port wajib diisi (kecuali pada --dry-run).")
        return 2

    delays = [float(x) for x in args.ramp.split(",")]
    csv_path = args.csv or datetime.now().strftime("hasil_kamus_%Y%m%d_%H%M%S.csv")
    print(f"Target {args.target}, port dilindungi {args.check_port}, "
          f"sumber {args.source_ip or '(otomatis)'}, {len(words)} kata, ramp jeda {delays} detik")

    start = time.time()
    found_at = None
    blocked_at = None
    blocked_delay = None
    done = 0

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        out = csv.writer(f)
        out.writerow(["waktu", "no", "jeda_detik", "kata", "port_knock",
                      "hasil_knock", "terbuka", "diduga_terblokir"])
        for n, word in enumerate(words, 1):
            stage = min((n - 1) // args.per_stage, len(delays) - 1)
            delay = delays[stage]
            r = guess(word, args)
            done = n
            out.writerow([datetime.now().strftime("%H:%M:%S"), n, delay, word,
                          "-".join(map(str, r["ports"])), "/".join(r["knocks"]),
                          int(r["found"]), int(r["blocked"])])
            f.flush()
            print(f"{n:3d} jeda={delay:<4} {word:<20} knock={'/'.join(r['knocks'])} "
                  f"{'TERBUKA' if r['found'] else 'tertutup'}"
                  f"{'  <-- DIDUGA TERBLOKIR' if r['blocked'] else ''}")
            if r["found"]:
                found_at = n
                break
            if r["blocked"]:
                blocked_at = n
                blocked_delay = delay
                break
            time.sleep(delay)

    elapsed = time.time() - start
    print("\n=== Ringkasan ===")
    print(f"Berkas CSV      : {csv_path}")
    print(f"Tebakan dikirim : {done}")
    print(f"Lama            : {elapsed:.1f} detik")
    if elapsed > 0:
        print(f"Laju rata-rata  : {done / elapsed * 60:.1f} tebakan/menit")
    print(f"Urutan ditemukan: {('ya, tebakan ke-' + str(found_at)) if found_at else 'tidak'}")
    if blocked_at:
        print(f"Diduga terblokir pada tebakan ke-{blocked_at} (jeda {blocked_delay} detik). "
              f"Periksa address-list portguard-blocked di router untuk memastikan.")
    else:
        print("Tidak terdeteksi blokir sampai berhenti.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
