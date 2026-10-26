"""Uji brute force port / sweep attack terhadap port knocking PortGuard (subbab 3.9.7 butir 2).

Meniru penyerang yang TIDAK tahu password sama sekali dan tidak punya
daftar kata -- hanya mencoba port satu demi satu secara acak/berurutan
sebagai knock, berharap kebetulan menemukan urutan yang benar atau
sekadar memetakan port yang terbuka.

Tiga kondisi pembanding yang diuji (sesuai subbab 3.9.7):
    1. klien   - kirim knock BENAR (3 port asli) berkali-kali; tidak boleh terblokir.
    2. server  - pindai dari --source-ip trusted (server PortGuard); tidak boleh terblokir.
    3. sweep   - kirim knock ke port ACAK satu per satu; dicatat kapan terblokir.

Contoh:
    python tests/uji_sweep_port.py --mode sweep --target 192.168.50.1 \
        --reference-port 8728 --count 60 --delay 0.5

    python tests/uji_sweep_port.py --mode klien --target 192.168.50.1 \
        --sequence 7608,18659,1492 --reference-port 8728 --count 20 --delay 1

    python tests/uji_sweep_port.py --mode server --target 192.168.50.1 \
        --source-ip 192.168.50.254 --reference-port 8728 --count 60 --delay 0.5

Jalankan --mode sweep dan --mode klien dari komputer dengan IP BERBEDA dari
server PortGuard (alamat server dikecualikan dari aturan penjaga). Bersihkan
portguard-blocked di router sebelum mengulang percobaan.
"""

import argparse
import csv
import os
import random
import socket
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

KNOCK_TIMEOUT = 1.0

# Port manajemen router: jangan pernah dipakai sebagai port knock acak,
# supaya sweep ini tidak mengganggu akses sungguhan ke router.
AVOID_PORTS = {21, 22, 23, 80, 443, 8291, 8728, 8729}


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
    """Deteksi blokir lewat port referensi yang SELALU aktif di router (API)."""
    return connect_once(target, reference_port, source_ip, KNOCK_TIMEOUT) == "timeout"


def random_port() -> int:
    while True:
        p = random.randint(1024, 65535)
        if p not in AVOID_PORTS:
            return p


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Uji brute force port / sweep attack PortGuard (subbab 3.9.7)")
    p.add_argument("--mode", choices=["sweep", "klien", "server"], required=True,
                   help="sweep = port acak (penyerang buta); klien = urutan benar berulang; "
                        "server = dari IP trusted (harus tidak pernah terblokir)")
    p.add_argument("--target", required=True, help="Alamat IP router")
    p.add_argument("--sequence", default="",
                   help="Urutan 3 port knock BENAR, dipisah koma (wajib untuk --mode klien)")
    p.add_argument("--source-ip", help="Alamat IP sumber paket (opsional)")
    p.add_argument("--reference-port", type=int, default=8728,
                   help="Port yang SELALU aktif di router, dipakai untuk deteksi blokir (default 8728/API)")
    p.add_argument("--count", type=int, default=60, help="Jumlah percobaan knock yang dikirim")
    p.add_argument("--delay", type=float, default=0.5, help="Jeda antar percobaan (detik)")
    p.add_argument("--csv", default="", help="Berkas CSV hasil (default: nama otomatis)")
    return p.parse_args()


def one_round_sweep(target, source_ip, timeout) -> list[str]:
    """Kirim 3 knock ke 3 port ACAK berurutan (penyerang tidak tahu urutan benar)."""
    return [connect_once(target, random_port(), source_ip, timeout) for _ in range(3)]


def one_round_klien(target, sequence, source_ip, timeout) -> list[str]:
    """Kirim 3 knock ke urutan port yang BENAR (klien sah)."""
    return [connect_once(target, port, source_ip, timeout) for port in sequence]


def main() -> int:
    args = parse_args()

    if args.mode == "klien" and not args.sequence:
        print("--sequence wajib diisi untuk --mode klien (contoh: 7608,18659,1492)")
        return 2
    sequence = [int(x) for x in args.sequence.split(",")] if args.sequence else []

    csv_path = args.csv or datetime.now().strftime(f"hasil_sweep_{args.mode}_%Y%m%d_%H%M%S.csv")
    print(f"Mode {args.mode}, target {args.target}, sumber {args.source_ip or '(otomatis)'}, "
          f"{args.count} percobaan, jeda {args.delay} detik")

    start = time.time()
    blocked_at = None
    done = 0

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        out = csv.writer(f)
        out.writerow(["waktu", "no", "mode", "hasil_knock", "diduga_terblokir"])
        for n in range(1, args.count + 1):
            if args.mode == "sweep":
                knocks = one_round_sweep(args.target, args.source_ip, KNOCK_TIMEOUT)
            elif args.mode == "klien":
                knocks = one_round_klien(args.target, sequence, args.source_ip, KNOCK_TIMEOUT)
            else:  # server
                knocks = one_round_sweep(args.target, args.source_ip, KNOCK_TIMEOUT)

            blocked = is_blocked(args.target, args.source_ip, args.reference_port)
            done = n
            out.writerow([datetime.now().strftime("%H:%M:%S"), n, args.mode,
                          "/".join(knocks), int(blocked)])
            f.flush()
            print(f"{n:3d} knock={'/'.join(knocks)}"
                  f"{'  <-- DIDUGA TERBLOKIR' if blocked else ''}")
            if blocked:
                blocked_at = n
                break
            time.sleep(args.delay)

    elapsed = time.time() - start
    print("\n=== Ringkasan ===")
    print(f"Berkas CSV      : {csv_path}")
    print(f"Mode            : {args.mode}")
    print(f"Percobaan kirim : {done}")
    print(f"Lama            : {elapsed:.1f} detik")
    if blocked_at:
        print(f"Diduga terblokir pada percobaan ke-{blocked_at}. "
              f"Periksa address-list portguard-blocked di router untuk memastikan.")
    else:
        print("Tidak terdeteksi blokir sampai berhenti.")
        if args.mode in ("klien", "server"):
            print("(Ini HASIL YANG DIHARAPKAN untuk mode ini -- klien sah/server tidak boleh terblokir.)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
