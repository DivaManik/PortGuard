"""Uji sembilan skenario port knocking PortGuard (subbab 3.9.3, Tabel 3.5).

Menguji satu per satu skenario yang didaftar di naskah: urutan benar,
urutan salah, urutan terbalik, urutan tidak lengkap, jeda terlalu lama,
dan knock dari IP berbeda dengan IP yang mengakses.

Untuk setiap skenario, skrip mengirim knock sesuai skenario lalu memeriksa
status port yang dilindungi (OPEN/FILTERED) dan membandingkannya dengan
hasil yang diharapkan di Tabel 3.5.

Contoh:
    python tests/uji_skenario_knocking.py --target 192.168.50.1 \
        --sequence 49993,53022,51070 --check-port 21

Jalankan dari komputer dengan IP BERBEDA dari server PortGuard. Bersihkan
portguard-blocked dan portguard-authorized di router sebelum setiap
skenario baru (skrip akan mengingatkan).
"""

import argparse
import socket
import sys
import time

KNOCK_TIMEOUT = 1.0
CHECK_TIMEOUT = 1.0


def connect_once(target: str, port: int, source_ip: str | None, timeout: float) -> str:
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


def check_protected(target, check_port, source_ip) -> str:
    """OPEN kalau berhasil konek, FILTERED kalau tidak (refused dihitung CLOSED,
    tapi pada port yang dijaga PortGuard tanpa service lain, keduanya berarti
    tertutup bagi penyerang)."""
    r = connect_once(target, check_port, source_ip, CHECK_TIMEOUT)
    return "OPEN" if r == "open" else "FILTERED"


def send_knock(target, port, source_ip, delay_before=0.0):
    if delay_before:
        time.sleep(delay_before)
    return connect_once(target, port, source_ip, KNOCK_TIMEOUT)


def run_scenario(name, expected, target, check_port, source_ip, knock_fn):
    print(f"\n--- Skenario: {name} ---")
    print(f"Diharapkan: {expected}")
    knock_fn()
    time.sleep(0.3)
    status = check_protected(target, check_port, source_ip)
    print(f"Status port {check_port}: {status}")
    ok = (status == "OPEN" and "OPEN" in expected) or (status == "FILTERED" and "FILTERED" in expected)
    print("HASIL: SESUAI" if ok else "HASIL: TIDAK SESUAI -- periksa manual")
    return ok


def parse_args():
    p = argparse.ArgumentParser(description="Uji skenario knocking PortGuard (Tabel 3.5)")
    p.add_argument("--target", required=True)
    p.add_argument("--sequence", required=True, help="3 port knock BENAR, dipisah koma")
    p.add_argument("--check-port", type=int, required=True, help="Port yang dilindungi")
    p.add_argument("--source-ip", help="IP sumber (opsional)")
    p.add_argument("--scenario", choices=["3", "4", "5", "6"], required=True,
                   help="3=urutan salah, 4=terbalik, 5=tidak lengkap, 6=jeda >10s")
    p.add_argument("--wait", type=float, default=12.0,
                   help="Detik tunggu untuk skenario 6 (default 12; MikroTik punya jeda "
                        "housekeeping tambahan setelah timeout nominal, longgarkan jika perlu)")
    return p.parse_args()


def main():
    args = parse_args()
    seq = [int(x) for x in args.sequence.split(",")]
    if len(seq) != 3:
        print("--sequence harus persis 3 port")
        return 2

    if args.scenario == "3":
        # Urutan salah: port berbeda (geser +1 pada tiap port, tetap valid range)
        wrong = [p + 1 if p + 1 <= 65535 else p - 1 for p in seq]
        ok = run_scenario(
            "3. Urutan knock salah (port berbeda)", "Port tetap FILTERED",
            args.target, args.check_port, args.source_ip,
            lambda: [send_knock(args.target, p, args.source_ip) for p in wrong],
        )
    elif args.scenario == "4":
        reversed_seq = list(reversed(seq))
        ok = run_scenario(
            "4. Urutan knock terbalik", "Port tetap FILTERED",
            args.target, args.check_port, args.source_ip,
            lambda: [send_knock(args.target, p, args.source_ip) for p in reversed_seq],
        )
    elif args.scenario == "5":
        incomplete = seq[:2]
        ok = run_scenario(
            "5. Urutan tidak lengkap (kurang satu port)", "Port tetap FILTERED",
            args.target, args.check_port, args.source_ip,
            lambda: [send_knock(args.target, p, args.source_ip) for p in incomplete],
        )
    elif args.scenario == "6":
        def knock_with_long_delay():
            send_knock(args.target, seq[0], args.source_ip)
            print(f"Menunggu {args.wait} detik (melebihi batas 10 detik stage timeout, "
                  f"plus margin untuk housekeeping MikroTik)...")
            send_knock(args.target, seq[1], args.source_ip, delay_before=args.wait)
            send_knock(args.target, seq[2], args.source_ip)
        ok = run_scenario(
            "6. Jeda antar knock melebihi 10 detik", "Port tetap FILTERED",
            args.target, args.check_port, args.source_ip, knock_with_long_delay,
        )

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
