"""test_knock.py — Direct Port Knock Testing Tool

Script sederhana untuk testing knock langsung ke MikroTik
tanpa perlu password/SHA-256. Port sequence ditentukan manual.

Cara pakai:
    python test_knock.py --target 192.168.1.1 --sequence 7000,8000,9000
    python test_knock.py --target 192.168.1.1 --sequence 7000,8000,9000 --delay 1.0
    python test_knock.py --target 192.168.1.1 --sequence 7000,8000,9000 --verify-port 22
"""

import argparse
import socket
import sys
import time


def knock(target: str, port: int, timeout: float = 1.0) -> bool:
    """Kirim satu knock (koneksi TCP) ke target:port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))
        sock.close()
        return True
    except (ConnectionRefusedError, socket.timeout, OSError):
        # Koneksi ditolak/timeout = normal untuk knock, tetap dianggap terkirim
        return True
    except Exception as e:
        print(f"  [!] Error: {e}")
        return False


def check_port_open(target: str, port: int, timeout: float = 2.0) -> bool:
    """Cek apakah port target sudah terbuka (terima koneksi)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        sock.close()
        return result == 0
    except Exception:
        return False


def print_banner():
    print("=" * 55)
    print("  PortGuard — Direct Knock Test Tool")
    print("  Testing knock sequence langsung ke MikroTik")
    print("=" * 55)
    print()


def parse_sequence(seq_str: str) -> list[int]:
    """Parse string sequence seperti '7000,8000,9000' menjadi list int."""
    try:
        ports = [int(p.strip()) for p in seq_str.split(",")]
        for p in ports:
            if not 1 <= p <= 65535:
                raise ValueError(f"Port {p} di luar range 1-65535")
        return ports
    except ValueError as e:
        print(f"[ERROR] Format sequence tidak valid: {e}")
        print("        Contoh: --sequence 7000,8000,9000")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Direct Port Knock Test Tool — kirim knock langsung tanpa password",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Contoh:\n"
            "  python test_knock.py --target 192.168.1.1 --sequence 7000,8000,9000\n"
            "  python test_knock.py --target 192.168.1.1 --sequence 7000,8000,9000 --delay 1.0 --verify-port 22\n"
        ),
    )

    parser.add_argument(
        "--target", "-t",
        required=True,
        metavar="IP",
        help="IP address MikroTik / target host",
    )
    parser.add_argument(
        "--sequence", "-s",
        required=True,
        metavar="PORTS",
        help="Urutan port knock, pisahkan dengan koma. Contoh: 7000,8000,9000",
    )
    parser.add_argument(
        "--delay", "-d",
        type=float,
        default=0.5,
        metavar="SEC",
        help="Jeda antar knock dalam detik (default: 0.5)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        metavar="SEC",
        help="Timeout per koneksi knock (default: 1.0)",
    )
    parser.add_argument(
        "--verify-port",
        type=int,
        default=None,
        metavar="PORT",
        help="Cek apakah port ini terbuka setelah knock berhasil (opsional). Contoh: 22",
    )
    parser.add_argument(
        "--repeat",
        type=int,
        default=1,
        metavar="N",
        help="Ulangi knock sebanyak N kali (default: 1)",
    )

    args = parser.parse_args()
    sequence = parse_sequence(args.sequence)

    print_banner()
    print(f"  Target   : {args.target}")
    print(f"  Sequence : {' → '.join(str(p) for p in sequence)}")
    print(f"  Delay    : {args.delay}s")
    if args.verify_port:
        print(f"  Verifikasi port {args.verify_port} setelah knock")
    print()

    for run in range(args.repeat):
        if args.repeat > 1:
            print(f"--- Percobaan {run + 1}/{args.repeat} ---")

        t_start = time.time()

        # Cek port sebelum knock (opsional)
        if args.verify_port:
            before = check_port_open(args.target, args.verify_port)
            status = "OPEN" if before else "CLOSED/FILTERED"
            print(f"[*] Port {args.verify_port} sebelum knock : {status}")
            print()

        # Kirim knock sequence
        print(f"[*] Mengirim knock sequence ke {args.target}...")
        print()
        success = True
        for i, port in enumerate(sequence):
            sys.stdout.write(f"  [{i+1}/{len(sequence)}] Knocking port {port}... ")
            sys.stdout.flush()
            ok = knock(args.target, port, args.timeout)
            if ok:
                print("TERKIRIM")
            else:
                print("GAGAL")
                success = False
            if i < len(sequence) - 1:
                time.sleep(args.delay)

        duration = time.time() - t_start
        print()

        if success:
            print(f"[OK] Sequence lengkap terkirim dalam {duration:.2f}s")
        else:
            print(f"[!] Sequence gagal terkirim")

        # Verifikasi port setelah knock
        if args.verify_port:
            print(f"[*] Menunggu MikroTik memproses...")
            time.sleep(1.0)
            after = check_port_open(args.target, args.verify_port)
            status = "OPEN" if after else "CLOSED/FILTERED"
            print(f"[*] Port {args.verify_port} setelah knock  : {status}")
            print()
            if after:
                print(f"[OK] BERHASIL! Port {args.verify_port} sekarang terbuka.")
                print(f"     Kamu bisa connect: ssh admin@{args.target}")
            else:
                print(f"[!] Port {args.verify_port} masih tertutup.")
                print(f"    Kemungkinan penyebab:")
                print(f"    - Sequence di MikroTik berbeda ({' → '.join(str(p) for p in sequence)})")
                print(f"    - Firewall rule MikroTik belum dikonfigurasi")
                print(f"    - Jeda antar knock terlalu cepat (coba --delay 1.0)")

        if args.repeat > 1 and run < args.repeat - 1:
            print()
            time.sleep(args.delay)

    print()
    print("=" * 55)
    print("  Selesai.")
    print("=" * 55)


if __name__ == "__main__":
    main()
