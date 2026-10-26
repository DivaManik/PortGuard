"""Cek cepat: pastikan IP kedua (penyerang) bisa dipakai sebagai sumber paket."""
import socket
import sys

source_ip = sys.argv[1] if len(sys.argv) > 1 else "192.168.50.253"
target = sys.argv[2] if len(sys.argv) > 2 else "192.168.50.1"
port = int(sys.argv[3]) if len(sys.argv) > 3 else 99

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.bind((source_ip, 0))
    print(f"BIND OK, sumber: {s.getsockname()}")
except OSError as e:
    print(f"BIND GAGAL: {e}")
    sys.exit(1)

try:
    s.connect((target, port))
    print(f"Port {port} di {target}: TERBUKA")
except (socket.timeout, TimeoutError):
    print(f"Port {port} di {target}: tertutup/timeout (wajar bila belum knock)")
except ConnectionRefusedError:
    print(f"Port {port} di {target}: ditolak (CLOSED)")
finally:
    s.close()
