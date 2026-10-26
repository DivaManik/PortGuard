"""Percobaan: deteksi layanan lewat banner (mirip Nmap -sV, versi sederhana)."""
import re
import socket

# (pola regex pada banner, nama layanan). Urutan penting: yang spesifik dahulu.
SIGNATURES = [
    (re.compile(rb"^SSH-\d\.\d+-(\S+)"),               "SSH"),
    (re.compile(rb"^220[ -].*FTP", re.I),               "FTP"),
    (re.compile(rb"^220[ -].*(SMTP|ESMTP|mail)", re.I), "SMTP"),
    (re.compile(rb"^\+OK.*POP3", re.I),                 "POP3"),
    (re.compile(rb"^\* OK.*IMAP", re.I),                "IMAP"),
    (re.compile(rb"^HTTP/\d\.\d"),                      "HTTP"),
    (re.compile(rb"^RFB \d+\.\d+"),                     "VNC"),
    (re.compile(rb"^[\x00-\x20]*\xff[\xfb-\xfe]"),      "Telnet"),   # IAC DO/WILL/...
    (re.compile(rb"login:\s*$", re.I),                  "Telnet"),
]
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"


def _recv(sock, timeout):
    sock.settimeout(timeout)
    try:
        return sock.recv(512)
    except OSError:
        return b""


def grab_banner(host, port, passive_timeout=0.8, probe_timeout=1.0):
    """Baca banner; bila server diam, kirim probe HTTP lalu baca lagi."""
    try:
        with socket.create_connection((host, port), timeout=2.0) as s:
            data = _recv(s, passive_timeout)
            if not data:
                try:
                    s.sendall(HTTP_PROBE)
                except OSError:
                    return b""
                data = _recv(s, probe_timeout)
            return data
    except OSError:
        return b""


def identify(banner):
    """Kembalikan (layanan, detail) dari banner; (None, '') bila tak dikenali."""
    if not banner:
        return None, ""
    for pat, name in SIGNATURES:
        if pat.search(banner):
            first = banner.split(b"\n", 1)[0].decode("latin-1", "replace").strip()
            if not all(32 <= ord(c) < 127 for c in first):
                first = ""  # byte negosiasi biner (mis. Telnet), bukan teks
            return name, first[:80]
    return None, ""


def detect_service(host, port, fallback=""):
    """Nama layanan dari banner; jika gagal, pakai tebakan tabel port."""
    name, detail = identify(grab_banner(host, port))
    return (name, detail, "banner") if name else (fallback or "unknown", "", "port-table")
