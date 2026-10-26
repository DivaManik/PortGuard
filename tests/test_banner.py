import socket, threading, unittest
from core.scanner.banner import identify, detect_service


def serve(payload, reply_to_probe=None):
    """Server palsu 1 koneksi. payload=banner awal (b'' = diam sampai dikirimi probe)."""
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
    def run():
        c, _ = srv.accept()
        if payload:
            c.sendall(payload)
        elif reply_to_probe:
            c.settimeout(2)
            try:
                c.recv(100); c.sendall(reply_to_probe)
            except OSError:
                pass
        c.close(); srv.close()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


class T(unittest.TestCase):
    def test_ftp_on_port_apa_saja(self):
        p = serve(b"220 MikroTik FTP server (MikroTik 6.49.6) ready\r\n")
        self.assertEqual(detect_service("127.0.0.1", p, "SMTP")[0], "FTP")

    def test_ssh(self):
        p = serve(b"SSH-2.0-ROSSSH\r\n")
        self.assertEqual(detect_service("127.0.0.1", p)[0], "SSH")

    def test_http_lewat_probe(self):
        p = serve(b"", b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\n")
        self.assertEqual(detect_service("127.0.0.1", p)[0], "HTTP")

    def test_tidak_dikenal_pakai_tabel(self):
        p = serve(b"\x01\x02binary")
        self.assertEqual(detect_service("127.0.0.1", p, "Tabel")[:3], ("Tabel", "", "port-table"))

    def test_identify_kosong(self):
        self.assertEqual(identify(b""), (None, ""))


if __name__ == "__main__":
    unittest.main()
