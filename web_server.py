"""PortGuard Web UI server.

Serves the browser-based interface and proxies commands to the CLI
via Server-Sent Events (SSE) for real-time streaming output.

Run:
    pip install flask
    pyt.0hon web_server.py
Then open http://localhost:5000 in your browser.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

try:
    from flask import Flask, Response, jsonify, request, send_from_directory
except ImportError:
    print("[ERROR] Flask is not installed.")
    print("        Install it with: pip install flask")
    sys.exit(1)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
MAIN_PY = os.path.join(BASE_DIR, "main.py")

app = Flask(__name__)

_server_proc: subprocess.Popen | None = None
_server_lock = threading.Lock()


# ------------------------------------------------------------------ #
#  Static files
# ------------------------------------------------------------------ #

@app.route("/")
def index():
    return send_from_directory(WEB_DIR, "index.html")


# ------------------------------------------------------------------ #
#  SSE streaming helper
# ------------------------------------------------------------------ #

def _make_sse(cmd: list[str], proc_ref: list | None = None):
    """Return an SSE Response that streams subprocess output.

    Handles both \\r (in-place progress) and \\n line endings so that
    the CLI progress bar updates are forwarded as separate events.

    Args:
        cmd: Command to run as a subprocess.
        proc_ref: Optional single-element list; the Popen object will be
                  stored at index 0 so the caller can terminate it later.
    """
    def generate():
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            cwd=BASE_DIR,
        )
        if proc_ref is not None:
            proc_ref[0] = proc

        buf = b""
        try:
            while True:
                chunk = proc.stdout.read(256)
                if not chunk:
                    break
                buf += chunk
                # Normalise \r\n → \n first, then split on \r (in-place progress)
                buf = buf.replace(b"\r\n", b"\n")
                # Drain all \r- and \n-delimited segments from buf
                while True:
                    r = buf.find(b"\r")
                    n = buf.find(b"\n")
                    if r == -1 and n == -1:
                        break
                    # Pick the earliest delimiter
                    if r != -1 and (n == -1 or r < n):
                        idx, is_cr = r, True
                    else:
                        idx, is_cr = n, False

                    segment = buf[:idx].decode("utf-8", errors="replace")
                    buf = buf[idx + 1:]

                    if not segment.strip():
                        continue
                    evt: dict = {"line": segment}
                    if is_cr:
                        evt["progress"] = True
                    yield f"data: {json.dumps(evt)}\n\n"
        except GeneratorExit:
            proc.terminate()
            return

        # Flush any remaining bytes
        if buf.strip():
            line = buf.decode("utf-8", errors="replace").strip()
            if line:
                yield f"data: {json.dumps({'line': line})}\n\n"

        proc.stdout.close()
        proc.wait()
        yield f"data: {json.dumps({'done': True, 'code': proc.returncode})}\n\n"

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ------------------------------------------------------------------ #
#  API: scan
# ------------------------------------------------------------------ #

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(force=True) or {}
    cmd = [
        sys.executable, "-u", MAIN_PY, "scan",
        data.get("target", ""),
        "-p", data.get("ports", "1-1024"),
        "-t", str(data.get("timeout", 1.0)),
        "--threads", str(data.get("threads", 50)),
    ]
    if data.get("show_closed"):
        cmd.append("--show-closed")
    return _make_sse(cmd)


# ------------------------------------------------------------------ #
#  API: knock-client
# ------------------------------------------------------------------ #

@app.route("/api/knock-client", methods=["POST"])
def api_knock_client():
    data = request.get_json(force=True) or {}
    cmd = [
        sys.executable, "-u", MAIN_PY, "knock-client",
        "--target", data.get("target", ""),
        "--password", data.get("password", ""),
        "--delay", str(data.get("delay", 0.5)),
    ]
    return _make_sse(cmd)


# ------------------------------------------------------------------ #
#  API: router-setup (knock rules installed on the MikroTik itself)
# ------------------------------------------------------------------ #

def _connect_router(data: dict):
    """Open a RouterOS API connection from the request body."""
    from core.knocking.router_setup import RouterKnockConfigurator
    return RouterKnockConfigurator.connect(
        data["mikrotik_ip"],
        data.get("mikrotik_user", "admin"),
        data.get("mikrotik_password", ""),
        int(data.get("mikrotik_api_port", 8728)),
    )


def _router_error(message: str, status: int):
    return jsonify({"success": False, "message": message}), status


@app.route("/api/router/<action>", methods=["POST"])
def api_router(action: str):
    """Install, remove, inspect or revoke PortGuard rules on a router."""
    if action not in ("install", "remove", "status", "revoke"):
        return _router_error("Unknown action", 404)

    from config.settings import KNOCK_PORT_COUNT
    from core.knocking.router_setup import build_rules, plan_warnings
    from utils.crypto import password_to_ports
    from utils.network import parse_ports

    data = request.get_json(force=True) or {}
    if not data.get("mikrotik_ip"):
        return _router_error("IP MikroTik wajib diisi", 400)

    result: dict = {"success": True}
    knock_ports: list[int] = []
    protected: list[int] = []
    timeout = 60
    if action == "install":
        if not data.get("password"):
            return _router_error("Password wajib diisi", 400)
        try:
            timeout = int(float(data.get("timeout", 60)))
            protected = parse_ports(str(data.get("ports", "22")))
            knock_ports = password_to_ports(data["password"], KNOCK_PORT_COUNT)
            rules = build_rules(knock_ports, protected, timeout)
        except ValueError as exc:
            return _router_error(str(exc), 400)
        result.update(
            sequence=knock_ports, rules=rules,
            warnings=plan_warnings(knock_ports, protected),
        )
        if data.get("dry_run"):
            result["message"] = "Dry run: router tidak diubah"
            return jsonify(result)
    elif action == "revoke" and not data.get("ip"):
        return _router_error("IP klien wajib diisi", 400)

    try:
        cfg = _connect_router(data)
        if action == "install":
            cfg.install(knock_ports, protected, timeout)
            result["rules"] = cfg.status()
            result["message"] = "Aturan terpasang"
        elif action == "status":
            result["rules"] = cfg.status()
            result["message"] = f"{len(result['rules'])} aturan PortGuard terpasang"
        elif action == "remove":
            result["message"] = f"{cfg.remove()} aturan dihapus"
        else:
            result["message"] = (
                f"{cfg.revoke(data['ip'])} entri {data['ip']} dihapus dari daftar yang diizinkan"
            )
    except Exception as exc:  # connection, login or RouterOS errors
        return _router_error(f"Operasi router gagal: {exc}", 502)
    return jsonify(result)


# ------------------------------------------------------------------ #
#  API: knock-server
# ------------------------------------------------------------------ #

@app.route("/api/mikrotik/test", methods=["POST"])
def api_mikrotik_test():
    """Test koneksi ke MikroTik API."""
    data = request.get_json(force=True) or {}
    try:
        from core.knocking.firewall import MikroTikApiBackend
        backend = MikroTikApiBackend(
            router_ip=data.get("mikrotik_ip", ""),
            username=data.get("mikrotik_user", "admin"),
            password=data.get("mikrotik_password", ""),
            api_port=int(data.get("mikrotik_api_port", 8728)),
        )
        success, message = backend.test_connection()
        return jsonify({"success": success, "message": message})
    except Exception as exc:
        return jsonify({"success": False, "message": str(exc)})


@app.route("/api/knock-server/start", methods=["POST"])
def api_knock_server_start():
    global _server_proc
    data = request.get_json(force=True) or {}

    with _server_lock:
        if _server_proc and _server_proc.poll() is None:
            return jsonify({"error": "Server is already running"}), 400

        cmd = [
            sys.executable, "-u", MAIN_PY, "knock-server",
            "--password", data.get("password", "portguard"),
            "--open-port", str(data.get("open_port", 22)),
            "--timeout", str(data.get("timeout", 60.0)),
            "--host", data.get("host", "0.0.0.0"),
        ]

        # Tambah parameter MikroTik kalau diisi
        if data.get("mikrotik_ip"):
            cmd += ["--mikrotik", data.get("mikrotik_ip")]
            cmd += ["--mikrotik-user", data.get("mikrotik_user", "admin")]
            cmd += ["--mikrotik-password", data.get("mikrotik_password", "")]
            cmd += ["--mikrotik-api-port", str(data.get("mikrotik_api_port", 8728))]
        proc_ref: list = [None]
        resp = _make_sse(cmd, proc_ref=proc_ref)

        # Wait briefly for Popen to be created inside the generator
        import time
        time.sleep(0.05)
        if proc_ref[0] is not None:
            _server_proc = proc_ref[0]

        return resp


@app.route("/api/knock-server/stop", methods=["POST"])
def api_knock_server_stop():
    global _server_proc
    with _server_lock:
        if _server_proc and _server_proc.poll() is None:
            _server_proc.terminate()
            _server_proc = None
            return jsonify({"status": "stopped"})
    return jsonify({"status": "not_running"})


@app.route("/api/knock-server/status", methods=["GET"])
def api_knock_server_status():
    with _server_lock:
        running = _server_proc is not None and _server_proc.poll() is None
    return jsonify({"running": running})


# ------------------------------------------------------------------ #
#  Entry point
# ------------------------------------------------------------------ #

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"\n{'=' * 55}")
    print(f"  PortGuard Web UI v1.0.0")
    print(f"  Buka browser dan akses: http://localhost:{port}")
    print(f"{'=' * 55}\n")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
