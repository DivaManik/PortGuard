"""PortGuard Web UI server.

Serves the browser-based interface and proxies commands to the CLI
via Server-Sent Events (SSE) for real-time streaming output.

Run:
    pip install flask
    python web_server.py
Then open http://localhost:5000 in your browser.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import subprocess
import sys
import time
from functools import wraps

try:
    from flask import Flask, Response, jsonify, redirect, request, send_from_directory, session
except ImportError:
    print("[ERROR] Flask is not installed.")
    print("        Install it with: pip install flask")
    sys.exit(1)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
MAIN_PY = os.path.join(BASE_DIR, "main.py")

def _load_env_file(path: str) -> None:
    """Load KEY=VALUE lines from a .env file; real environment variables win."""
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
    except OSError:
        pass


_load_env_file(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)

# ------------------------------------------------------------------ #
#  Admin authentication (guards only the router-configuration API)
# ------------------------------------------------------------------ #

# Password comes from the environment; if unset a random one is generated
# at startup and printed, so there is never a hard-coded default password.
ADMIN_PASSWORD = os.environ.get("PORTGUARD_ADMIN_PASSWORD") or secrets.token_urlsafe(9)
ADMIN_PASSWORD_GENERATED = "PORTGUARD_ADMIN_PASSWORD" not in os.environ
app.secret_key = os.environ.get("PORTGUARD_SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")

MAX_LOGIN_FAILURES = 5
LOGIN_LOCK_SECONDS = 300
_login_failures: dict[str, tuple[int, float]] = {}  # ip -> (count, locked_until)


def _locked_seconds(ip: str) -> int:
    count, until = _login_failures.get(ip, (0, 0.0))
    remaining = int(until - time.time())
    if remaining > 0:
        return remaining
    if until:  # lock expired
        _login_failures.pop(ip, None)
    return 0


def admin_required(view):
    """Reject the request with 401 unless the session is logged in as admin."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return jsonify({"success": False,
                            "message": "Login admin diperlukan"}), 401
        return view(*args, **kwargs)
    return wrapper

# ------------------------------------------------------------------ #
#  Static files
# ------------------------------------------------------------------ #

@app.route("/")
def index():
    """The server's own machine (localhost) gets the admin dashboard; every
    other device is sent to the public knock page."""
    if request.remote_addr in ("127.0.0.1", "::1"):
        return send_from_directory(WEB_DIR, "index.html")
    return redirect("/client")


@app.route("/admin")
def admin_page():
    """Admin dashboard (the page itself shows a login screen until signed in)."""
    return send_from_directory(WEB_DIR, "index.html")


@app.route("/client")
def client_page():
    """Public knock page: the knock is sent by the visitor's own browser."""
    return send_from_directory(WEB_DIR, "client.html")


# ------------------------------------------------------------------ #
#  API: admin login / logout / status
# ------------------------------------------------------------------ #

@app.route("/api/admin/login", methods=["POST"])
def api_admin_login():
    ip = request.remote_addr or "?"
    wait = _locked_seconds(ip)
    if wait:
        return jsonify({"success": False,
                        "message": f"Terlalu banyak percobaan. Coba lagi dalam {wait} detik"}), 429
    data = request.get_json(force=True, silent=True) or {}
    supplied = str(data.get("password", ""))
    if hmac.compare_digest(supplied.encode(), ADMIN_PASSWORD.encode()):
        _login_failures.pop(ip, None)
        session.clear()
        session["admin"] = True
        return jsonify({"success": True, "message": "Login berhasil"})
    count = _login_failures.get(ip, (0, 0.0))[0] + 1
    until = time.time() + LOGIN_LOCK_SECONDS if count >= MAX_LOGIN_FAILURES else 0.0
    _login_failures[ip] = (count, until)
    return jsonify({"success": False, "message": "Password salah"}), 401


@app.route("/api/admin/logout", methods=["POST"])
def api_admin_logout():
    session.clear()
    return jsonify({"success": True})


@app.route("/api/admin/status")
def api_admin_status():
    return jsonify({"admin": bool(session.get("admin"))})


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
@admin_required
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
    if data.get("source_ip"):
        cmd += ["--source-ip", data["source_ip"]]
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


@app.route("/api/knock/ports", methods=["POST"])
@admin_required
def api_knock_ports():
    """Knock sequence for a password, shown to the admin so it can be handed to clients."""
    from config.settings import KNOCK_PORT_COUNT
    from utils.crypto import password_to_ports
    from utils.password_policy import weak_reasons

    data = request.get_json(force=True, silent=True) or {}
    password = str(data.get("password", ""))
    if not password:
        return _router_error("Password wajib diisi", 400)
    return jsonify({"success": True, "weak": weak_reasons(password),
                    "sequence": password_to_ports(password, KNOCK_PORT_COUNT)})


@app.route("/api/router/<action>", methods=["POST"])
@admin_required
def api_router(action: str):
    """Install, remove, inspect or revoke PortGuard rules on a router."""
    if action not in ("install", "remove", "status", "revoke", "clients"):
        return _router_error("Unknown action", 404)

    from config.settings import KNOCK_PORT_COUNT
    from core.knocking.router_setup import build_rules, plan_warnings
    from utils.crypto import password_to_ports
    from utils.network import local_ip_for, parse_ports
    from utils.password_policy import weak_reasons

    data = request.get_json(force=True) or {}
    if not data.get("mikrotik_ip"):
        return _router_error("IP MikroTik wajib diisi", 400)

    result: dict = {"success": True}
    knock_ports: list[int] = []
    protected: list[int] = []
    timeout = 60
    trusted_ip = None
    if action == "install":
        if not data.get("password"):
            return _router_error("Password wajib diisi", 400)
        weak = weak_reasons(str(data["password"]))
        if weak:
            return _router_error("Password terlalu lemah: " + ", ".join(weak), 400)
        trusted_ip = local_ip_for(data["mikrotik_ip"])
        try:
            timeout = int(float(data.get("timeout", 60)))
            protected = parse_ports(str(data.get("ports", "22")))
            knock_ports = password_to_ports(data["password"], KNOCK_PORT_COUNT)
            rules = build_rules(knock_ports, protected, timeout, trusted_ip)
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
            cfg.install(knock_ports, protected, timeout, trusted_ip)
            result["rules"] = cfg.status()
            result["message"] = "Aturan terpasang"
        elif action == "status":
            result["rules"] = cfg.status()
            result["message"] = f"{len(result['rules'])} aturan PortGuard terpasang"
        elif action == "clients":
            result["clients"] = cfg.authorized_clients()
            result["message"] = f"{len(result['clients'])} klien terotorisasi"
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
#  Entry point
# ------------------------------------------------------------------ #

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"\n{'=' * 55}")
    print(f"  PortGuard Web UI v1.0.0")
    print(f"  Klien (knock) : http://<IP-komputer>:{port}")
    print(f"  Admin         : http://localhost:{port}")
    if ADMIN_PASSWORD_GENERATED:
        print(f"  Password admin (acak, sekali jalan): {ADMIN_PASSWORD}")
        print("  Tetapkan tetap: set PORTGUARD_ADMIN_PASSWORD=<password>")
    print(f"{'=' * 55}\n")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
