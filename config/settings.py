"""Application-wide default settings and constants."""

# Application metadata
APP_NAME = "PortGuard"
APP_VERSION = "1.0.0"
APP_DESCRIPTION = (
    "TCP Connect Scan & Port Knocking Tool for Network Security"
)

# Scanner defaults
DEFAULT_TIMEOUT: float = 1.0
DEFAULT_THREADS: int = 50
# Extra passes that re-probe ports reported FILTERED (a lost probe under heavy
# concurrency looks the same as a firewall drop), and the thread cap for them.
DEFAULT_RETRIES: int = 1
# Windows reports a refused connect only after ~2s because it re-sends the SYN.
# Limiting the SYN retransmissions on each probe socket cuts that to ~0.5s.
DEFAULT_FAST_REFUSAL: bool = True
FAST_REFUSAL_SYN_RETRIES: int = 1
RETRY_MAX_THREADS: int = 50
MAX_THREADS: int = 500
DEFAULT_PORT_RANGE: str = "1-1024"

# Well-known ports for display enrichment
WELL_KNOWN_PORTS: dict[int, str] = {
    20: "FTP Data",
    21: "FTP Control",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    2000: "MikroTik Bandwidth Test",
    8291: "MikroTik Winbox",
    8728: "MikroTik API",
    8729: "MikroTik API-SSL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP Proxy",
    8443: "HTTPS Alt",
    27017: "MongoDB",
}

# Port Knocking defaults
DEFAULT_KNOCK_SEQUENCE: list[int] = [7000, 8000, 9000]
DEFAULT_KNOCK_DELAY: float = 0.5
DEFAULT_KNOCK_TIMEOUT: float = 60.0

# Password-based knocking
KNOCK_PORT_COUNT: int = 3

# MikroTik defaults
DEFAULT_MIKROTIK_USER: str = "admin"

# Router-side knocking (rules installed on MikroTik through the RouterOS API)
ROUTER_RULE_PREFIX: str = "PortGuard-"
AUTHORIZED_LIST: str = "portguard-authorized"
STAGE_LISTS: tuple[str, str] = ("portguard-stage1", "portguard-stage2")
STAGE_TIMEOUT_SECONDS: int = 10
# Order guard: a knock that arrives out of order (port 2 without stage 1, port 3
# without stage 2) puts the source on this list; while it is listed, every knock
# port is refused. A browser repeats each knock about ten times over roughly two
# seconds, so late repeats must not be able to rebuild a valid sequence. The
# timeout has to outlast those repeats (about 5.5 s were measured).
BAD_LIST: str = "portguard-bad"
BAD_TIMEOUT_SECONDS: int = 15
# Scan guard: a source that touches many different ports in a short time (a sweep over
# the knock stages) is put on a block list. The psd value is
# "weight threshold, delay, low-port weight, high-port weight"; a legitimate knock
# touches only 3 ports (weight 3), far below the threshold of 21.
BLOCKED_LIST: str = "portguard-blocked"
SCAN_DETECT: str = "21,3s,3,1"
BLOCK_TIMEOUT_SECONDS: int = 3600

# Password policy for the knock password (a weak password is guessable by dictionary)
MIN_PASSWORD_LENGTH: int = 10
# Ports that must never be protected: PortGuard itself needs them.
FORBIDDEN_PROTECTED_PORTS: tuple[int, ...] = (8728, 8729)
# Management ports: protecting them locks out anyone who has not knocked.
LOCKOUT_RISK_PORTS: tuple[int, ...] = (80, 8291)
# Ports the router already listens on; a knock port here would not be silent.
ROUTER_SERVICE_PORTS: tuple[int, ...] = (2000, 8291, 8728, 8729)
# Ports browsers refuse to connect to (fetch sends no packet). Only those >= 1024
# matter for knocking, because knock ports are never below 1024.
BROWSER_BLOCKED_PORTS: frozenset[int] = frozenset({
    1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566,
    6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080,
})
