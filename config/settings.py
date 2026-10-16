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
DEFAULT_OPEN_PORT: int = 22
DEFAULT_KNOCK_HOST: str = "0.0.0.0"
KNOCK_STATE_EXPIRY: float = 10.0

# Password-based knocking
DEFAULT_KNOCK_PASSWORD: str = "portguard"
KNOCK_PORT_COUNT: int = 3

# MikroTik defaults
DEFAULT_MIKROTIK_USER: str = "admin"
DEFAULT_MIKROTIK_SSH_PORT: int = 22

# Router-side knocking (rules installed on MikroTik through the RouterOS API)
ROUTER_RULE_PREFIX: str = "PortGuard-"
AUTHORIZED_LIST: str = "portguard-authorized"
STAGE_LISTS: tuple[str, str] = ("portguard-stage1", "portguard-stage2")
STAGE_TIMEOUT_SECONDS: int = 10
# Ports that must never be protected: PortGuard itself needs them.
FORBIDDEN_PROTECTED_PORTS: tuple[int, ...] = (8728, 8729)
# Management ports: protecting them locks out anyone who has not knocked.
LOCKOUT_RISK_PORTS: tuple[int, ...] = (80, 8291)
# Ports the router already listens on; a knock port here would not be silent.
ROUTER_SERVICE_PORTS: tuple[int, ...] = (2000, 8291, 8728, 8729)
