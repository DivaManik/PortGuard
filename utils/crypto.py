"""Password-to-port-sequence derivation via SHA-256.

Converts a plaintext password into a list of port numbers by:
1. Hashing the password with SHA-256  →  64-char hex digest
2. Splitting the digest into 4-char chunks  →  each = one port number
3. Remapping ports below 1024 into the unprivileged range (1024–65535)
4. Shifting ports that web browsers refuse to connect to (+1 until allowed)
"""

import hashlib

from config.settings import BROWSER_BLOCKED_PORTS


def password_to_ports(password: str, count: int = 3) -> list[int]:
    """Derive a knock-port sequence from a plaintext password.

    Args:
        password: The plaintext password entered by the user.
        count:    Number of ports to generate (default 3).

    Returns:
        A list of *count* port numbers derived deterministically from
        the password.  The same password always produces the same list.

    Example:
        >>> password_to_ports("password")
        [24200, 18584, 55848]
    """
    digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
    ports: list[int] = []
    for i in range(count):
        chunk = digest[i * 4 : i * 4 + 4]
        port = int(chunk, 16)
        # Remap reserved/privileged ports into unprivileged range
        if port < 1024:
            port += 1024
        # Browsers send no packet to these ports, so a web client could never
        # knock on them. Moving on to the next port keeps the result deterministic.
        while port in BROWSER_BLOCKED_PORTS:
            port += 1
        ports.append(port)
    return ports
