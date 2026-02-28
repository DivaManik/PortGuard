"""PortGuard — TCP Connect Scan & Port Knocking Tool.

Entry point for the application.  Run with:

    python main.py scan <target> [options]
    python main.py knock-server [options]
    python main.py knock-client --target <host> [options]
    python main.py --help
"""

import sys

from cli.app import run


def main() -> None:
    """Launch the application with top-level exception handling."""
    try:
        run()
    except KeyboardInterrupt:
        sys.stdout.write("\n[!] Interrupted.\n")
        sys.exit(130)


if __name__ == "__main__":
    main()
