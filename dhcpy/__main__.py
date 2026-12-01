"""`python -m dhcpy` dispatcher: ``python -m dhcpy <role> [args...]``."""

from __future__ import annotations

import sys

USAGE = """usage: python -m dhcpy <role> [args...]

roles:
  server   DHCPv4 server (Option 82 pool selection)   admin HTTP :8081
  relay    two-port DHCPv4 relay with shared giaddr   admin HTTP :8082
  client   PXE client harness (same MAC, two ports)   web UI     :8080
  demo     all three roles on loopback + HTTP UIs     client UI  :18080
  selftest run the loopback concurrency / re-bind self-test
"""


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in {"-h", "--help", "help"}:
        print(USAGE)
        return 0
    role, rest = argv[0], argv[1:]
    if role == "server":
        from . import server_main

        return server_main.main(rest)
    if role == "relay":
        from . import relay_main

        return relay_main.main(rest)
    if role == "client":
        from . import client_main

        return client_main.main(rest)
    if role == "demo":
        from . import lab_demo

        return lab_demo.main(rest)
    if role == "selftest":
        from . import lab_selftest

        return lab_selftest.main(rest)
    print(f"unknown role: {role}\n\n{USAGE}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
