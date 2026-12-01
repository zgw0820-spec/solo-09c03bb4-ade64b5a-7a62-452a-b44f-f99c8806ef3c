"""Entry point for the DHCP relay role (two access ports + shared giaddr)."""

from __future__ import annotations

import argparse
import os
import signal

from .config import RelayConfig
from .relay import RelayCore
from .web import create_app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="DHCPv4 relay with Option 82 (shared giaddr)")
    parser.add_argument("--giaddr", help="shared relay address (giaddr / UDP 67 listener)")
    parser.add_argument("--server-host")
    parser.add_argument("--server-port", type=int)
    parser.add_argument("--admin-port", type=int)
    args = parser.parse_args(argv)

    if args.giaddr:
        os.environ["RELAY_GIADDR_IP"] = args.giaddr
        os.environ["RELAY_GIADDR_VALUE"] = args.giaddr
    if args.server_host:
        os.environ["SERVER_HOST"] = args.server_host
    if args.server_port:
        os.environ["SERVER_PORT"] = str(args.server_port)
    if args.admin_port:
        os.environ["ADMIN_PORT"] = str(args.admin_port)

    config = RelayConfig.from_env()
    core = RelayCore(config)
    try:
        core.start()
    except OSError as exc:
        core.stop()
        print(f"[relay] cannot bind UDP ports: {exc}", flush=True)
        return 1
    app = create_app(
        core,
        "relay",
        "DHCP Relay · two access VLANs, one relay address",
        {"server": os.environ.get("SERVER_ADMIN_URL", "http://127.0.0.1:8081")},
    )

    def shutdown(signum, frame):  # pragma: no cover - signal path
        core.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"[relay] giaddr {config.giaddr} | admin http://{config.admin}", flush=True)
    try:
        app.run(host=config.admin.host, port=config.admin.port, threaded=True, use_reloader=False)
    except OSError as exc:
        print(f"cannot bind admin HTTP port: {exc}", flush=True)
        core.stop()
        return 1
    core.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
