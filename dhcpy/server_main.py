"""Entry point for the DHCP server role (UDP 67 + admin UI on 8081)."""

from __future__ import annotations

import argparse
import os
import signal

from .config import ServerConfig
from .server import DhcpServer
from .web import create_app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="DHCPv4 server (Option 82 aware)")
    parser.add_argument("--bind", help="UDP bind host (default from env)")
    parser.add_argument("--port", type=int, help="UDP bind port")
    parser.add_argument("--admin-port", type=int, help="admin UI port")
    args = parser.parse_args(argv)

    if args.bind:
        os.environ["SERVER_BIND_IP"] = args.bind
    if args.port:
        os.environ["SERVER_PORT"] = str(args.port)
    if args.admin_port:
        os.environ["ADMIN_PORT"] = str(args.admin_port)

    config = ServerConfig.from_env()
    core = DhcpServer(config)
    try:
        core.start()
    except OSError as exc:
        core.stop()
        print(f"[server] cannot bind UDP {config.bind}: {exc}", flush=True)
        return 1
    app = create_app(core, "server", "DHCP Server · Option 82 pool selector", {})

    def shutdown(signum, frame):  # pragma: no cover - signal path
        core.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"[server] UDP {config.bind} | admin http://{config.admin}", flush=True)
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
