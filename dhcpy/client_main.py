"""Entry point for the PXE client harness (web UI on port 8080)."""

from __future__ import annotations

import argparse
import os
import signal

from .client import ClientCore
from .config import ClientConfig
from .web import create_app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="PXE client harness (two access ports, one MAC)")
    parser.add_argument("--web-port", type=int)
    args = parser.parse_args(argv)
    if args.web_port:
        os.environ["WEB_PORT"] = str(args.web_port)

    config = ClientConfig.from_env()
    core = ClientCore(config)
    try:
        core.start()
    except OSError as exc:
        core.stop()
        print(f"[client] cannot bind UDP ports: {exc}", flush=True)
        return 1
    app = create_app(
        core,
        "client",
        "PXE Client · cloned MAC on two access ports",
        {
            "relay": config.relay_admin_url,
            "server": config.server_admin_url,
        },
        link_peers={
            "relay": os.environ.get("RELAY_WEB_URL", "http://localhost:8082"),
            "server": os.environ.get("SERVER_WEB_URL", "http://localhost:8081"),
        },
    )

    def shutdown(signum, frame):  # pragma: no cover - signal path
        core.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"[client] web http://{config.web}", flush=True)
    try:
        app.run(host=config.web.host, port=config.web.port, threaded=True, use_reloader=False)
    except OSError as exc:
        print(f"cannot bind web HTTP port: {exc}", flush=True)
        core.stop()
        return 1
    core.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main)
