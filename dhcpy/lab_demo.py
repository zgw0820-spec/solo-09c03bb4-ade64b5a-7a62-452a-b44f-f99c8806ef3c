"""Run the three roles as HTTP services on the loopback lab addresses.

Used by the no-Docker demo (``make demo`` / ``python -m dhcpy.lab_demo``) and
by the web/API tests.  Each role gets its own admin Flask app; the client's
web UI links to the relay and server pages.
"""

from __future__ import annotations

import argparse
import signal
import sys
import threading
import time

from .labnet import RELAY_IP, SERVER_IP, build_components
from .web import create_app


def serve_all(
    admin_ports: tuple[int, int, int] = (18080, 18081, 18082),
    ready_file: str | None = None,
    host: str = "127.0.0.1",
    bind_host: str = "127.0.0.1",
):
    server, relay, client = build_components(admin_ports)
    client_port = admin_ports[0]
    relay_port = admin_ports[2]
    server_port = admin_ports[1]
    internal_peers = {
        "server": f"http://{SERVER_IP}:{server_port}",
        "relay": f"http://{RELAY_IP}:{relay_port}",
    }
    admin_links = {
        "relay": f"http://{host}:{relay_port}",
        "server": f"http://{host}:{server_port}",
    }
    apps = {
        "server": create_app(server, "server", "DHCP Server · Option 82 pool selector", {}),
        "relay": create_app(relay, "relay", "DHCP Relay · two access VLANs, one relay address", admin_links),
        "client": create_app(
            client,
            "client",
            "PXE Client · cloned MAC on two access ports",
            internal_peers,
            link_peers=admin_links,
        ),
    }
    server.start()
    relay.start()
    client.start()
    threads = []
    for name, port in (("server", server_port), ("relay", relay_port), ("client", client_port)):
        thread = threading.Thread(
            target=apps[name].run,
            kwargs={"host": bind_host, "port": port, "threaded": True, "use_reloader": False},
            name=f"web-{name}",
            daemon=True,
        )
        thread.start()
        threads.append(thread)
    print(
        f"lab up: client UI http://{host}:{client_port} | relay http://{host}:{relay_port} "
        f"| server http://{host}:{server_port}",
        flush=True,
    )
    if ready_file:
        with open(ready_file, "w", encoding="utf-8") as fh:
            fh.write(f"{client_port}\n{relay_port}\n{server_port}\n")

    stop_event = threading.Event()

    def shutdown(signum=None, frame=None):
        stop_event.set()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    try:
        while not stop_event.is_set():
            time.sleep(0.2)
    finally:
        client.stop()
        relay.stop()
        server.stop()
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run the DHCP relay lab as local HTTP services")
    parser.add_argument("--client-port", type=int, default=18080)
    parser.add_argument("--server-port", type=int, default=18081)
    parser.add_argument("--relay-port", type=int, default=18082)
    parser.add_argument("--ready-file", help="write the bound HTTP ports here once up")
    parser.add_argument("--host", default="127.0.0.1", help="host advertised in peer links")
    parser.add_argument(
        "--bind-host", default="0.0.0.0", help="address the three HTTP servers listen on"
    )
    args = parser.parse_args(argv)
    return serve_all(
        (args.client_port, args.server_port, args.relay_port),
        args.ready_file,
        args.host,
        args.bind_host,
    )


if __name__ == "__main__":
    sys.exit(main())
