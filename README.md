# DHCPv4 relay + Option 82 lab (PXE cloned VMs, two access VLANs, one relay address)

Local, fully self-contained DHCPv4 drill: a PXE client harness, a two-port
DHCP relay and an Option-82-aware DHCP server, all built with **Flask + Scapy**
and wired through real **UDP sockets**. Optionally run it with **Docker
Compose**; there is also a Docker-free loopback mode for machines without a
container engine.

```
                       shared relay address 172.30.0.3 (one giaddr for both VLANs)
 client port A --VLAN10--> relay access port A --\
                                                   >-- srvnet --> DHCP server 172.30.0.2:67
 client port B --VLAN20--> relay access port B --/                    |
                                                                     Offer (yiaddr + Option 82 echoed)
                                                                     |
 client port A <--VLAN10-- relay access port A <-- forward only to the port that asked,
 client port B <--VLAN20-- relay access port B <-- Option 82 stripped
```

## What is implemented

| Requirement | Where |
|---|---|
| Web page lets both access ports send DHCPv4 Discover **concurrently with the same MAC and the same transaction id** | `dhcpy/client.py::concurrent_discover`, buttons on the client UI (`:8080`), `POST /api/client/concurrent` |
| Server picks the address pool **from the relay's Option 82** (per access VLAN) | `dhcpy/server.py`, `dhcpy/option82.py` |
| Server **echoes that Option 82** in the Offer | `dhcpy/packets.py::build_offer` |
| Relay forwards the Offer **only to the originating access port**, **after removing Option 82** | `dhcpy/relay.py::handle_offer_datagram`, `packets.strip_option82_and_forward` |
| Web page can **delay the server's reply**, re-bind a VLAN while waiting and re-send immediately | server UI (`:8081`) `POST /api/delay` (one-shot or sticky), client UI proxies `/api/server/delay`, relay UI `POST /api/bind` |
| Relay **drops the late Offer for the old binding even after switching back to the original VLAN** | binding id (port + generation) inside Option 82 sub-option 1, checked against the *current* binding, not the current VLAN |
| Each port's **actually received Offers are visible** in the web UI | client UI, "Offers actually received on this port" tables + `/api/lab` |
| **A failed first Offer send releases the address** instead of stranding it on the MAC | `dhcpy/server.py::LeaseManager.offer_finished`: the lease is freed only when no Offer for the allocation was ever sent and no other Offer is waiting or in flight |
| Web page can **inject controllable Offer send failures** (one-shot or sticky) | server UI (`:8081`) `POST /api/sendfail`, client UI proxies `/api/server/sendfail`; stats `send_failed` / `released_after_send_failure` |
| Docker Compose startup | `docker-compose.yml`, `Dockerfile`, `docker/entrypoint.sh` |

### Option 82 layout used here

```
Option 82
├─ sub-option 1 (Agent Circuit ID): "port=A;vlan=10;bind=A-000003"
└─ sub-option 2 (Agent Remote ID):  "relay-shared-01"
```

`bind=<port>-<generation>` is the relay's binding id. Every re-bind of an access
port increments its generation. An Offer is only forwarded when its Option 82
carries the binding id **currently installed** on that port — so the sequence
`A: VLAN10 → VLAN20 → VLAN10` invalidates the first Discover's Offer even though
the port is on VLAN 10 again.

## Quick start (Docker Compose)

```bash
docker compose up --build -d
docker compose ps
```

| UI | URL | Role |
|---|---|---|
| Client / PXE harness | http://localhost:8080 | send Discovers, see exactly which Offers each port received |
| DHCP server | http://localhost:8081 | view pools / leases / Offers, arm a reply delay |
| DHCP relay | http://localhost:8082 | view/change the VLAN binding per access port, see forwarded and dropped Offers |

The client page also has the relay re-bind and server-delay controls built in, so
the "delay the reply, switch the VLAN, send again" scenario is a few clicks on a
single page.

Stop with `docker compose down -v`.

## Quick start without Docker (loopback)

No container engine needed; all three roles run in one process on
`127.0.0.0/8` with high UDP ports (20067–20072) and HTTP ports 18080/18081/18082:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m dhcpy.lab_demo      # or: make demo
```

Then open http://127.0.0.1:18080 (client), :18081 (server), :18082 (relay).
Each role can also be started on its own:

```bash
python -m dhcpy server --bind 127.0.1.2 --port 20067 --admin-port 18081
python -m dhcpy relay  --giaddr 127.0.2.1 --server-host 127.0.1.2 --server-port 20067 --admin-port 18082
python -m dhcpy client --web-port 18080
```

(Standalone mode reads the same `SERVER_*` / `RELAY_*` / `CLIENT_*` environment
variables as the Compose file; see `dhcpy/config.py`.)

## Self-test

```bash
.venv/bin/python -m dhcpy.lab_selftest --json selftest-report.json   # or: make selftest
.venv/bin/python -m unittest discover -s tests -t . -v               # or: make test
```

The self-test starts server + relay + client on loopback and checks:

* **C1** both ports send a Discover concurrently from one barrier with the same
  MAC and same xid, both get answers
* **C2** Offers come from the VLAN-10 / VLAN-20 pools according to Option 82
* **C3** the relay stripped Option 82 before handing the Offer to the client
* **C4** the server echoed the exact Option 82 it received
* **C5** 20 repeated concurrent rounds: every Offer stays on its access port
* **C6** delayed reply + re-bind 10→20→10: the late Offer is dropped even though
  the current VLAN equals the Offer's VLAN (binding id mismatch); the relay log
  records `offer binding A-000001 (VLAN 10) vs current binding A-000003
  (VLAN 10)`
* **C7/C8** the next Discover after a re-bind gets the current VLAN's pool
* **C9** a Discover without Option 82 (direct, no relay) is ignored
* **C10** one cloned MAC holds one lease per VLAN
* **C11** with a single free address and an injected send failure on the first
  Offer, the address is released immediately and the next Discover (another
  MAC) gets it
* **C12** a zero-delay retransmit from the same MAC is answered while the
  first Offer is still delayed; the late Offer arrives later for the same
  lease, and another MAC is served from the pool's remaining free addresses
* **C13** when an Offer was already sent for the allocation, a failed
  retransmission keeps the lease (no release), and the next Discover is
  served normally

Test suite (`tests/`, 57 tests): Option 82 TLV encode/decode incl. malformed
input, Scapy packet round-trips, relay stripping/re-adding Option 82, full
end-to-end UDP tests, Offer send-failure release/retention logic (pure
`LeaseManager` tests plus socket-level tests with a one-address pool and
injected `sendto()` errors), HTTP API tests for all three apps (including
the client's proxy to the relay/server admin APIs and the send-failure
controls), a static check that every UI button points at a routed endpoint,
the page `<script>` run under `node` with a DOM stub (`node --check` +
render assertions), and Compose topology checks that parse
`docker-compose.yml` and feed its environment blocks through the real
config classes (shared giaddr, per-VLAN pools, client→access-port wiring,
trusted relay/server allow-lists).

## Hardening details

* The relay only accepts Offers **from the configured server address(es)**
  (`RELAY_ALLOWED_SERVERS`) whose `giaddr` equals the shared relay address.
* The server only trusts Option 82 that arrives through a relay (`giaddr != 0`)
  and, with `SERVER_TRUSTED_RELAYS`, only from known relay addresses — a client
  cannot inject Option 82 to pick its own pool.
* The relay discards any client-supplied Option 82 and replaces it.
* A re-bind invalidates (and prunes) every pending Discover for that port, so a
  late Offer can never be matched to a request from an older binding.
* A lease whose first Offer could not be sent (UDP `sendto()` error) is
  released immediately, unless an Offer for the same allocation already went
  out or another one is still waiting/in flight — a failed send can no longer
  strand the last free address on a dead MAC.
* UDP sockets are bound without `SO_REUSEADDR`, so a second process on the same
  DHCP port fails fast with a clear message instead of silently splitting
  traffic.

## Repo layout

```
dhcpy/
  config.py      env-driven config (endpoints, VLAN pools, allowed VLANs/servers)
  option82.py    RFC 3046 encode/decode/match helpers
  packets.py     Scapy Discover/Offer build, relay rewrite, Option 82 strip
  client.py      two-port PXE harness, barrier-synchronised concurrent Discover
  relay.py       per-port Option 82, pending table, binding-id validation
  server.py      Option-82 pool selection, echoed Option 82, delayed Offers
  web.py         Flask admin API + single-page UI for all roles
  labnet.py      loopback address plan
  lab_demo.py    all three roles + HTTP UIs (no Docker)
  lab_selftest.py concurrency / re-bind self-test
  __main__.py, selftest.py runners
  *_main.py      per-role entry points
docker/entrypoint.sh, Dockerfile, docker-compose.yml
tests/
```
