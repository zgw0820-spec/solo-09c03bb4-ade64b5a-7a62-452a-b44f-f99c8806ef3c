"""HTTP admin API + single-page UI, shared by the three roles.

Endpoints
---------
GET  /api/state              role-specific state snapshot
GET  /api/health             liveness probe
POST /api/bind               relay: {"port": "A", "vlan": 20}
POST /api/delay              server: {"seconds": 8, "sticky": false}
POST /api/delay/clear        server: cancel the pending delay
POST /api/sendfail           server: {"times": 1, "sticky": false} - inject Offer send failures
POST /api/sendfail/clear     server: cancel the injected send failures
POST /api/reset              server: drop all leases
POST /api/client/discover    client: {"port": "A", "xid": "0xC0FFEE01", "vlan": 10}
POST /api/client/concurrent  client: {"xid": "0xC0FFEE01"} - both ports at once
POST /api/client/clear       client: clear the per-port histories
GET  /api/lab                client: aggregated {client, relay, server} state
POST /api/relay/bind         client -> relay: proxy to the relay's /api/bind
POST /api/server/delay       client -> server: proxy to /api/delay
POST /api/server/delay/clear client -> server: proxy to /api/delay/clear
POST /api/server/sendfail    client -> server: proxy to /api/sendfail
POST /api/server/sendfail/clear client -> server: proxy to /api/sendfail/clear
POST /api/server/reset       client -> server: proxy to /api/reset
"""

from __future__ import annotations

import functools
import json
import urllib.error
import urllib.request

from flask import Flask, jsonify, request

from . import __version__

PAGE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>__TITLE__</title>
<style>
 body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin: 1.5rem; background:#0f1419; color:#e6e6e6; }
 h1 { font-size: 1.1rem; margin: 0 0 .4rem; }
 h2 { font-size: .95rem; margin: 1.3rem 0 .5rem; color:#8ecae6; }
 a { color:#8ecae6; }
 table { border-collapse: collapse; width: 100%; font-size: .78rem; margin-bottom: .6rem; }
 th, td { border: 1px solid #2a3644; padding: .25rem .45rem; text-align: left; vertical-align: top; }
 th { background:#18222d; }
 .ok { color:#6ee7a8; } .bad { color:#ff7b72; } .warn { color:#f0c674; }
 .muted { color:#7d8b99; }
 pre { background:#161c24; padding:.5rem; border:1px solid #2a3644; overflow:auto; max-height:22rem; font-size:.72rem; }
 .row { display:flex; gap:.6rem; flex-wrap:wrap; align-items:center; margin:.45rem 0; font-size:.8rem; }
 .card { border:1px solid #2a3644; padding:.6rem .8rem; margin:.6rem 0; }
 input, select, button { font-family: inherit; font-size:.78rem; background:#161c24; color:#e6e6e6; border:1px solid #37475a; padding:.25rem .4rem; }
 button { cursor:pointer; } button:hover { border-color:#8ecae6; }
</style>
</head>
<body>
<h1>__TITLE__ <span class="muted">role: __ROLE__</span></h1>
<div class="row muted">__PEERS__</div>
<div id="controls"></div>
<div id="main">loading…</div>
<script>
const ROLE = "__ROLE__";
function v(id) { return document.getElementById(id).value; }
function check(id) { const el = document.getElementById(id); return el ? el.checked : false; }
function fmtTs(ts) { return ts ? new Date(ts*1000).toLocaleTimeString() : ''; }
async function api(path, body) {
  const opts = body === undefined ? {} : {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)};
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.ok === false) alert(JSON.stringify(data));
  await refresh();
  return data;
}
function table(rows, cols) {
  if (!rows || !rows.length) return '<div class="muted">(empty)</div>';
  let h = '<table><tr>' + cols.map(c => '<th>' + c[0] + '</th>').join('') + '</tr>';
  for (const r of rows) h += '<tr>' + cols.map(c => '<td>' + (c[1](r) ?? '') + '</td>').join('') + '</tr>';
  return h + '</table>';
}
function renderControls() {
  const B = " ";
  if (ROLE === 'relay') {
    return '<div class="row">re-bind <select id="bind-port"><option>A</option><option>B</option></select>'
      + ' to VLAN <select id="bind-vlan"><option>10</option><option>20</option></select>'
      + B + '<button data-act="relay-bind" data-url="/api/bind">Apply binding</button>'
      + '<span class="muted">each change installs a new binding id; Offers from older ids are dropped</span></div>';
  }
  if (ROLE === 'server') {
    return '<div class="row">delay next Offer <input id="delay-s" type="number" min="0" max="60" step="0.5" value="8" style="width:5rem">s'
      + ' <label><input id="delay-sticky" type="checkbox"> sticky</label>'
      + B + '<button data-act="server-delay" data-url="/api/delay">Arm delay</button>'
      + B + '<button data-act="server-delay-clear" data-url="/api/delay/clear">Clear delay</button>'
      + B + '<button data-act="server-reset" data-url="/api/reset">Reset leases</button></div>'
      + '<div class="row">fail Offer sends <input id="sendfail-n" type="number" min="1" max="100" step="1" value="1" style="width:4.5rem"> time(s)'
      + ' <label><input id="sendfail-sticky" type="checkbox"> sticky</label>'
      + B + '<button data-act="server-sendfail" data-url="/api/sendfail">Arm send failure</button>'
      + B + '<button data-act="server-sendfail-clear" data-url="/api/sendfail/clear">Clear send failure</button>'
      + '<span class="muted">injected sendto() errors: a failed first Offer releases the address</span></div>'
      + '<div class="muted">server-side delay: the Offer is sent on a timer, so the relay can be re-bound meanwhile</div>';
  }
  return '<div class="card"><div class="row">'
    + 'port <select id="d-port"><option>A</option><option>B</option></select>'
    + ' xid <input id="d-xid" value="0xC0FFEE01" style="width:7.5rem">'
    + B + '<button data-act="discover" data-url="/api/client/discover">Send Discover on this port</button>'
    + B + '<button data-act="concurrent" data-url="/api/client/concurrent">Send concurrently on A and B (same MAC + xid)</button>'
    + '</div><div class="row muted">The client always sends on the VLAN the relay has bound to that port; '
    + 'change it with the relay control below, then send again.</div><div class="row">'
    + 'delay server reply <input id="delay-s" type="number" min="0" max="60" step="0.5" value="8" style="width:5rem">s'
    + B + '<button data-act="server-delay" data-url="/api/server/delay">Arm server delay</button>'
    + B + '<button data-act="server-delay-clear" data-url="/api/server/delay/clear">Clear delay</button>'
    + '</div><div class="row">'
    + 'fail server Offer sends <input id="sendfail-n" type="number" min="1" max="100" step="1" value="1" style="width:4.5rem"> time(s)'
    + ' <label><input id="sendfail-sticky" type="checkbox"> sticky</label>'
    + B + '<button data-act="server-sendfail" data-url="/api/server/sendfail">Arm send failure</button>'
    + B + '<button data-act="server-sendfail-clear" data-url="/api/server/sendfail/clear">Clear send failure</button>'
    + '</div><div class="row">'
    + 're-bind relay port <select id="bind-port"><option>A</option><option>B</option></select>'
    + ' to VLAN <select id="bind-vlan"><option>10</option><option>20</option></select>'
    + B + '<button data-act="relay-bind" data-url="/api/relay/bind">Apply binding</button>'
    + B + '<button data-act="client-clear" data-url="/api/client/clear">Clear client logs</button>'
    + '</div></div>';
}
function actionPayload(act) {
  if (act === 'relay-bind') return {port: v('bind-port'), vlan: +v('bind-vlan')};
  if (act === 'server-delay') return {seconds: +v('delay-s'), sticky: check('delay-sticky')};
  if (act === 'server-sendfail') return {times: +v('sendfail-n'), sticky: check('sendfail-sticky')};
  if (act === 'discover') return {port: v('d-port'), xid: v('d-xid')};
  if (act === 'concurrent') return {xid: v('d-xid')};
  return {};
}
document.addEventListener('click', function (event) {
  const button = event.target.closest('button[data-url]');
  if (!button || !button.dataset.act) return;
  api(button.dataset.url, actionPayload(button.dataset.act));
});
function portSection(name, p) {
  let h = '<h2>Port ' + name + ' <span class="muted">(local VLAN ' + p.vlan + ', relay ' + p.relay + ', bind ' + p.bind + ')</span></h2>';
  h += '<h3 class="muted" style="font-size:.8rem;margin:.4rem 0">Discovers sent</h3>' + table(p.sent, [
    ['time', r => fmtTs(r.sent_at)], ['xid', r => r.xid], ['MAC', r => r.mac], ['local VLAN', r => r.vlan],
    ['marker', r => r.marker], ['answered', r => r.answered ? '<span class="ok">yes</span>' : '<span class="warn">pending</span>']
  ]);
  h += '<h3 class="muted" style="font-size:.8rem;margin:.4rem 0">Offers actually received on this port</h3>' + table(p.offers, [
    ['time', r => fmtTs(r.ts)], ['xid', r => r.xid], ['yiaddr', r => '<b>' + r.yiaddr + '</b>'], ['router', r => r.router],
    ['domain', r => r.domain], ['tftp', r => r.tftp], ['bootfile', r => r.bootfile], ['from', r => r.from],
    ['Option 82', r => r.has_option82 ? '<span class="bad">present (leak)</span>' : '<span class="ok">stripped</span>'],
    ['marker', r => r.marker]
  ]);
  return h;
}
function relaySection(r) {
  let h = '<h2>Relay bindings</h2>' + table(Object.values(r.bindings || {}), [
    ['port', x => x.port], ['VLAN', x => x.vlan], ['binding id', x => x.binding_id],
    ['generation', x => x.generation], ['updated', x => fmtTs(x.updated_at)]
  ]);
  h += '<h2>Relay: pending Discovers (relayed, waiting for an Offer)</h2>' + table(r.pending, [
    ['port', x => x.port], ['VLAN', x => x.vlan], ['binding', x => x.binding],
    ['xid', x => x.xid], ['client', x => x.client], ['age s', x => x.age]
  ]);
  h += '<h2>Relay: forwarded Offers</h2>' + table(r.forwarded, [
    ['time', x => fmtTs(x.ts)], ['port', x => x.port], ['VLAN', x => x.vlan], ['binding', x => x.binding],
    ['xid', x => x.xid], ['yiaddr', x => x.yiaddr], ['client', x => x.client], ['age s', x => x.delay]
  ]);
  h += '<h2>Relay: dropped Offers</h2>' + table(r.dropped, [
    ['time', x => fmtTs(x.ts)], ['reason', x => '<span class="bad">' + x.reason + '</span>'], ['xid', x => x.xid],
    ['port', x => x.port], ['Offer binding', x => x.offer_binding], ['Offer VLAN', x => x.offer_vlan],
    ['current binding', x => x.current_binding], ['current VLAN', x => x.current_vlan],
    ['yiaddr', x => x.yiaddr], ['detail', x => x.detail]
  ]);
  return h;
}
function serverSection(s) {
  let h = '<h2>Pools</h2>' + table(s.pools, [
    ['VLAN', x => x.vlan], ['CIDR', x => x.cidr], ['range', x => x.range], ['router', x => x.router],
    ['domain', x => x.domain], ['lease', x => x.lease_time + 's'], ['tftp', x => x.tftp]
  ]);
  const leases = [];
  for (const list of Object.values(s.leases || {})) for (const l of list) leases.push(l);
  h += '<h2>Leases</h2>' + table(leases, [
    ['VLAN', x => x.vlan], ['IP', x => x.ip], ['MAC', x => x.mac], ['binding', x => x.binding],
    ['xid', x => x.xid], ['pool', x => x.pool],
    ['Offers sent', x => x.offers_sent], ['Offers pending', x => x.offers_pending]
  ]);
  h += '<h2>Offers sent</h2>' + table(s.offers, [
    ['time', x => fmtTs(x.ts)], ['xid', x => x.xid], ['VLAN', x => x.vlan], ['binding', x => x.binding],
    ['yiaddr', x => x.yiaddr], ['to relay', x => x.relay], ['delay s', x => x.delay]
  ]);
  h += '<h2>Delay</h2><div class="muted">' + JSON.stringify(s.delay) + '</div>';
  h += '<h2>Send failure injection</h2><div class="muted">' + JSON.stringify(s.sendfail) + '</div>';
  return h;
}
function statsLine(s) {
  const st = (s && s.stats) || {};
  return '<h2>Stats</h2><div class="muted">' + Object.entries(st).map(([k, val]) => k + '=' + val).join(' · ') + '</div>';
}
function renderState(s) {
  let h = '';
  if (ROLE === 'relay') h = relaySection(s);
  else if (ROLE === 'server') h = serverSection(s);
  else {
    for (const [name, p] of Object.entries(s.ports || {})) h += portSection(name, p);
    h += '<h2>Stray Offers (no matching Discover on that port)</h2>' + table(s.stray_offers, [
      ['time', x => fmtTs(x.ts)], ['port', x => x.port], ['xid', x => x.xid], ['yiaddr', x => x.yiaddr],
      ['domain', x => x.domain], ['marker', x => x.marker]
    ]);
  }
  return h + statsLine(s);
}
function renderLab(lab) {
  const c = lab.client;
  let h = '';
  if (lab.errors && lab.errors.length) h += '<div class="row bad">peer errors: ' + lab.errors.join(' | ') + '</div>';
  for (const [name, p] of Object.entries(c.ports || {})) h += portSection(name, p);
  h += '<h2>Stray Offers (no matching Discover on that port)</h2>' + table(c.stray_offers, [
    ['time', x => fmtTs(x.ts)], ['port', x => x.port], ['xid', x => x.xid], ['yiaddr', x => x.yiaddr],
    ['domain', x => x.domain], ['marker', x => x.marker]
  ]);
  if (lab.relay) h += relaySection(lab.relay);
  if (lab.server) h += serverSection(lab.server);
  return h + statsLine(c);
}
function renderLog(source) {
  let lines = [];
  if (ROLE === 'client') {
    const r = source.relay, srv = source.server;
    if (r) {
      for (const [name, b] of Object.entries(r.bindings || {})) lines.push('binding ' + name + ' -> VLAN ' + b.vlan + ' (' + b.binding_id + ')');
      for (const e of (r.log || [])) lines.push(fmtTs(e.ts) + ' [relay/' + e.kind + '] ' + e.detail);
    }
    if (srv) for (const e of (srv.log || [])) lines.push(fmtTs(e.ts) + ' [server/' + e.kind + '] ' + e.detail);
  } else {
    for (const e of (source.log || [])) lines.push(fmtTs(e.ts) + ' [' + e.kind + '] ' + e.detail);
  }
  document.getElementById('log').textContent = lines.join(String.fromCharCode(10)) || '(no log)';
}
async function refresh() {
  const main = document.getElementById('main');
  if (ROLE === 'client') {
    const lab = await (await fetch('/api/lab')).json();
    main.innerHTML = renderLab(lab);
    renderLog(lab);
    return;
  }
  const state = await (await fetch('/api/state')).json();
  main.innerHTML = renderState(state);
  renderLog(state);
}
document.getElementById('controls').innerHTML = renderControls();
refresh();
setInterval(refresh, 1000);
</script>
<h2>Log</h2>
<pre id="log"></pre>
</body>
</html>
"""


def create_app(
    core,
    role: str,
    title: str,
    peers: dict | None = None,
    link_peers: dict | None = None,
) -> Flask:
    """Build the admin app.

    ``peers`` are the URLs used for server-side proxying (must be reachable from
    this process); ``link_peers`` are the URLs rendered in the page header (must
    be reachable from the browser).  They differ in the Docker Compose demo.
    """
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    peers = peers or {}
    link_peers = link_peers or peers

    def guarded(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                result = fn(*args, **kwargs)
            except (KeyError, ValueError, RuntimeError, urllib.error.URLError) as exc:
                return jsonify({"ok": False, "error": str(exc).strip('"')}), 400
            if isinstance(result, tuple):
                return result
            return jsonify(result)

        return wrapper

    @app.get("/")
    def index():
        peer_links = " ".join(
            f'<a href="{url}">{name}</a>' for name, url in link_peers.items()
        ) or "-"
        html = (
            PAGE.replace("__TITLE__", title)
            .replace("__ROLE__", role)
            .replace("__PEERS__", "peers: " + peer_links + ' | <a href="/api/state">/api/state</a>')
        )
        return html

    @app.get("/api/health")
    def health():
        return jsonify({"ok": True, "role": role, "version": __version__})

    @app.get("/api/state")
    def state():
        body = core.state()
        body["version"] = __version__
        return jsonify(body)

    if role == "relay":

        @app.post("/api/bind")
        @guarded
        def bind():
            data = request.get_json(silent=True) or {}
            if data.get("port") is None or data.get("vlan") is None:
                raise ValueError("port and vlan are required")
            binding = core.bind_port(str(data["port"]).upper(), int(data["vlan"]))
            return {"ok": True, "binding": binding.as_dict()}

    if role == "server":

        @app.post("/api/delay")
        @guarded
        def delay():
            data = request.get_json(silent=True) or {}
            seconds = float(data.get("seconds", 0))
            if not 0 <= seconds <= 60:
                raise ValueError("seconds must be between 0 and 60")
            core.delay.arm(seconds, sticky=bool(data.get("sticky", False)))
            return {"ok": True, "delay": core.delay.state()}

        @app.post("/api/delay/clear")
        @guarded
        def delay_clear():
            core.delay.clear()
            return {"ok": True, "delay": core.delay.state()}

        @app.post("/api/sendfail")
        @guarded
        def sendfail():
            data = request.get_json(silent=True) or {}
            times = int(data.get("times", 1))
            if not 1 <= times <= 100:
                raise ValueError("times must be between 1 and 100")
            core.sendfail.arm(times, sticky=bool(data.get("sticky", False)))
            return {"ok": True, "sendfail": core.sendfail.state()}

        @app.post("/api/sendfail/clear")
        @guarded
        def sendfail_clear():
            core.sendfail.clear()
            return {"ok": True, "sendfail": core.sendfail.state()}

        @app.post("/api/reset")
        @guarded
        def reset():
            core.leases.reset()
            return {"ok": True}

    if role == "client":

        @app.post("/api/client/discover")
        @guarded
        def discover():
            data = request.get_json(silent=True) or {}
            xid = parse_xid(data.get("xid"))
            vlan = data.get("vlan")
            port = str(data.get("port", "")).upper()
            if not port:
                raise ValueError("port is required (A or B)")
            record = core.send_discover(
                port, xid, vlan=None if vlan is None else int(vlan)
            )
            return {"ok": True, "sent": record}

        @app.post("/api/client/concurrent")
        @guarded
        def concurrent():
            data = request.get_json(silent=True) or {}
            xid = parse_xid(data.get("xid"))
            vlan = data.get("vlan")
            vlans = None if vlan is None else {name: int(vlan) for name in core.ports}
            return {"ok": True, **core.concurrent_discover(xid, vlans=vlans)}

        @app.post("/api/client/clear")
        @guarded
        def clear():
            for state in core.ports.values():
                state.sent.clear()
                state.offers.clear()
                state.inflight.clear()
            return {"ok": True}

        # --- proxies to the relay / server admin APIs -----------------------
        relay_url = peers.get("relay")
        server_url = peers.get("server")

        @app.get("/api/lab")
        def lab():
            errors = []
            relay_state = fetch_json(relay_url, "/api/state", errors)
            server_state = fetch_json(server_url, "/api/state", errors)
            return jsonify(
                {
                    "ok": True,
                    "client": core.state(),
                    "relay": relay_state,
                    "server": server_state,
                    "errors": errors,
                }
            )

        @app.post("/api/relay/bind")
        @guarded
        def relay_bind():
            data = request.get_json(silent=True) or {}
            return post_json(relay_url, "/api/bind", data)

        @app.post("/api/server/delay")
        @guarded
        def server_delay():
            data = request.get_json(silent=True) or {}
            return post_json(server_url, "/api/delay", data)

        @app.post("/api/server/delay/clear")
        @guarded
        def server_delay_clear():
            return post_json(server_url, "/api/delay/clear", {})

        @app.post("/api/server/sendfail")
        @guarded
        def server_sendfail():
            data = request.get_json(silent=True) or {}
            return post_json(server_url, "/api/sendfail", data)

        @app.post("/api/server/sendfail/clear")
        @guarded
        def server_sendfail_clear():
            return post_json(server_url, "/api/sendfail/clear", {})

        @app.post("/api/server/reset")
        @guarded
        def server_reset():
            return post_json(server_url, "/api/reset", {})

    return app


def fetch_json(base: str | None, path: str, errors: list | None = None):
    if not base:
        return None
    try:
        with urllib.request.urlopen(base + path, timeout=2.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        if errors is not None:
            errors.append(f"{base}{path}: {exc}")
        return None


def post_json(base: str | None, path: str, payload: dict) -> dict:
    if not base:
        raise RuntimeError("peer address is not configured")
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base + path, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            message = json.loads(body).get("error", body)
        except Exception:
            message = body
        raise RuntimeError(f"peer rejected {path}: {message}")


def parse_xid(raw) -> int:
    if raw is None or raw == "":
        from .packets import random_xid

        return random_xid()
    if isinstance(raw, int):
        value = raw
    else:
        text = str(raw).strip().lower()
        value = int(text, 16) if text.startswith("0x") else int(text, 10)
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("xid must be a 32-bit unsigned integer")
    return value
