"""Static checks for the browser UI shipped by dhcpy.web.

The page is one f-string-free template with a single <script> block. These
tests catch the two failure modes that a Python-only test suite would miss:
broken JavaScript syntax, and buttons pointing at routes that do not exist.
"""

from __future__ import annotations

import json
import re
import subprocess
import unittest
from pathlib import Path

from dhcpy import web
from dhcpy.client import ClientCore
from dhcpy.config import ClientConfig, ClientPortConfig, Endpoint
from dhcpy.labnet import relay_config, server_config
from dhcpy.relay import RelayCore
from dhcpy.server import DhcpServer

SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.S)
NODE = Path("/usr/local/bin/node")


def make_apps():
    server = DhcpServer(server_config())
    relay = RelayCore(relay_config())
    client = ClientCore(
        ClientConfig(
            ports=[
                ClientPortConfig("A", Endpoint("127.0.0.3", 0), Endpoint("127.0.0.4", 0), 10),
                ClientPortConfig("B", Endpoint("127.0.0.5", 0), Endpoint("127.0.0.6", 0), 20),
            ]
        )
    )
    return {
        "server": (web.create_app(server, "server", "srv", {}), server),
        "relay": (web.create_app(relay, "relay", "rly", {}), relay),
        "client": (
            web.create_app(client, "client", "cli", {"relay": "http://127.0.0.1:1", "server": "http://127.0.0.1:1"}),
            client,
        ),
    }


class UiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.apps = make_apps()

    def page(self, role: str) -> str:
        app, _ = self.apps[role]
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_every_role_renders_required_functions(self):
        required = [
            "async function refresh",
            "function renderState",
            "function renderControls",
            "function actionPayload",
            "function portSection",
            "function relaySection",
            "function serverSection",
            "function renderLab",
        ]
        for role in self.apps:
            page = self.page(role)
            for name in required:
                self.assertIn(name, page, f"{role}: {name} missing")
            self.assertIn('setInterval(refresh, 1000)', page)

    @unittest.skipUnless(NODE.exists(), "node not available")
    def test_javascript_syntax(self):
        for role in self.apps:
            script = SCRIPT_RE.search(self.page(role)).group(1)
            path = Path(f"/tmp/dhcpy-ui-{role}.js")
            path.write_text(script, encoding="utf-8")
            result = subprocess.run([str(NODE), "--check", str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, f"{role}: {result.stderr}")

    def test_control_buttons_hit_existing_routes(self):
        expected = {
            "relay": {"/api/bind"},
            "server": {"/api/delay", "/api/delay/clear", "/api/reset", "/api/sendfail", "/api/sendfail/clear"},
            "client": {
                "/api/client/discover",
                "/api/client/concurrent",
                "/api/client/clear",
                "/api/relay/bind",
                "/api/server/delay",
                "/api/server/delay/clear",
                "/api/server/sendfail",
                "/api/server/sendfail/clear",
            },
        }
        for role, urls in expected.items():
            app, _ = self.apps[role]
            rules = {str(rule) for rule in app.url_map.iter_rules()}
            page = self.page(role)
            found = role_control_urls(page, role)
            self.assertEqual(found, urls, role)
            for url in found:
                self.assertIn(url, rules, f"{role}: {url} is not routed")

    def test_role_markers(self):
        for role in self.apps:
            page = self.page(role)
            self.assertIn(f'role: {role}', page)
            self.assertIn(f'const ROLE = "{role}";', page)

    def test_client_page_has_rebind_and_delay_controls(self):
        page = self.page("client")
        for marker in ('id="bind-port"', 'id="bind-vlan"', 'id="delay-s"', 'id="d-xid"'):
            self.assertIn(marker, page)

    def test_state_endpoint_shape(self):
        for role, (app, _core) in self.apps.items():
            body = app.test_client().get("/api/state").get_json()
            self.assertEqual(body["role"], role)
            self.assertIn("stats", body)


class ScriptSemanticsTests(unittest.TestCase):
    """Run the page script in node with a tiny DOM stub to catch runtime errors."""

    @unittest.skipUnless(NODE.exists(), "node not available")
    def test_render_functions_execute(self):
        apps = make_apps()
        harness = """
const state = {role:'__ROLE__'};
const elements = {};
function stubEl(id) {
  return elements[id] || (elements[id] = {id, value:'A', checked:false, innerHTML:'', textContent:'', dataset:{}});
}
global.document = {
  getElementById: stubEl,
  addEventListener: function(){},
};
global.fetch = async function(path) {
  return {ok: true, json: async function() { return __PAYLOAD__; }};
};
global.setInterval = function(){};
global.alert = function(msg){ throw new Error('alert: ' + msg); };
"""
        state = {
            "client": {
                "role": "client",
                "mac": "02:00:00:aa:bb:cc",
                "stats": {"sent": 0},
                "stray_offers": [],
                "ports": {
                    "A": {"name": "A", "bind": "1.1.1.1:68", "relay": "2.2.2.2:67", "vlan": 10, "sent": [], "offers": [], "inflight": []},
                    "B": {"name": "B", "bind": "1.1.1.3:68", "relay": "2.2.2.4:67", "vlan": 20, "sent": [], "offers": [], "inflight": []},
                },
            },
            "relay": {
                "role": "relay",
                "bindings": {"A": {"port": "A", "vlan": 10, "binding_id": "A-000001", "generation": 1, "updated_at": 1.0}},
                "pending": [],
                "forwarded": [],
                "dropped": [],
                "stats": {"offer_forwarded": 0},
                "log": [],
            },
            "server": {
                "role": "server",
                "pools": [{"vlan": 10, "cidr": "10.10.10.0/24", "range": "10.10.10.100-10.10.10.199", "router": "10.10.10.1", "domain": "vlan10.lab", "lease_time": 300, "tftp": "10.255.255.10"}],
                "leases": {"10": [{"vlan": 10, "ip": "10.10.10.100", "mac": "02:00:00:aa:bb:cc", "binding": "A-000001", "xid": "0x1", "pool": "vlan10", "offers_sent": 1, "offers_pending": 0}]},
                "offers": [],
                "delay": {"one_shot": None, "sticky": 0.0},
                "sendfail": {"remaining": 0, "sticky": False},
                "stats": {"offered": 0},
                "log": [],
            },
            "lab": {
                "ok": True,
                "errors": [],
                "client": None,
                "relay": None,
                "server": None,
            },
        }
        state["lab"]["client"] = state["client"]
        state["lab"]["relay"] = state["relay"]
        state["lab"]["server"] = state["server"]

        for role, (app, _) in apps.items():
            page = app.test_client().get("/").get_data(as_text=True)
            script = SCRIPT_RE.search(page).group(1)
            payload = json.dumps(state["lab"] if role == "client" else state[role])
            program = (
                harness.replace("__ROLE__", role).replace("__PAYLOAD__", payload)
                + "\n"
                + script
                + "\n"
                + DUMP_ASSERT
            )
            path = Path(f"/tmp/dhcpy-ui-run-{role}.js")
            path.write_text(program, encoding="utf-8")
            result = subprocess.run([str(NODE), str(path)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, f"{role}: {result.stderr}")
            self.assertIn("RENDER_OK", result.stdout, f"{role}: page did not render")


def role_control_urls(page: str, role: str) -> set:
    """URLs emitted by the renderControls() branch that is active for `role`."""
    body = re.search(r"function renderControls\(\) \{(.*?)\n\}", page, re.S).group(1)
    branch = body.split("if (ROLE === 'relay')")[1]
    if role == "relay":
        segment = branch.split("if (ROLE === 'server')")[0]
    elif role == "server":
        segment = branch.split("if (ROLE === 'server')")[1].split("return '<div class=\"card\">")[0]
    else:
        segment = branch.split("return '<div class=\"card\">")[1]
    return set(re.findall(r'data-url="([^"]+)"', segment))


DUMP_ASSERT = """
setTimeout(function () {
  const main = elements['main'];
  const problems = [];
  if (!main || !main.innerHTML) problems.push('main not rendered');
  if (main && main.innerHTML.indexOf('undefined') !== -1) problems.push('rendered literal undefined');
  if (!elements['log'] || !elements['log'].textContent) problems.push('log not rendered');
  if (problems.length) { console.log('RENDER_FAIL ' + problems.join(', ')); process.exitCode = 3; }
  else { console.log('RENDER_OK ' + main.innerHTML.length + ' bytes'); }
}, 150);
"""


if __name__ == "__main__":
    unittest.main()
