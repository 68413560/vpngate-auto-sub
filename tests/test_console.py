"""Console tests: repository-local files and loopback fake upstreams only."""
from contextlib import contextmanager
import importlib.util
import io
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

spec = importlib.util.spec_from_file_location("console_test", Path("scripts") / "console.py")
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)

YAML = '''mixed-port: 7890
proxies:
  - name: "节点\\\"A"
    type: openvpn
    server: a.example
    port: 443
    proto: tcp
    ca: |
      CERTIFICATE
  - name: '节点''B'
    type: socks5
    server: b.example
    port: 1080
  - name: bare-node # comment
    type: http
    server: c.example
    port: 8080
proxy-groups:
  - name: 不应成为节点
    type: select
    proxies:
      - bare-node
rules:
  - MATCH,DIRECT
'''
NAME = '节点"A'
GROUP = '代理组 /?雪'
SECRET = 'local-secret-for-tests'


@contextmanager
def running(server):
    thread = threading.Thread(target=server.serve_forever,
                              kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        if thread.is_alive():
            raise AssertionError("HTTP server did not shut down")


@contextmanager
def refused_url():
    # Reserve an unlistened port, so another process cannot take it during a test.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        yield "http://127.0.0.1:%d" % sock.getsockname()[1]


class FakeClash(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def response(self, status, value):
        body = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def record(self, body=None):
        self.server.calls.append((self.command, self.path, body,
                                  self.headers.get("Authorization")))

    def do_GET(self):
        self.record()
        path = urlsplit(self.path).path
        if path == "/version":
            if self.server.redirect_version:
                self.send_response(302)
                self.send_header("Location", self.server.redirect_version)
                self.end_headers()
            elif self.server.fail_version:
                self.response(403, {"error": SECRET})
            else:
                self.response(200, {"version": "fake-1.0"})
        elif path == "/proxies":
            if self.server.fail_proxies:
                self.response(500, {"error": SECRET})
            else:
                self.response(200, {"proxies": {
                    GROUP: {"type": "Selector", "now": NAME, "all": [NAME, "bare-node"]},
                    "单节点": {"type": "OpenVPN"},
                    "错误组": {"all": "not a list"}}})
        elif path.endswith("/delay"):
            self.response(200, {"delay": 123})
        elif path == "/egress":
            self.response(200, {"ip": "203.0.113.9"})
        elif path == "/bad-egress":
            self.response(200, {"ip": 123})
        else:
            self.response(404, {})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.record(body)
        if self.server.fail_switch:
            self.response(409, {"error": SECRET})
        elif self.server.plain_switch:
            body = b"switched"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(204)
            self.end_headers()


@contextmanager
def fake_clash():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeClash)
    server.calls = []
    server.fail_version = server.fail_proxies = server.fail_switch = server.plain_switch = False
    server.redirect_version = None
    with running(server) as url:
        yield server, url


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="console-test-", dir=".")
        self.addCleanup(self.directory.cleanup)
        self.report = Path(self.directory.name) / "report.json"
        self.config = Path(self.directory.name) / "config.yaml"
        self.config.write_text(YAML, encoding="utf-8")
        self.report.write_text(json.dumps([{
            "name": NAME, "host": "report-host", "ip": "203.0.113.1", "score": 99,
            "speed_mbps": 12, "sessions": 3, "tier": "main", "ip_flagged": False,
            "ip_check": {"proxy": False, "hosting": True}, "server": "report.example",
            "remote_ip_match": True,
        }, {"name": "report-only", "server": "only.example", "port": 1194,
            "proto": "udp"}], ensure_ascii=False), encoding="utf-8")
        self.opener = build_opener(ProxyHandler({}))

    @contextmanager
    def server(self, **kwargs):
        # Tests must not discover data from the developer's working directory.
        with mock.patch.object(console, "discover", return_value=None):
            server, token = console.make_server("127.0.0.1", 0, token="test-token", **kwargs)
        with running(server) as url:
            yield url, token

    def request(self, base, path, token="test-token", data=None, method=None, headers=None):
        headers = dict(headers or {})
        if token is not None:
            headers["X-Console-Token"] = token
        if data is not None:
            data = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        req = Request(base + path, data=data, headers=headers, method=method)
        try:
            response = self.opener.open(req, timeout=4)
        except HTTPError as exc:
            response = exc
        with response:
            raw = response.read()
            value = json.loads(raw) if "application/json" in response.headers.get("Content-Type", "") else raw
            return response.status, response.headers, value

    def test_token_validation_on_home_and_api(self):
        with self.server() as (url, token):
            for route in ("/", "/api/nodes", "/api/subscription", "/missing"):
                with self.subTest(route=route):
                    for bad in (None, "wrong-token"):
                        self.assertEqual(self.request(url, route, token=bad)[0], 401)
            self.assertEqual(self.request(url, "/?token=" + token, token=None)[0], 200)
            self.assertEqual(self.request(url, "/")[0], 200)
            self.assertEqual(self.request(url, "/api/nodes?token=" + token, token=None)[0], 200)
            self.assertEqual(self.request(url, "/api/nodes?" + urlencode({"token": "错误"}), token=None)[0], 401)

    def test_token_protects_mutations_and_unsupported_methods(self):
        with self.server() as (url, _):
            for method in ("POST", "PUT", "DELETE", "OPTIONS"):
                self.assertEqual(self.request(url, "/api/clash/switch", token=None, method=method)[0], 401)
            self.assertEqual(self.request(url, "/api/nodes", method="DELETE")[0], 405)

    def test_security_headers_and_no_cors(self):
        with self.server() as (url, _):
            for route, token in (("/", "test-token"), ("/", None), ("/missing", "test-token")):
                _, headers, _ = self.request(url, route, token=token)
                self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
                self.assertIn("'unsafe-inline'", headers["Content-Security-Policy"])
                self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_nodes_merge_report_priority_and_config_snippet(self):
        with self.server(report=self.report, config=self.config) as (url, _):
            code, _, result = self.request(url, "/api/nodes")
            self.assertEqual(code, 200)
            nodes = {node["name"]: node for node in result["nodes"]}
            self.assertEqual(len(nodes), 4)
            first = nodes[NAME]
            self.assertEqual(first["server"], "report.example")
            self.assertEqual(first["port"], 443)
            self.assertEqual(first["proto"], "tcp")
            self.assertEqual(first["score"], 99)
            self.assertEqual(first["ip_check"], {"proxy": False, "hosting": True})
            self.assertIs(first["remote_ip_match"], True)
            self.assertIs(first["ip_flagged"], False)
            self.assertIn("    server: a.example\n", first["snippet"])
            self.assertIn("      CERTIFICATE\n", first["snippet"])
            self.assertIsNone(nodes["bare-node"]["ip_flagged"])
            self.assertIn('name: "report-only"', nodes["report-only"]["snippet"])
            self.assertIn('proto: "udp"', nodes["report-only"]["snippet"])

    def test_subscription_download_exact_bytes_and_attachment(self):
        with self.server(config=self.config) as (url, _):
            status, headers, body = self.request(url, "/api/subscription")
            self.assertEqual(status, 200)
            self.assertEqual(body, YAML.encode())
            self.assertEqual(headers["Content-Type"], "application/yaml")
            self.assertEqual(headers["Content-Disposition"], 'attachment; filename="subscription.yaml"')

    def test_no_config_subscription_is_404(self):
        with self.server() as (url, _):
            self.assertEqual(self.request(url, "/api/subscription")[0], 404)
            status = self.request(url, "/api/status")[2]
            self.assertEqual(status["nodes"], [])
            self.assertIsNone(status["source"]["config"])
            self.assertFalse(status["clash"]["configured"])

    def test_unreachable_clash_preserves_nodes_and_switch_is_503(self):
        with refused_url() as upstream, self.server(report=self.report, config=self.config,
                                                   clash_api=upstream) as (url, _):
            status = self.request(url, "/api/status")[2]
            self.assertEqual(len(status["nodes"]), 4)
            self.assertTrue(status["clash"]["configured"])
            self.assertFalse(status["clash"]["alive"])
            self.assertTrue(status["clash"]["error"])
            self.assertEqual(status["source"], {"report": str(self.report), "config": str(self.config)})
            self.assertEqual(self.request(url, "/api/clash/switch", data={"group": GROUP, "name": NAME})[0], 503)
            self.assertEqual(self.request(url, "/api/clash/delay?name=x")[0], 503)

    def test_unconfigured_clash_mutations_are_503(self):
        with self.server() as (url, _):
            self.assertEqual(self.request(url, "/api/clash/switch", data={"group": "g", "name": "n"})[0], 503)
            self.assertEqual(self.request(url, "/api/clash/delay?name=n")[0], 503)

    def test_live_clash_groups_switch_delay_and_bearer(self):
        with fake_clash() as (upstream, api), self.server(clash_api=api, clash_secret=SECRET) as (url, _):
            _, _, status = self.request(url, "/api/status")
            self.assertEqual(status["clash"], {"configured": True, "alive": True,
                "version": "fake-1.0", "groups": [{"name": GROUP, "now": NAME, "all": [NAME, "bare-node"]}], "error": None})
            code, _, result = self.request(url, "/api/clash/switch", data={"group": GROUP, "name": NAME})
            self.assertEqual((code, result), (200, {"ok": True}))
            put = [call for call in upstream.calls if call[0] == "PUT"]
            self.assertEqual(put, [("PUT", "/proxies/" + quote(GROUP, safe=""), {"name": NAME}, "Bearer " + SECRET)])
            route = "/api/clash/delay?" + urlencode({"name": NAME + "/?", "timeout": 1234})
            code, _, result = self.request(url, route)
            self.assertEqual((code, result), (200, {"delay": 123}))
            delay = [call for call in upstream.calls if "/delay?" in call[1]][0]
            self.assertEqual(urlsplit(delay[1]).path, "/proxies/" + quote(NAME + "/?", safe="") + "/delay")
            self.assertEqual(parse_qs(urlsplit(delay[1]).query), {"timeout": ["1234"], "url": ["http://www.gstatic.com/generate_204"]})
            self.assertTrue(all(call[3] == "Bearer " + SECRET for call in upstream.calls))
            self.assertNotIn(SECRET, json.dumps(status))
            self.assertNotIn(SECRET.encode(), self.request(url, "/")[2])

    def test_upstream_non_2xx_is_502_without_leaking_secret(self):
        with fake_clash() as (upstream, api), self.server(clash_api=api, clash_secret=SECRET) as (url, _):
            upstream.fail_switch = True
            code, _, result = self.request(url, "/api/clash/switch", data={"group": GROUP, "name": NAME})
            self.assertEqual(code, 502)
            self.assertEqual(result["status"], 409)
            self.assertNotIn(SECRET, json.dumps(result))

    def test_switch_accepts_successful_plain_text_upstream(self):
        with fake_clash() as (upstream, api), self.server(clash_api=api) as (url, _):
            upstream.plain_switch = True
            code, _, result = self.request(url, "/api/clash/switch", data={"group": GROUP, "name": NAME})
            self.assertEqual((code, result), (200, {"ok": True}))

    def test_clash_redirect_is_not_followed_with_bearer(self):
        with fake_clash() as (destination, target), fake_clash() as (upstream, api), \
                self.server(clash_api=api, clash_secret=SECRET) as (url, _):
            upstream.redirect_version = target + "/version"
            status = self.request(url, "/api/status")[2]["clash"]
            self.assertFalse(status["alive"])
            self.assertIn("302", status["error"])
            self.assertEqual(destination.calls, [])
            self.assertNotIn(SECRET, json.dumps(status))

    def test_either_failed_probe_degrades(self):
        with fake_clash() as (upstream, api), self.server(clash_api=api, clash_secret=SECRET) as (url, _):
            for attribute in ("fail_version", "fail_proxies"):
                with self.subTest(probe=attribute):
                    setattr(upstream, attribute, True)
                    status = self.request(url, "/api/status")[2]["clash"]
                    self.assertFalse(status["alive"])
                    self.assertTrue(status["error"])
                    self.assertEqual(status["groups"], [])
                    self.assertNotIn(SECRET, json.dumps(status))
                    setattr(upstream, attribute, False)

    def test_switch_parameters_invalid_are_400(self):
        with self.server() as (url, _):
            for body in ({}, [], {"group": "g"}, {"group": 1, "name": "n"},
                         {"group": "g", "name": False}, {"group": "", "name": "n"}):
                with self.subTest(body=body):
                    self.assertEqual(self.request(url, "/api/clash/switch", data=body)[0], 400)
            self.assertEqual(self.request(url, "/api/clash/switch", method="POST")[0], 400)

    def test_delay_missing_name_or_invalid_timeout_is_400(self):
        with self.server() as (url, _):
            for query in ("", "?name=", "?name=x&timeout=bad", "?name=x&timeout=0", "?name=x&timeout=60001"):
                self.assertEqual(self.request(url, "/api/clash/delay" + query)[0], 400)

    def test_upstream_response_over_cap_is_rejected(self):
        response = mock.Mock()
        response.__enter__ = mock.Mock(return_value=response)
        response.__exit__ = mock.Mock(return_value=False)
        response.read.side_effect = lambda n=-1: b"x" * n
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(console, "build_opener", return_value=opener):
            with self.assertRaises(console._UpstreamError):
                console._fetch_json("http://127.0.0.1/upstream", 3)
        response.read.assert_called_once_with(console.MAX_UPSTREAM_BYTES + 1)

    def test_handler_socket_timeout_is_ten_seconds(self):
        with mock.patch.object(console, "discover", return_value=None):
            server, _ = console.make_server("127.0.0.1", 0, token="test-token")
        try:
            self.assertEqual(server.RequestHandlerClass.request_timeout, 10)
        finally:
            server.server_close()

    def test_failed_egress_is_200_with_null(self):
        with refused_url() as upstream, self.server(egress_url=upstream) as (url, _):
            code, _, value = self.request(url, "/api/egress")
            self.assertEqual((code, value), (200, {"ip": None}))

    def test_egress_only_contacts_upstream_on_demand(self):
        with fake_clash() as (upstream, api), self.server(egress_url=api + "/egress") as (url, _):
            self.request(url, "/")
            self.request(url, "/api/status")
            self.assertEqual(upstream.calls, [])
            self.assertEqual(self.request(url, "/api/egress")[2], {"ip": "203.0.113.9"})
            self.assertEqual(len(upstream.calls), 1)
            self.assertIsNone(upstream.calls[0][3])

    def test_egress_timeout_is_three_seconds(self):
        with self.server() as (url, _), mock.patch.object(console, "_fetch_json", side_effect=console._UpstreamError("timeout")) as fetch:
            self.assertEqual(self.request(url, "/api/egress")[2], {"ip": None})
            fetch.assert_called_once_with(console.EGRESS_URL, 3)

    def test_invalid_egress_ip_is_unknown(self):
        with fake_clash() as (_, api), self.server(egress_url=api + "/bad-egress") as (url, _):
            self.assertEqual(self.request(url, "/api/egress")[2], {"ip": None})

    def test_corrupt_report_falls_back_to_yaml_and_retains_source(self):
        self.report.write_text("{broken", encoding="utf-8")
        with self.server(report=self.report, config=self.config) as (url, _):
            status = self.request(url, "/api/status")[2]
            self.assertEqual(len(status["nodes"]), 3)
            self.assertEqual(status["source"]["report"], str(self.report))

    def test_missing_files_and_invalid_utf8_do_not_crash(self):
        missing = Path(self.directory.name) / "absent"
        self.assertEqual(console.load_nodes(missing, missing), [])
        self.report.write_bytes(b"\xff")
        self.config.write_bytes(b"\xff")
        self.assertEqual(console.load_nodes(self.report, self.config), [])
        with self.server(report=missing, config=missing) as (url, _):
            status = self.request(url, "/api/status")[2]
            self.assertEqual(status["nodes"], [])
            self.assertEqual(status["source"]["config"], str(missing))
            self.assertEqual(self.request(url, "/api/subscription")[0], 404)

    def test_report_wrappers_and_report_only_null_fields(self):
        for wrapper in (lambda rows: rows, lambda rows: {"nodes": rows}, lambda rows: {"report": rows}):
            with self.subTest(wrapper=wrapper):
                self.report.write_text(json.dumps(wrapper([{"name": "only"}])))
                nodes = console.load_nodes(self.report, None)
                self.assertEqual(len(nodes), 1)
                self.assertTrue(set(console.FIELDS).issubset(nodes[0]))
                self.assertIsNone(nodes[0]["ip_check"])
                self.assertIn('name: "only"', nodes[0]["snippet"])

    def test_yaml_quotes_groups_and_original_blocks(self):
        nodes = console.parse_yaml_proxies(YAML)
        self.assertEqual([node["name"] for node in nodes], [NAME, "节点'B", "bare-node"])
        self.assertEqual(nodes[0]["port"], 443)
        self.assertEqual(nodes[0]["type"], "openvpn")
        self.assertIsNone(nodes[1]["proto"])
        for node in nodes:
            self.assertIn(node["snippet"], YAML)
            self.assertNotIn("proxy-groups:", node["snippet"])
        self.assertEqual(nodes[0]["snippet"], YAML.split("proxies:\n", 1)[1].split("  - name: '节点''B'", 1)[0])

    def test_yaml_nested_names_and_indentless_list(self):
        sample = '''proxies:
- name: top
  type: http
  server: top.example
  port: 80
  nested:
    name: wrong
    list:
      - name: also-wrong
proxy-groups:
- name: group
'''
        nodes = console.parse_yaml_proxies(sample)
        self.assertEqual([node["name"] for node in nodes], ["top"])
        self.assertEqual(nodes[0]["server"], "top.example")
        self.assertIn("    name: wrong", nodes[0]["snippet"])
        self.assertEqual(console.parse_yaml_proxies("proxy-groups:\n  - name: group\n"), [])

    def test_discovery_directory_and_filename_precedence(self):
        base = Path(self.directory.name)
        first, second = base / "first", base / "second"
        first.mkdir()
        second.mkdir()
        (second / "report.json").write_text("[]")
        (first / "nodes.json").write_text("[]")
        self.assertEqual(console.discover(console.REPORT_NAMES, [first, second]), str(first / "nodes.json"))
        (first / "report.json").write_text("[]")
        self.assertEqual(console.discover(console.REPORT_NAMES, [first, second]), str(first / "report.json"))
        self.assertIsNone(console.discover(console.CONFIG_NAMES, [first, second]))

    def test_default_bind_and_generated_tokens(self):
        args = console.parse_args([])
        self.assertEqual((args.host, args.port), ("127.0.0.1", 8787))
        self.assertIsNone(args.clash_api)
        with mock.patch.object(console, "discover", return_value=None):
            a, token_a = console.make_server("127.0.0.1", 0)
            self.addCleanup(a.server_close)
            b, token_b = console.make_server("127.0.0.1", 0)
            self.addCleanup(b.server_close)
        self.assertTrue(token_a)
        self.assertNotEqual(token_a, token_b)
        self.assertEqual(a.server_address[0], "127.0.0.1")

    def test_main_warns_only_non_loopback_prints_url_and_closes(self):
        for host, warning in (("127.0.0.1", False), ("0.0.0.0", True)):
            fake = mock.Mock(server_port=12345)
            fake.serve_forever.side_effect = KeyboardInterrupt
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(console, "parse_args", return_value=console.parse_args(["--host", host])), \
                    mock.patch.object(console, "make_server", return_value=(fake, "new-token")), \
                    mock.patch.object(console.sys, "stdout", out), mock.patch.object(console.sys, "stderr", err):
                console.main()
            self.assertIn("http://%s:12345/?token=new-token" % host, out.getvalue())
            self.assertEqual("警告" in err.getvalue(), warning)
            fake.server_close.assert_called_once()

    def test_status_summary_purity_distribution_and_averages(self):
        self.report.write_text(json.dumps([
            {"name": "clean", "tier": "main", "score": 80, "speed_mbps": 10,
             "ip_check": {"hosting": False, "proxy": False}},
            {"name": "flagged", "tier": "spare", "score": 60, "speed_mbps": 30,
             "ip_check": {"hosting": False, "proxy": True}},
            {"name": "hosting", "tier": "main", "score": 100, "speed_mbps": 20,
             "ip_check": {"hosting": True, "proxy": False}},
            {"name": "unknown", "tier": "other", "score": 40, "speed_mbps": 40,
             "ip_check": {"hosting": 0, "proxy": False}},
        ]), encoding="utf-8")
        with self.server(report=self.report) as (url, _):
            status = self.request(url, "/api/status")[2]
            self.assertEqual(status["summary"], {"total": 4, "main": 2, "spare": 1,
                "purity": {"干净": 1, "proxy标记": 1, "机房": 1, "未知": 1},
                "average_score": 70.0, "average_speed_mbps": 25.0,
                "health": "池子偏薄：主池 2 个，建议开镜像或加国家"})
            self.assertEqual({n["name"]: n["purity"] for n in status["nodes"]},
                {"clean": "干净", "flagged": "proxy标记", "hosting": "机房", "unknown": "未知"})
            nodes = self.request(url, "/api/nodes")[2]["nodes"]
            self.assertEqual(nodes[1]["purity"], "proxy标记")

    def test_workbench_controls_are_present_and_safe(self):
        with self.server() as (url, _):
            html = self.request(url, "/")[2].decode()
            for control in ("id=\"purity\"", "id=\"sort\"", "id=\"batch\"",
                            "id=\"total\"", "id=\"groupOnly\"", "测速可见节点",
                            "最近刷新", "纯净度分布", "显示 "):
                self.assertIn(control, html)
            self.assertNotIn("innerHTML", html)

    def test_dynamic_node_text_is_not_embedded_in_html(self):
        hostile = '<img src=x onerror="alert(1)">'
        self.report.write_text(json.dumps([{"name": hostile}]))
        with self.server(report=self.report) as (url, _):
            html = self.request(url, "/")[2].decode()
            self.assertNotIn(hostile, html)
            self.assertIn("textContent", html)
            self.assertNotIn("innerHTML", html)
            self.assertEqual(self.request(url, "/api/nodes")[2]["nodes"][0]["name"], hostile)


if __name__ == "__main__":
    unittest.main()
