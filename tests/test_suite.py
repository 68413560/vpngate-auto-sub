import base64
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_script(name):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name[:-3], path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bc = load_script("build_clash.py")
dep = load_script("deploy_worker.py")
harvest = load_script("harvest.py")


class BuildClashTests(unittest.TestCase):
    def test_parse_rows_filters_sorts_and_deduplicates_ip(self):
        raw = """*vpn_servers
#HostName,IP,CountryShort,Score,Speed,NumVpnSessions,OpenVPN_ConfigData_Base64
a,1.2.3.4,JP,10,2,3,AA==
b,1.2.3.4,JP,9,9,1,AA==
c,2.3.4.5,KR,99,1,1,AA==
bad,3.4.5.6,JP,no,1,1,AA==
*
"""
        rows = bc.parse_rows(raw, "JP")
        self.assertEqual([(r[0], r[3]["HostName"]) for r in rows], [(10, "a")])

    def test_safe_token_and_name_cleaning(self):
        self.assertTrue(bc.safe_token("AES-256-GCM:1"))
        self.assertFalse(bc.safe_token("bad value\nproxy"))
        name = bc.clean_name_part("東京 host/\"x", 8)
        self.assertLessEqual(len(name), 8)
        self.assertNotIn("/", name)

    def test_parse_ur_proxy_supported_and_rejects_token_echo(self):
        parsed = bc.parse_ur_proxy("socks5h://abc%2Dtoken:x@proxy.example:8443")
        self.assertEqual((parsed["type"], parsed["username"]), ("socks5", "abc-token"))
        with self.assertRaises(ValueError) as caught:
            bc.parse_ur_proxy("https://secret")
        self.assertNotIn("secret", str(caught.exception))

    def test_ur_proxy_block_has_auth_and_tls(self):
        https = bc.ur_proxy_block("https://token.proxy.example:443")
        socks = bc.ur_proxy_block("socks5h://user:pass@proxy.example:1080")
        self.assertIn("tls: true", https)
        self.assertIn('username: "user"', socks)
        self.assertNotIn("tls: true", socks)

    def test_parse_ovpn_valid_and_malformed(self):
        cfg = "remote vpn.example 1194\nproto tcp\ncipher AES-256-CBC\nauth SHA256\n<ca>\nCERT\n</ca>"
        parsed = bc.parse_ovpn(base64.b64encode(cfg.encode()).decode())
        self.assertEqual((parsed["server"], parsed["port"], parsed["proto"]),
                         ("vpn.example", 1194, "tcp"))
        self.assertTrue(bc.safe_token("vpn.example"))
        with self.assertRaises(Exception):
            bc.parse_ovpn("not base64!")

    def test_build_country_pool_empty_and_invalid_candidate(self):
        rows = bc.build_country_pool("#HostName,IP,CountryShort,Score,Speed,NumVpnSessions,OpenVPN_ConfigData_Base64\nkr1,2.3.4.5,KR,10,2,3,AA==\n", "JP", 4, 1, False)
        self.assertEqual(rows[:3], ([], [], []))

    def test_load_ur_proxy_precedence_and_secret_file_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "secret.txt"
            path.write_text("# skip\nhttps://file-token.example:443\n")
            path.chmod(0o644)
            with mock.patch.dict(os.environ, {"VPNGATE_UR_PROXY": "https://env:443"}):
                self.assertEqual(bc.load_ur_proxy(" https://cli:443 ", default_file=str(path)), "https://cli:443")
                self.assertEqual(bc.load_ur_proxy(default_file=str(path)), "https://env:443")
            with mock.patch.dict(os.environ, {}, clear=True), mock.patch("sys.stderr") as err:
                self.assertEqual(bc.load_ur_proxy(default_file=str(path)), "https://file-token.example:443")
                self.assertIn("mode", err.write.call_args_list[0].args[0])

    def test_fetch_csv_local_and_online_failure_offline_mock(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "csv"
            path.write_text("#HostName,IP,CountryShort,Score,Speed,NumVpnSessions,OpenVPN_ConfigData_Base64\na,1.2.3.4,JP,10,2,3,AA==\n")
            self.assertIn("a,1.2.3.4", bc.fetch_csv_text(str(path)))
            path.write_bytes(b"abc\xff")
            with mock.patch("sys.stderr"):
                with self.assertRaises(SystemExit):
                    bc.fetch_csv_text(str(path))
        with mock.patch.object(bc.urllib.request, "urlopen", side_effect=OSError("offline")), mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit) as caught:
                bc.fetch_csv_text(None)
            self.assertEqual(caught.exception.code, 1)


class DeployWorkerTests(unittest.TestCase):
    def test_call_encodes_json_and_surfaces_http_json(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b'{"success":true}'
        opener = mock.Mock()
        opener.open.return_value = Response()
        with mock.patch.object(dep.urllib.request, "build_opener", return_value=opener):
            result = dep.call("dummy-token", "POST", "/accounts/a", {"x": 1})
        self.assertEqual(result, {"success": True})
        request = opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data), {"x": 1})
        self.assertNotIn("dummy-token", request.full_url)

    def test_call_does_not_follow_redirects_with_token(self):
        # urllib 默认跟随重定向会把 Authorization 转发到目标主机，必须禁用。
        self.assertIsNone(dep._NoRedirect().redirect_request(
            None, None, 302, "Found", {}, "https://elsewhere.example/"))
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value = b'{"success":true}'
        with mock.patch.object(dep.urllib.request, "build_opener", return_value=opener) as build:
            dep.call("dummy-token", "GET", "/path")
        self.assertIsInstance(build.call_args.args[0], dep._NoRedirect)

    def test_call_network_error_is_returned_without_credentials(self):
        opener = mock.Mock()
        opener.open.side_effect = OSError("offline")
        with mock.patch.object(dep.urllib.request, "build_opener", return_value=opener):
            result = dep.call("token", "GET", "/path")
        self.assertFalse(result["success"])
        self.assertIn("offline", result["errors"][0]["message"])

    def test_upload_script_and_find_zone_id(self):
        with mock.patch.object(dep, "call", return_value={"success": True}) as api:
            dep.upload_script("t", "acct", "worker", "export default {}")
            self.assertIn("workers/scripts/worker", api.call_args.args[2])
        with mock.patch.object(dep, "call", return_value={"success": True, "result": [{"id": "z1"}]}):
            self.assertEqual(dep.find_zone_id("t", "example.org"), (None, "账号下没有 example.org 所属的 zone（域名要先托管在本账号下）"))
        with mock.patch.object(dep, "call", return_value={"success": True, "result": [{"id": "z1", "name": "example.org"}]}):
            self.assertEqual(dep.find_zone_id("t", "www.example.org"), ("z1", ""))


class HarvestTests(unittest.TestCase):
    def test_sanitize_openvpn_rejects_dangerous_directives(self):
        safe = "client\nremote vpn.example 1194\n"
        self.assertEqual(harvest.sanitize_ovpn_config(safe), safe)
        cleaned = harvest.sanitize_ovpn_config("client\nup /tmp/evil\nmanagement 127.0.0.1 1\n")
        self.assertEqual(cleaned, "client\n")
        embedded = harvest.sanitize_ovpn_config("<ca>\nup /inside/block\n</ca>\n")
        self.assertIn("up /inside/block", embedded)

    def test_proxy_block_rejects_bad_base64_and_builds_valid_node(self):
        self.assertIsNone(harvest.proxy_block("node", {"OpenVPN_ConfigData_Base64": "%%%"}))
        cfg = "remote vpn.example 1194\nproto tcp\ncipher AES-256-CBC\nauth SHA256\n<ca>\nCERT\n</ca>"
        row = {"OpenVPN_ConfigData_Base64": base64.b64encode(cfg.encode()).decode()}
        block = harvest.proxy_block("jp-vpn", row)
        self.assertIn('name: "jp-vpn"', block)
        self.assertIn("data-ciphers: [AES-256-CBC]", block)

    def test_extract_blocks_and_groups_fail_closed(self):
        text = 'mixed-port: 7890\nproxies:\n  - name: "one"\n    type: ss\n\nproxy-groups:\n'
        self.assertEqual(harvest.extract_blocks(text)[0][0], "one")
        fallback = harvest._fallback_group("pin", ["node"])
        self.assertTrue(fallback.endswith('      - REJECT'))

    def test_state_load_fallback_and_atomic_save(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "state.json"
            harvest.STATE_PATH = str(path)
            self.assertEqual(harvest.load_state(), {"nodes": {}, "pinned": None})
            state = {"nodes": {"x": 1}, "pinned": "x"}
            harvest.save_state(state)
            self.assertEqual(json.loads(path.read_text()), state)
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_password_file_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "pw"
            harvest._write_password(str(path), "test-pass")
            self.assertEqual(path.read_text(), "test-pass\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_ss_link_escapes_credentials(self):
        link = harvest.ss_link("node name", "password", 443)
        self.assertIn("ss://", link)
        self.assertNotIn("password", link)

    def test_gateway_config_pinned_route_rejects_failover(self):
        old_countries, old_ports = harvest.COUNTRIES, harvest.PIN_PORTS
        try:
            harvest.COUNTRIES = ["JP"]
            harvest.PIN_PORTS = {"JP": 2053}
            config = harvest.build_gateway_config({"JP": (["  - name: \"n\""], ["n"])}, [], [], {"JP": "n"}, "ss", {"JP": "pinpw"})
            self.assertIn('  - "n"\n      - REJECT', config)
            self.assertIn('name: "钉死"', config)
        finally:
            harvest.COUNTRIES, harvest.PIN_PORTS = old_countries, old_ports


if __name__ == "__main__":
    unittest.main()
