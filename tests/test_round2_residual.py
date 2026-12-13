"""Round-2 review residuals: regression tests.

Covers: unverified pin never adopted, activate rollback (incl. first
install), unknown-verdict demotion, CSV integrity, client-file/state
transaction ordering, backup naming, restart-failure honesty, SS UDP,
old-pin admission, --tcp-only strictness, reputation HTTPS option, and
credential-file permissions.
"""
import argparse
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
    spec = importlib.util.spec_from_file_location(name[:-3] + "_r2", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bc = load_script("build_clash.py")
harvest = load_script("harvest.py")
# harvest imported its own build_clash; point it at ours for mocking.
harvest.bc = bc

HEADER = ("#HostName,IP,CountryShort,Score,Speed,NumVpnSessions,"
          "OpenVPN_ConfigData_Base64")


def ovpn_b64(proto="tcp", port=443):
    cfg = ("remote vpn.example %d\nproto %s\ncipher AES-128-CBC\n"
           "auth SHA1\n<ca>\nCERT\n</ca>\n" % (port, proto))
    return base64.b64encode(cfg.encode()).decode()


def csv_of(rows):
    lines = ["*vpn_servers", HEADER]
    for host, ip, cc, score, proto in rows:
        lines.append("%s,%s,%s,%d,1000000,1,%s"
                     % (host, ip, cc, score, ovpn_b64(proto)))
    lines.append("*")
    return "\n".join(lines) + "\n"


class CsvIntegrityTests(unittest.TestCase):
    def test_missing_header_field_rejected(self):
        with self.assertRaises(ValueError):
            bc.validate_csv_text("#HostName,IP\na,1.2.3.4\n")

    def test_truncated_marker_rejected(self):
        raw = csv_of([("a", "1.2.3.4", "JP", 10, "tcp")]).replace("\n*\n", "\n")
        with self.assertRaises(ValueError):
            bc.validate_csv_text(raw)

    def test_truncated_row_rejected(self):
        raw = "*vpn_servers\n%s\na,1.2.3.4,JP\n*\n" % HEADER
        with self.assertRaises(ValueError):
            bc.validate_csv_text(raw)

    def test_empty_and_header_only_rejected(self):
        with self.assertRaises(ValueError):
            bc.validate_csv_text("")
        with self.assertRaises(ValueError):
            bc.validate_csv_text(HEADER + "\n")

    def test_valid_list_accepted(self):
        raw = csv_of([("a", "1.2.3.4", "JP", 10, "tcp")])
        self.assertEqual(bc.validate_csv_text(raw), raw)

    def test_fetch_content_length_mismatch_fails(self):
        class Resp:
            headers = {"Content-Length": "9999"}
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b"short"
        with mock.patch.object(bc.urllib.request, "urlopen",
                               return_value=Resp()), \
                mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                bc.fetch_csv_text(None)


class IpCheckPartialTests(unittest.TestCase):
    def test_failed_chunk_keeps_obtained_verdicts(self):
        ips = ["10.0.0.%d" % i for i in range(150)]  # two chunks
        ok_body = json.dumps(
            [{"query": ip, "status": "success", "proxy": False,
              "hosting": False} for ip in ips[:100]]).encode()

        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return ok_body

        calls = [0]

        def fake_open(req, timeout=None):
            calls[0] += 1
            if calls[0] == 1:
                return Resp()
            raise OSError("boom")

        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(bc, "CACHE_PATH",
                                   os.path.join(d, "cache.json")), \
                    mock.patch.object(bc, "CHECK_ENABLED", True), \
                    mock.patch.object(bc.urllib.request, "urlopen",
                                      side_effect=fake_open), \
                    mock.patch("sys.stderr"):
                verdicts, degraded, _ = bc.ip_check(ips)
        self.assertTrue(degraded)
        self.assertEqual(sum(1 for v in verdicts.values() if v), 100)
        self.assertEqual(sum(1 for v in verdicts.values() if v is None), 50)

    def test_ip_api_url_https_option(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertTrue(bc.ip_api_url("/batch").startswith("http://"))
        with mock.patch.dict(os.environ,
                             {"VPNGATE_IP_API_KEY": "k ey"}, clear=True):
            url = bc.ip_api_url("/batch?fields=hosting")
            self.assertTrue(url.startswith("https://pro.ip-api.com/batch"))
            self.assertIn("key=k%20ey", url)
        with mock.patch.dict(os.environ,
                             {"VPNGATE_IP_API_BASE": "http://evil.example"},
                             clear=True):
            with self.assertRaises(ValueError):
                bc.ip_api_url("/batch")


class TcpOnlyTests(unittest.TestCase):
    def pool(self, raw, tcp_only):
        verdict = {"flagged": False, "proxy": False, "hosting": False}
        with mock.patch.object(
                bc, "ip_check",
                side_effect=lambda ips: ({ip: dict(verdict) for ip in ips},
                                         False, 0.0)):
            return bc.build_country_pool(raw, "JP", 8, 1, tcp_only)

    def test_tcp_only_excludes_udp_and_unknown_proto(self):
        no_proto = base64.b64encode(
            b"remote vpn.example 443\ncipher AES-128-CBC\nauth SHA1\n"
            b"<ca>\nCERT\n</ca>\n").decode()
        raw = csv_of([("tcpnode", "1.1.1.1", "JP", 30, "tcp"),
                      ("udpnode", "2.2.2.2", "JP", 20, "udp")])
        raw = raw.replace("*\n", "noproto,3.3.3.3,JP,25,1000000,1,%s\n*\n"
                          % no_proto)
        _, names, report, *_ = self.pool(raw, tcp_only=True)
        self.assertEqual([r["host"] for r in report], ["tcpnode"])
        _, names2, report2, *_ = self.pool(raw, tcp_only=False)
        self.assertEqual({r["host"] for r in report2},
                         {"tcpnode", "udpnode"})

    def test_parse_ovpn_missing_proto_is_none_not_tcp(self):
        cfg = base64.b64encode(b"remote vpn.example 443\n<ca>\nC\n</ca>\n")
        self.assertIsNone(bc.parse_ovpn(cfg.decode())["proto"])


class HarvestCountryTests(unittest.TestCase):
    def setUp(self):
        self._saved = (harvest.COUNTRIES, harvest.TOP_N, harvest.LOG_PATH)
        harvest.COUNTRIES = ["JP"]
        harvest.TOP_N = 8
        harvest.LOG_PATH = None

    def tearDown(self):
        harvest.COUNTRIES, harvest.TOP_N, harvest.LOG_PATH = self._saved

    def run_country(self, raw, verdicts, gw_ok=True, state=None):
        state = state if state is not None else {"nodes": {}}
        with mock.patch.object(
                bc, "ip_check",
                return_value=(verdicts, any(v is None
                                            for v in verdicts.values()), 0)), \
                mock.patch.object(harvest, "test_row",
                                  return_value=(True, "ok")), \
                mock.patch.object(harvest, "mihomo_path_test",
                                  return_value=gw_ok):
            return harvest.harvest_country(raw, "JP", state), state

    def test_all_gw_path_fail_never_pins_unverified(self):
        raw = csv_of([("a", "1.1.1.1", "JP", 30, "tcp"),
                      ("b", "2.2.2.2", "JP", 20, "tcp")])
        v = {ip: {"flagged": False, "proxy": False, "hosting": False}
             for ip in ("1.1.1.1", "2.2.2.2")}
        got, state = self.run_country(raw, v, gw_ok=False)
        self.assertIsNone(got)
        self.assertNotIn("pinned_by_country", state)

    def test_unknown_verdict_demoted_into_pool_never_pin(self):
        raw = csv_of([("known", "1.1.1.1", "JP", 10, "tcp"),
                      ("mystery", "2.2.2.2", "JP", 99, "tcp"),
                      ("hosty", "3.3.3.3", "JP", 98, "tcp")])
        v = {"1.1.1.1": {"flagged": False, "proxy": False, "hosting": False},
             "2.2.2.2": None,
             "3.3.3.3": {"flagged": True, "proxy": False, "hosting": True}}
        got, state = self.run_country(raw, v)
        blocks, names, pin_name, stats = got
        self.assertEqual(stats["pinned"], "1.1.1.1")
        self.assertEqual(stats["unknown_demoted"], 1)
        self.assertEqual(len(names), 2)  # known + mystery, hosty excluded
        self.assertIn("known", names[0])

    def test_old_pin_unknown_verdict_skips_country(self):
        raw = csv_of([("old", "1.1.1.1", "JP", 30, "tcp"),
                      ("new", "2.2.2.2", "JP", 20, "tcp")])
        v = {"1.1.1.1": None,
             "2.2.2.2": {"flagged": False, "proxy": False, "hosting": False}}
        state = {"nodes": {},
                 "pinned_by_country": {"JP": {"ip": "1.1.1.1",
                                              "hostname": "old",
                                              "name": "JP-old"}}}
        got, state = self.run_country(raw, v, state=state)
        self.assertIsNone(got)
        self.assertEqual(state["pinned_by_country"]["JP"]["ip"], "1.1.1.1")


class ActivateTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        d = self.dir.name
        self._saved = (harvest.DIR, harvest.CONFIG, harvest.NEWCFG,
                       harvest.MIHOMO, harvest.SERVICE,
                       harvest.NO_RESTART, harvest.LOG_PATH)
        harvest.DIR = d
        harvest.CONFIG = os.path.join(d, "config.yaml")
        harvest.NEWCFG = os.path.join(d, "config.new.yaml")
        harvest.MIHOMO = "mihomo"
        harvest.SERVICE = "svc"
        harvest.NO_RESTART = False
        harvest.LOG_PATH = None
        pathlib.Path(harvest.NEWCFG).write_text("new-config\n")

    def tearDown(self):
        (harvest.DIR, harvest.CONFIG, harvest.NEWCFG, harvest.MIHOMO,
         harvest.SERVICE, harvest.NO_RESTART,
         harvest.LOG_PATH) = self._saved
        self.dir.cleanup()

    def fake_run_factory(self, active_after):
        def fake_run(cmd, **kw):
            class R:
                returncode = 0
                stdout = stderr = ""
            r = R()
            if "is-active" in cmd:
                r.returncode = 0 if active_after else 3
            return r
        return fake_run

    def test_restart_failure_rolls_back_old_config(self):
        pathlib.Path(harvest.CONFIG).write_text("old-config\n")
        os.chmod(harvest.CONFIG, 0o644)
        with mock.patch.object(harvest.subprocess, "run",
                               side_effect=self.fake_run_factory(True)), \
                mock.patch.object(harvest, "_systemctl_restart",
                                  side_effect=[False, True]), \
                mock.patch.object(harvest.time, "sleep"):
            self.assertFalse(harvest.activate())
        self.assertEqual(pathlib.Path(harvest.CONFIG).read_text(),
                         "old-config\n")
        self.assertEqual(os.stat(harvest.CONFIG).st_mode & 0o777, 0o600)
        self.assertEqual(
            os.stat(harvest.CONFIG + ".bak").st_mode & 0o777, 0o600)

    def test_first_install_failure_leaves_no_active_config(self):
        with mock.patch.object(harvest.subprocess, "run",
                               side_effect=self.fake_run_factory(False)), \
                mock.patch.object(harvest, "_systemctl_restart",
                                  return_value=False), \
                mock.patch.object(harvest.time, "sleep"):
            self.assertFalse(harvest.activate())
        self.assertFalse(os.path.exists(harvest.CONFIG))
        self.assertEqual(pathlib.Path(harvest.NEWCFG).read_text(),
                         "new-config\n")

    def test_validation_binary_missing_is_failure_not_crash(self):
        pathlib.Path(harvest.CONFIG).write_text("old\n")
        with mock.patch.object(harvest.subprocess, "run",
                               side_effect=FileNotFoundError("mihomo")):
            self.assertFalse(harvest.activate())
        self.assertEqual(pathlib.Path(harvest.CONFIG).read_text(), "old\n")

    def test_success_requires_restart_and_active(self):
        pathlib.Path(harvest.CONFIG).write_text("old\n")
        with mock.patch.object(harvest.subprocess, "run",
                               side_effect=self.fake_run_factory(True)), \
                mock.patch.object(harvest, "_systemctl_restart",
                                  return_value=True), \
                mock.patch.object(harvest.time, "sleep"):
            self.assertTrue(harvest.activate())
        self.assertEqual(pathlib.Path(harvest.CONFIG).read_text(),
                         "new-config\n")


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        d = self.dir.name
        self._saved = {k: getattr(harvest, k) for k in
                       ("DIR", "CONFIG", "NEWCFG", "STD_POOL", "COUNTRIES",
                        "PIN_PORTS", "SS_PORT", "PUBLIC_HOST", "UR_URL",
                        "LOG_PATH", "STATE_PATH")}
        harvest.DIR = d
        harvest.CONFIG = os.path.join(d, "config.yaml")
        harvest.NEWCFG = os.path.join(d, "config.new.yaml")
        harvest.STD_POOL = os.path.join(d, "pool.std.yaml")
        harvest.STATE_PATH = os.path.join(d, "state.json")
        harvest.COUNTRIES = ["JP"]
        harvest.PIN_PORTS = {"JP": 2053}
        harvest.SS_PORT = 443
        harvest.PUBLIC_HOST = "gw.example"
        harvest.UR_URL = None
        harvest.LOG_PATH = None
        pathlib.Path(harvest.STD_POOL).write_text(
            'proxies:\n  - name: "JP-01-pubvpn-x"\n    type: openvpn\n'
            "\nproxy-groups:\n")

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(harvest, k, v)
        self.dir.cleanup()

    def run_harvest(self, activate_ok):
        args = argparse.Namespace(ss_password="explicit-ss",
                                  pin_password="explicit-pin")
        state = {"nodes": {},
                 "pinned_by_country": {"JP": {"ip": "9.9.9.9",
                                              "hostname": "old",
                                              "name": "JP-old"}},
                 "pinned": {"ip": "9.9.9.9", "hostname": "old",
                            "name": "JP-old"}}
        saved = {}

        def fake_country(raw, country, st):
            st["pinned_by_country"]["JP"] = {"ip": "1.1.1.1",
                                             "hostname": "new",
                                             "name": "JP-new"}
            return (['  - name: "JP-new"'], ["JP-new"], "JP-new",
                    {"candidates": 1, "alive": 1, "ip_pass": 1,
                     "admitted": 1, "unknown_demoted": 0, "pool": 1,
                     "pinned": "1.1.1.1"})

        class R:
            returncode = 0
            stderr = ""
            stdout = json.dumps({"backup_names": ["JP-01-pubvpn-x"]})

        with mock.patch.object(harvest, "load_state",
                               return_value=state), \
                mock.patch.object(harvest, "save_state",
                                  side_effect=lambda st: saved.update(st)), \
                mock.patch.object(bc, "fetch_csv_text", return_value="x"), \
                mock.patch.object(harvest, "harvest_country",
                                  side_effect=fake_country), \
                mock.patch.object(harvest.subprocess, "run",
                                  return_value=R()), \
                mock.patch.object(harvest, "get_password",
                                  side_effect=lambda p, e, label: e or "gen"), \
                mock.patch.object(harvest, "activate",
                                  return_value=activate_ok):
            rc = harvest.run(args)
        return rc, saved

    def test_failed_activation_publishes_nothing_and_restores_pin(self):
        rc, saved = self.run_harvest(False)
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(
            os.path.join(harvest.DIR, "client.yaml")))
        self.assertFalse(os.path.exists(
            os.path.join(harvest.DIR, "sspass.txt")))
        self.assertEqual(saved["pinned_by_country"]["JP"]["ip"], "9.9.9.9")

    def test_success_publishes_clients_0600_and_explicit_passwords(self):
        rc, saved = self.run_harvest(True)
        self.assertEqual(rc, 0)
        for name in ("client.yaml", "client-pinned-jp.yaml",
                     "client-pinned.yaml", "sspass.txt",
                     "sspass-pinned.txt"):
            path = os.path.join(harvest.DIR, name)
            self.assertTrue(os.path.exists(path), name)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, name)
        self.assertIn("explicit-ss",
                      pathlib.Path(harvest.DIR, "client.yaml").read_text())
        self.assertIn("udp: false",
                      pathlib.Path(harvest.DIR, "client.yaml").read_text())
        self.assertEqual(saved["pinned_by_country"]["JP"]["ip"], "1.1.1.1")


class PrivateWriteTests(unittest.TestCase):
    def test_write_private_file_atomic_0600_replaces_loose_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "client.yaml")
            pathlib.Path(path).write_text("old")
            os.chmod(path, 0o644)
            harvest.write_private_file(path, "secret")
            self.assertEqual(pathlib.Path(path).read_text(), "secret")
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(os.listdir(d), ["client.yaml"])


class BackupNamingTests(unittest.TestCase):
    def test_summary_backup_names_include_public_vpn(self):
        # build_clash renames public-vpn -> pubvpn in node names; the
        # summary must still hand harvest the backup list by host/tier.
        raw = csv_of([("public-vpn-1", "1.1.1.1", "JP", 30, "tcp"),
                      ("home1", "2.2.2.2", "JP", 20, "tcp")])
        with tempfile.TemporaryDirectory() as d:
            csv_path = os.path.join(d, "list.csv")
            out_path = os.path.join(d, "out.yaml")
            pathlib.Path(csv_path).write_text(raw)
            verdict = {"flagged": False, "proxy": False, "hosting": False}
            with mock.patch.object(
                    bc, "ip_check",
                    side_effect=lambda ips: (
                        {ip: dict(verdict) for ip in ips}, False, 0.0)), \
                    mock.patch("sys.argv",
                               ["build_clash.py", "--country", "JP",
                                "--csv", csv_path, "--out", out_path,
                                "--no-ur"]), \
                    mock.patch("sys.stderr"):
                import io
                from contextlib import redirect_stdout
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(bc.main(), 0)
            summary = json.loads(buf.getvalue())
            self.assertEqual(len(summary["backup_names"]), 1)
            self.assertIn("pubvpn", summary["backup_names"][0])
            # subscription YAML may carry credentials: 0600
            self.assertEqual(os.stat(out_path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
