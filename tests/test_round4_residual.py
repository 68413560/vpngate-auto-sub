"""Round-4 review residuals: regression tests.

Covers: predictable-temp symlink hijack (harvest password/state/copy,
build_clash cache/output), numeric CLI range validation, deploy_worker
--name/--domain injection validation, and CSV-IP vs embedded-remote
consistency (exclude mismatches; degrade to marking when the mismatch
ratio suggests a misaligned data source).
"""
import base64
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_script(name):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name[:-3] + "_r4", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bc = load_script("build_clash.py")
dep = load_script("deploy_worker.py")
harvest = load_script("harvest.py")
harvest.bc = bc

HEADER = ("#HostName,IP,CountryShort,Score,Speed,NumVpnSessions,"
          "OpenVPN_ConfigData_Base64")


def ovpn_b64(remote):
    cfg = ("remote %s 443\nproto tcp\ncipher AES-128-CBC\n"
           "auth SHA1\n<ca>\nCERT\n</ca>\n" % remote)
    return base64.b64encode(cfg.encode()).decode()


def csv_of(rows):
    lines = ["*vpn_servers", HEADER]
    for host, ip, score, remote in rows:
        lines.append("%s,%s,JP,%d,1000000,1,%s"
                     % (host, ip, score, ovpn_b64(remote)))
    lines.append("*")
    return "\n".join(lines) + "\n"


def clean_verdicts(ips):
    return ({ip: {"flagged": False, "proxy": False, "hosting": False}
             for ip in ips}, False, 0.0)


class SymlinkHijackTests(unittest.TestCase):
    def _plant(self, directory, target_name):
        sentinel = pathlib.Path(directory) / "sentinel.txt"
        sentinel.write_text("do not touch\n")
        link = pathlib.Path(directory) / ("%s.tmp.%d" % (target_name, os.getpid()))
        link.symlink_to(sentinel)
        return sentinel

    def test_harvest_password_and_state_ignore_planted_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            s1 = self._plant(d, "sspass.txt")
            pw = pathlib.Path(d) / "sspass.txt"
            harvest._write_password(str(pw), "secret")
            self.assertEqual(s1.read_text(), "do not touch\n")
            self.assertEqual(pw.read_text(), "secret\n")
            self.assertEqual(oct(pw.stat().st_mode)[-3:], "600")
            s2 = self._plant(d, "harvest_state.json")
            state = pathlib.Path(d) / "harvest_state.json"
            with mock.patch.object(harvest, "STATE_PATH", str(state)):
                harvest.save_state({"nodes": {}})
            self.assertEqual(s2.read_text(), "do not touch\n")
            self.assertTrue(state.exists())

    def test_harvest_atomic_copy_ignores_planted_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(d) / "src.yaml"
            src.write_text("cfg\n")
            sentinel = self._plant(d, "config.yaml")
            dst = pathlib.Path(d) / "config.yaml"
            harvest._atomic_copy_private(str(src), str(dst))
            self.assertEqual(sentinel.read_text(), "do not touch\n")
            self.assertEqual(dst.read_text(), "cfg\n")
            self.assertEqual(oct(dst.stat().st_mode)[-3:], "600")

    def test_build_clash_atomic_write_ignores_planted_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            sentinel = self._plant(d, "out.yaml")
            out = pathlib.Path(d) / "out.yaml"
            bc._atomic_write_text(str(out), "yaml\n")
            self.assertEqual(sentinel.read_text(), "do not touch\n")
            self.assertEqual(out.read_text(), "yaml\n")
            self.assertEqual(oct(out.stat().st_mode)[-3:], "600")


class CliRangeTests(unittest.TestCase):
    def run_cli(self, script, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / script), *args],
            capture_output=True, text=True, timeout=30)

    def test_harvest_rejects_nonpositive(self):
        for args in (("--concurrency", "0"), ("--top-n=0",),
                     ("--test-timeout=0",), ("--concurrency", "65")):
            r = self.run_cli("harvest.py", *args)
            self.assertEqual(r.returncode, 2, args)

    def test_build_clash_rejects_negative(self):
        for args in (("--top-n=-1",), ("--top-n=0",), ("--min-main=-1",)):
            r = self.run_cli("build_clash.py", *args)
            self.assertEqual(r.returncode, 2, args)


class DeployValidationTests(unittest.TestCase):
    def test_validators(self):
        self.assertTrue(dep.valid_worker_name("vpngate-front_1"))
        for bad in ("worker/other", "worker?x=1", "worker#x", "", "a b"):
            self.assertFalse(dep.valid_worker_name(bad), bad)
        self.assertTrue(dep.valid_domain("front.example.com"))
        for bad in ('front.example.com"\n  port: 1', "a..b", "-bad.com",
                    "bad-.com", "x" * 64 + ".com", "under_score.com"):
            self.assertFalse(dep.valid_domain(bad), bad)

    def test_main_rejects_before_upload(self):
        for argv in (["x", "--name", "worker/other"],
                     ["x", "--domain", 'a.com"\n  port: 1']):
            with mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(dep, "upload_script") as up:
                self.assertEqual(dep.main(), 1)
                up.assert_not_called()


class RemoteConsistencyTests(unittest.TestCase):
    def pool(self, rows):
        with mock.patch.object(bc, "ip_check", side_effect=clean_verdicts):
            return bc.build_country_pool(csv_of(rows), "JP", 8, 1, False)

    def test_mismatch_excluded_match_and_hostname_kept(self):
        _, names, report, *_ = self.pool([
            ("good", "1.2.3.4", 30, "1.2.3.4"),
            ("bad", "5.6.7.8", 20, "9.9.9.9"),
            ("host", "3.3.3.3", 10, "vpn.example"),
        ])
        hosts = [r["host"] for r in report]
        self.assertEqual(hosts, ["good", "host"])
        by_host = {r["host"]: r for r in report}
        self.assertIs(by_host["good"]["remote_ip_match"], True)
        self.assertIsNone(by_host["host"]["remote_ip_match"])
        stats = bc.LAST_REMOTE_STATS["JP"]
        self.assertEqual((stats["checked"], stats["mismatch"],
                          stats["action"]), (2, 1, "exclude"))

    def test_high_mismatch_ratio_degrades_to_marking(self):
        rows = [("n%d" % i, "1.0.0.%d" % i, 100 - i, "2.0.0.%d" % i)
                for i in range(1, 5)]
        rows.append(("good", "1.2.3.4", 1, "1.2.3.4"))
        _, names, report, *_ = self.pool(rows)
        self.assertEqual(len(report), 5)
        marked = [r for r in report if r["remote_ip_match"] is False]
        self.assertEqual(len(marked), 4)
        stats = bc.LAST_REMOTE_STATS["JP"]
        self.assertEqual(stats["action"], "degrade-mark")
        self.assertGreater(stats["ratio"], 0.5)


if __name__ == "__main__":
    unittest.main()
