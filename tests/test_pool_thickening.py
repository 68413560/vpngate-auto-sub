"""v0.8.0 pool thickening: candidate net fully open, spare fill,
clean strictness, snapshot-union state, mirror endpoint presence."""
import base64
import importlib.util
import pathlib
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("bc_pool", ROOT / "scripts" / "build_clash.py")
bc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc)

HEADER = ("#HostName,IP,CountryShort,Score,Speed,NumVpnSessions,"
          "OpenVPN_ConfigData_Base64")


def ovpn_b64(ip):
    cfg = ("remote %s 443\nproto tcp\ncipher AES-128-CBC\n"
           "auth SHA1\n<ca>\nCERT\n</ca>\n" % ip)
    return base64.b64encode(cfg.encode()).decode()


def csv_of(rows):
    lines = ["*vpn_servers", HEADER]
    for host, ip, score in rows:
        lines.append("%s,%s,JP,%d,1000000,1,%s" % (host, ip, score, ovpn_b64(ip)))
    lines.append("*")
    return "\n".join(lines) + "\n"


def verdicts_for(mapping):
    def fake(ips):
        out = {}
        for ip in ips:
            kind = mapping.get(ip, "clean")
            out[ip] = {"flagged": kind == "hosting",
                       "proxy": kind == "proxy",
                       "hosting": kind == "hosting"}
        return out, False, 0.0
    return fake


class PoolThickeningTests(unittest.TestCase):
    def test_candidate_net_fully_open_beyond_old_14(self):
        rows = [("h%02d" % i, "10.0.0.%d" % i, 100 - i) for i in range(1, 31)]
        with mock.patch.object(bc, "ip_check", verdicts_for({})):
            proxies, names, report, *_ = bc.build_country_pool(
                csv_of(rows), "JP", 16, 3, False)
        self.assertEqual(len(names), 16)

    def test_spare_fills_to_top_n_balanced_but_not_clean(self):
        rows = [("clean1", "10.0.1.1", 100), ("clean2", "10.0.1.2", 90),
                ("host1", "10.0.1.3", 80), ("host2", "10.0.1.4", 70)]
        mapping = {"10.0.1.3": "hosting", "10.0.1.4": "hosting"}
        with mock.patch.object(bc, "ip_check", verdicts_for(mapping)):
            _, names_b, report_b, *_ = bc.build_country_pool(
                csv_of(rows), "JP", 4, 1, False, quality="balanced")
            _, names_c, report_c, *_ = bc.build_country_pool(
                csv_of(rows), "JP", 4, 1, False, quality="clean")
        self.assertEqual(len(names_b), 4)
        self.assertEqual(sum(1 for r in report_b if r["tier"] == "spare"), 2)
        self.assertEqual(len(names_c), 2)

    def test_public_vpn_never_eats_volunteer_slots(self):
        rows = [("public-vpn-%d" % i, "10.0.2.%d" % i, 1000 - i) for i in range(1, 9)]
        rows += [("vol%d" % i, "10.0.3.%d" % i, 50 - i) for i in range(1, 9)]
        with mock.patch.object(bc, "ip_check", verdicts_for({})):
            _, names, report, *_ = bc.build_country_pool(
                csv_of(rows), "JP", 8, 3, False)
        self.assertEqual(len(names), 8)
        self.assertTrue(all(not r["host"].startswith("public-vpn") for r in report))

    def test_snapshot_union_adds_remembered_node_and_expires_old(self):
        rows = [("now1", "10.0.4.1", 100)]
        remembered = {"HostName": "old1", "IP": "10.0.4.2", "CountryShort": "JP",
                      "Score": "90", "Speed": "1000000", "NumVpnSessions": "1",
                      "OpenVPN_ConfigData_Base64": ovpn_b64("10.0.4.2")}
        expired = dict(remembered, HostName="gone1", IP="10.0.4.3",
                       OpenVPN_ConfigData_Base64=ovpn_b64("10.0.4.3"))
        state = {"JP": {
            "10.0.4.2": {"ip": "10.0.4.2", "last_seen": time.time(), "row": remembered},
            "10.0.4.3": {"ip": "10.0.4.3", "last_seen": time.time() - 100 * 3600,
                         "row": expired}}}
        with mock.patch.object(bc, "ip_check", verdicts_for({})):
            _, names, report, *_ = bc.build_country_pool(
                csv_of(rows), "JP", 8, 3, False, state=state)
        hosts = [r["host"] for r in report]
        self.assertIn("old1", hosts)
        self.assertNotIn("gone1", hosts)

    def test_mirror_endpoint_defined(self):
        self.assertIn("jsdelivr", bc.MIRROR_URL)
        self.assertEqual(len(bc.API_URLS), 2)


if __name__ == "__main__":
    unittest.main()
