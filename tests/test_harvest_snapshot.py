"""harvest must build the backup tier from the same list snapshot it
already fetched, instead of a second online fetch."""
import argparse
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


harvest = load("harvest.py")

CSV = ("*vpn_servers\n"
       "#HostName,IP,CountryShort,Score,Speed,NumVpnSessions,"
       "OpenVPN_ConfigData_Base64\n"
       "jp,1.2.3.4,JP,1,1000000,1,QUJD\n"
       "*\n")


class ReuseSnapshotTests(unittest.TestCase):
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
            "\nproxy-groups:\n", encoding="utf-8")

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(harvest, k, v)
        self.dir.cleanup()

    def test_backup_tier_reuses_the_fetched_snapshot(self):
        args = argparse.Namespace(ss_password=None, pin_password=None)
        state = {"nodes": {}, "pinned_by_country": {}, "pinned": None}
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)

            class R:
                returncode = 0
                stderr = ""
                stdout = json.dumps({"backup_names": ["JP-01-pubvpn-x"]})
            return R()

        with mock.patch.object(harvest, "load_state", return_value=state), \
                mock.patch.object(harvest, "save_state"), \
                mock.patch.object(harvest.bc, "fetch_csv_text", return_value=CSV), \
                mock.patch.object(harvest, "harvest_country",
                                  return_value=(['  - name: "JP-new"'],
                                                ["JP-new"], "JP-new",
                                                {"candidates": 1, "alive": 1,
                                                 "ip_pass": 1, "admitted": 1,
                                                 "unknown_demoted": 0, "pool": 1,
                                                 "pinned": "1.1.1.1"})), \
                mock.patch.object(harvest.subprocess, "run",
                                  side_effect=fake_run), \
                mock.patch.object(harvest, "get_password",
                                  side_effect=lambda p, e, label: e or "gen"), \
                mock.patch.object(harvest, "activate", return_value=True):
            rc = harvest.run(args)

        self.assertEqual(rc, 0)
        build = [c for c in calls if "build_clash.py" in " ".join(c)]
        self.assertEqual(len(build), 1)
        cmd = build[0]
        self.assertIn("--csv", cmd)
        path = cmd[cmd.index("--csv") + 1]
        self.assertEqual(pathlib.Path(path).read_text(encoding="utf-8"), CSV)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
