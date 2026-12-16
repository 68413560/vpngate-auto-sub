"""--public-host is emitted into client.yaml's server field and the ss://
link; a value YAML cannot represent cleanly must be rejected up front."""
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


harvest = load("harvest")


class PublicHostValidationTests(unittest.TestCase):
    def test_accepts_ips_and_hostnames(self):
        for host in ("1.2.3.4", "2001:db8::1", "front.example.com", "a",
                     "my-gateway", "a.b.c.", "1.2.3.4."):
            with self.subTest(host=host):
                self.assertTrue(harvest.valid_public_host(host), host)

    def test_rejects_values_that_break_the_emitted_yaml(self):
        for host in ("", "a b", "a: b", "a#b", 'a"b', "under_score.com",
                     "a..b", "-bad.com", "bad-.com", "x" * 64 + ".com",
                     "1.2.3.4/24"):
            with self.subTest(host=host):
                self.assertFalse(harvest.valid_public_host(host), host)

    def test_placeholder_is_allowed_and_reports_no_error(self):
        self.assertIsNone(harvest.public_host_error("YOUR_SERVER_ADDRESS"))
        self.assertTrue(harvest.public_host_error("a b"))

    def test_client_file_quotes_the_host(self):
        with tempfile.TemporaryDirectory() as directory:
            old = (harvest.COUNTRIES, harvest.PIN_PORTS, harvest.PUBLIC_HOST,
                   harvest.DIR)
            try:
                harvest.COUNTRIES = ["JP"]
                harvest.PIN_PORTS = {"JP": 2053}
                harvest.PUBLIC_HOST = "1.2.3.4"
                harvest.DIR = directory
                harvest.write_client_files("pw", {"JP": "pw"})
                client = (pathlib.Path(directory) / "client.yaml").read_text(
                    encoding="utf-8")
                self.assertIn('server: "1.2.3.4"', client)
            finally:
                (harvest.COUNTRIES, harvest.PIN_PORTS, harvest.PUBLIC_HOST,
                 harvest.DIR) = old

    def test_ss_link_brackets_ipv6_host(self):
        old = harvest.PUBLIC_HOST
        try:
            harvest.PUBLIC_HOST = "2001:db8::1"
            link = harvest.ss_link("JP", "pw", 443)
            self.assertIn("@[%s]:443#JP" % harvest.PUBLIC_HOST, link)
        finally:
            harvest.PUBLIC_HOST = old

    def test_cli_rejects_invalid_host_before_harvesting(self):
        r = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "harvest.py"),
             "--dir", tempfile.mkdtemp(), "--public-host", "a b"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("--public-host", r.stdout)


if __name__ == "__main__":
    unittest.main()
