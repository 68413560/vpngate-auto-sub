import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1] / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bc = load("build_clash")


class VPNParseEdgeTests(unittest.TestCase):
 def test_country_parser_trims_and_deduplicates(self):
    self.assertEqual(bc.parse_countries(" jp, KR,JP,, "), ["JP", "KR"])


 def test_country_parser_preserves_unvalidated_values(self):
    self.assertEqual(bc.parse_countries("JPN"), ["JPN"])


 def test_ovpn_parser_rejects_invalid_base64(self):
    with self.assertRaises(Exception):
        bc.parse_ovpn("not-base64!")


 def test_ur_proxy_parser_rejects_unsupported_scheme(self):
    with self.assertRaises(ValueError):
        bc.parse_ur_proxy("ftp://example.test:21")
