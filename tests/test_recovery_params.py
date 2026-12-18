import pathlib, re, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
class RecoveryParams(unittest.TestCase):
    def test_template_health_intervals_fast(self):
        for p in (ROOT / "templates").glob("*.yaml"):
            for m in re.finditer(r"interval:\s*(\d+)", p.read_text(encoding="utf-8")):
                v = int(m.group(1))
                self.assertTrue(v <= 30 or v == 86400, f"{p.name} interval {v}")
    def test_build_clash_recovery_cap(self):
        src = (ROOT / "scripts/build_clash.py").read_text(encoding="utf-8")
        self.assertIn("RECOVERY_INTERVAL = 30", src)
    def test_install_restart_fast(self):
        src = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
        self.assertIn("RestartSec=2", src)
if __name__ == "__main__":
    unittest.main()
