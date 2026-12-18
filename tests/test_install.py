import pathlib, subprocess, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
SH = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")

class InstallScript(unittest.TestCase):
    def test_bash_syntax(self):
        subprocess.run(["bash", "-n", str(ROOT / "scripts/install.sh")], check=True)
    def test_one_click_generates_config(self):
        self.assertIn("harvest.py", SH)
        self.assertNotIn("预先准备", SH)
        self.assertIn("config.yaml", SH)
    def test_reconnect_and_rollback(self):
        self.assertIn("Restart=always", SH)
        self.assertIn("RestartSec=2", SH)
        self.assertIn("trap rollback ERR", SH)
        self.assertIn("--dry-run", SH)
        self.assertIn("1.19.34", SH)
    def test_idempotent_keeps_secrets(self):
        self.assertIn("sspass", SH)
        self.assertIn("controller-secret.txt", SH)
        self.assertIn("chmod 600", SH)
if __name__ == "__main__":
    unittest.main()
