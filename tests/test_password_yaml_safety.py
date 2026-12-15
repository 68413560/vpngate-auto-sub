"""Passwords are emitted into YAML double-quoted scalars; characters that
YAML would re-interpret there must be rejected instead of silently writing
a config whose password is not the one that was typed."""
import importlib.util
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1] / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


harvest = load("harvest")


class PasswordYamlSafetyTests(unittest.TestCase):
    def test_accepts_ordinary_passwords(self):
        for pw in ("vpn", "p@ssw0rd!", "a b c", "日本語", "x" * 200,
                   "~!@#$%^&*()_+-=[]{}|;:,.<>/?"):
            with self.subTest(pw=pw):
                harvest.check_password(pw, "test")  # must not raise

    def test_rejects_characters_that_break_the_yaml_scalar(self):
        for pw in ('a"b', "a\\b", "a\nb", "a\tb", "a\rb", "\x00", "\x7f"):
            with self.subTest(pw=pw):
                with self.assertRaises(ValueError):
                    harvest.check_password(pw, "test")

    def test_get_password_rejects_unsafe_explicit_value(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "sspass.txt"
            with self.assertRaises(ValueError):
                harvest.get_password(str(path), 'a"b', "gateway")
            self.assertFalse(path.exists())  # nothing written on rejection

    def test_get_password_rejects_unsafe_saved_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "sspass.txt"
            path.write_text("a\\b\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                harvest.get_password(str(path), None, "gateway")

    def test_safe_password_round_trips_from_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "sspass.txt"
            path.write_text("p@ss w0rd\n", encoding="utf-8")
            self.assertEqual(harvest.get_password(str(path), None, "gateway"),
                             "p@ss w0rd")

    def test_generated_password_is_safe(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "sspass.txt"
            pw = harvest.get_password(str(path), None, "gateway")
            self.assertTrue(path.exists())
            harvest.check_password(pw, "generated")


if __name__ == "__main__":
    unittest.main()
