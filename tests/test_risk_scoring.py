"""Offline tests for optional IP risk scoring in harvest.py."""
import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_script(name):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name[:-3] + "_risk", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


harvest = load_script("harvest.py")
OLD = "192.0.2.1"
FIRST = "192.0.2.2"
SECOND = "192.0.2.3"


class PinTests(unittest.TestCase):
    def run_country(self, scores, pinned=OLD, dead=(), failed=(), verdicts=None,
                    delisted=()):
        rows = [(100 - index, 0, 0, {"IP": ip, "HostName": "node%d" % index})
                for index, ip in enumerate(scores) if ip not in delisted]
        checks = {ip: {"hosting": False, "proxy": False} for ip in scores}
        checks.update(verdicts or {})
        self.state = {}
        if pinned:
            self.state["pinned_by_country"] = {"JP": {"ip": pinned, "since": 1}}

        def test_row(row, timeout):
            return (False, "timeout") if row["IP"] in dead else (True, "ok")

        with mock.patch.object(harvest.bc, "parse_rows", return_value=rows), \
                mock.patch.object(harvest.bc, "ip_check", return_value=(checks, False, 0)), \
                mock.patch.object(harvest, "test_row", side_effect=test_row), \
                mock.patch.object(harvest, "POOL_VERIFY", False), \
                mock.patch.object(harvest, "proxy_block", return_value="block"), \
                mock.patch.object(harvest, "mihomo_path_test",
                                  side_effect=lambda row, cc: row["IP"] not in failed) as path, \
                mock.patch.object(harvest, "_fetch_risk", side_effect=scores.get) as fetch, \
                mock.patch.object(harvest, "log") as log:
            result = harvest.harvest_country("", "JP", self.state)
        self.attempts = [args[0]["IP"] for args, kwargs in path.call_args_list]
        self.fetched = [args[0] for args, kwargs in fetch.call_args_list]
        self.logs = [args[0] for args, kwargs in log.call_args_list]
        return result

    def test_default_keeps_live_pin_and_original_four_attempts(self):
        scores = {"192.0.2.%d" % index: 10 - index for index in range(2, 7)}
        scores[OLD] = 94
        self.assertEqual(self.run_country(scores)[3]["pinned"], OLD)
        self.assertEqual(self.attempts, [OLD])
        self.assertEqual(self.fetched, [])
        self.assertNotIn("risk_cache", self.state)
        self.assertIsNone(self.run_country(scores, pinned=None, failed=scores))
        self.assertEqual(self.attempts, list(scores)[:4])
        self.assertEqual(self.fetched, [])

    @mock.patch.object(harvest, "RISK_SCORING", True)
    def test_switch_only_after_clean_candidate_passes(self):
        got = self.run_country({OLD: 94, FIRST: 28, SECOND: 10}, failed=[SECOND])
        self.assertEqual(self.attempts, [SECOND, FIRST])
        self.assertEqual(got[3]["pinned"], FIRST)
        self.assertIn("PINNED SWITCH [JP]: %s -> %s, reason: risk:94->28"
                      % (OLD, FIRST), self.logs)
        self.assertCountEqual(self.fetched, [OLD, FIRST, SECOND])

    @mock.patch.object(harvest, "RISK_SCORING", True)
    def test_thresholds_and_unknowns(self):
        for old, new, gap in [(94, 31, 40), (69, 10, 40), (70, 30, 41),
                              (None, 20, 40), (94, None, 40)]:
            with self.subTest(old=old, new=new, gap=gap), \
                    mock.patch.object(harvest, "RISK_SWITCH_GAP", gap), \
                    mock.patch.object(harvest, "RISK_UNKNOWN_SCORE", 0):
                self.run_country({FIRST: new, OLD: old})
                self.assertEqual(self.attempts, [OLD])
        self.run_country({OLD: 70, FIRST: 30})
        self.assertEqual(self.attempts, [FIRST])

    @mock.patch.object(harvest, "RISK_SCORING", True)
    def test_aborted_switch_reserves_verified_pin_after_six_attempts(self):
        clean = {"198.51.100.%d" % index: index for index in range(2, 9)}
        got = self.run_country({OLD: 94, FIRST: 50, **clean}, failed=clean)
        self.assertEqual(self.attempts, list(clean)[:6] + [OLD])
        self.assertEqual(got[3]["pinned"], OLD)
        self.assertEqual(self.state["pinned_by_country"]["JP"]["since"], 1)
        self.assertTrue(any("risk switch aborted" in line for line in self.logs))

    @mock.patch.object(harvest, "RISK_SCORING", True)
    def test_failed_original_path_never_keeps_unverified_pin(self):
        self.assertIsNone(self.run_country({OLD: 94, FIRST: 28}, failed=[OLD, FIRST]))
        self.assertEqual(self.attempts, [FIRST, OLD])
        self.run_country({OLD: 40, FIRST: 55, SECOND: 10}, failed=[OLD])
        self.assertEqual(self.attempts, [OLD, SECOND])
        self.assertTrue(any("reason: gw-path-failed" in line for line in self.logs))
        # Clean candidate fails and the dirty pin is production-path dead
        # too: fall through to the next untried candidate instead of
        # failing the whole country.
        got = self.run_country({OLD: 94, FIRST: 28, SECOND: 50},
                               failed=[FIRST, OLD])
        self.assertEqual(self.attempts, [FIRST, OLD, SECOND])
        self.assertEqual(got[3]["pinned"], SECOND)
        self.assertTrue(any("reason: gw-path-failed" in line for line in self.logs))

    @mock.patch.object(harvest, "RISK_SCORING", True)
    def test_dead_or_delisted_pin_replaced_by_lowest_risk(self):
        for reason in ("timeout", "delisted"):
            with self.subTest(reason=reason):
                scores = {OLD: 0, FIRST: 25, SECOND: 0}
                got = self.run_country(scores, dead=[OLD],
                                       delisted=[OLD] if reason == "delisted" else [])
                self.assertEqual(got[3]["pinned"], SECOND)
                self.assertCountEqual(self.fetched, list(scores))
                self.assertTrue(any("reason: " + reason in line for line in self.logs))

    @mock.patch.object(harvest, "RISK_SCORING", True)
    def test_no_candidates_still_logs_current_pin(self):
        self.assertIsNone(self.run_country({OLD: None}, delisted=[OLD]))
        self.assertEqual(self.fetched, [OLD])
        self.assertIn("risk scores [JP]: %s=?" % OLD, self.logs)
        self.assertEqual(self.attempts, [])

    @mock.patch.object(harvest, "RISK_SCORING", True)
    def test_only_admitted_nodes_and_pin_are_scored(self):
        checks = {FIRST: None, SECOND: {"proxy": False, "hosting": True}}
        got = self.run_country({OLD: 94, FIRST: 0, SECOND: 0}, verdicts=checks)
        self.assertEqual(self.fetched, [OLD])
        self.assertEqual(got[3]["pinned"], OLD)
        self.assertEqual(got[3]["unknown_demoted"], 1)

    @mock.patch.object(harvest, "RISK_SCORING", True)
    @mock.patch.object(harvest, "TOP_N", 1)
    def test_initial_unknown_score_tie_and_pool_slot(self):
        got = self.run_country({OLD: 61, FIRST: None, SECOND: 60}, pinned=None)
        self.assertEqual(got[3]["pinned"], FIRST)
        self.assertEqual(len(got[1]), 2)
        self.assertIn("node0", got[1][0])
        self.assertEqual(got[1][1], got[2])
        self.assertIn("risk scores [JP]: %s=61, %s=?, %s=60" % (OLD, FIRST, SECOND),
                      self.logs)

    @mock.patch.object(harvest, "RISK_SCORING", True)
    def test_live_pin_must_still_be_admitted(self):
        for verdict in (None, {"hosting": True, "proxy": False}):
            got = self.run_country({OLD: 94, FIRST: 28}, verdicts={OLD: verdict})
            self.assertIsNone(got)
            self.assertEqual(self.attempts, [])
            self.assertIn("WARN: existing pin no longer admitted, skipping JP", self.logs)


class CacheTests(unittest.TestCase):
    @mock.patch.object(harvest.time, "time", return_value=1000000)
    @mock.patch.object(harvest, "_fetch_risk", side_effect=[0, 28, None, 30])
    def test_deduplicate_hit_expire_and_retry_failure(self, fetch, clock):
        state = {}
        self.assertEqual(harvest.risk_scores(state, [OLD, OLD]), {OLD: 0})
        clock.return_value += 10799
        self.assertEqual(harvest.risk_scores(state, [OLD]), {OLD: 0})
        clock.return_value += 1
        self.assertEqual(harvest.risk_scores(state, [OLD]), {OLD: 28})
        self.assertEqual(harvest.risk_scores(state, [FIRST]), {FIRST: None})
        self.assertNotIn(FIRST, state["risk_cache"])
        self.assertEqual(harvest.risk_scores(state, [FIRST]), {FIRST: 30})
        self.assertEqual(fetch.call_count, 4)

    @mock.patch.object(harvest.time, "time", return_value=1000000)
    @mock.patch.object(harvest, "_fetch_risk", return_value=42)
    def test_malformed_cache_and_weekly_cleanup(self, fetch, clock):
        invalid = [None, [], {"risk": 1}, {"at": 999999}]
        invalid.extend({"risk": score, "at": 999999}
                       for score in (True, -1, 101, 2.5, "28"))
        invalid.extend({"risk": 28, "at": stamp}
                       for stamp in (None, True, "now", [], float("nan"), 1000001))
        for cache in [None, []] + [{OLD: entry} for entry in invalid]:
            with self.subTest(cache=cache):
                self.assertEqual(harvest.risk_scores({"risk_cache": cache}, [OLD]),
                                 {OLD: 42})
        state = {"risk_cache": {FIRST: {"at": 395199, "risk": 50},
                                SECOND: {"at": 400000, "risk": 50}}}
        harvest.risk_scores(state, [OLD])
        self.assertCountEqual(state["risk_cache"], [OLD, SECOND])


class FetchTests(unittest.TestCase):
    @mock.patch("urllib.request.urlopen")
    def test_parse_bounded_response_and_degrade(self, urlopen):
        response = urlopen.return_value.__enter__.return_value
        for body, expected in [(b"page\nRisk: 28%\n", 28), (b"Risk: 0%", 0),
                               (b"Risk: 100%", 100), (b"Risk: 101%", None),
                               (b"Risk: -1%", None), (b"Risk: 3", None), (b"", None)]:
            response.read.return_value = body
            self.assertEqual(harvest._fetch_risk(OLD), expected)
        self.assertGreater(response.read.call_args[0][0], 0)
        self.assertEqual(urlopen.call_args[0][0].full_url,
                         "https://ip.xbuding.com/ip/" + OLD)
        response.read.return_value = b"Risk: 20%" + b" " * response.read.call_args[0][0]
        self.assertIsNone(harvest._fetch_risk(OLD))
        urlopen.side_effect = OSError("unavailable")
        self.assertIsNone(harvest._fetch_risk(OLD))

    @mock.patch("urllib.request.urlopen")
    def test_untrusted_ip_cannot_change_url(self, urlopen):
        for value in ("../other", "//other.example", OLD + "?q=1", OLD + "#fragment"):
            self.assertIsNone(harvest._fetch_risk(value))
        urlopen.assert_not_called()


class CliTests(unittest.TestCase):
    def test_invalid_options(self):
        options = [("--risk-url-template", value) for value in
                   ("http://risk.example/{ip}", "https://risk.example/",
                    "https:///{ip}", "https://{ip}/risk")]
        options.append(("--risk-cache-ttl", "-1"))
        for flag in ("--risk-pin-min", "--risk-candidate-max", "--risk-switch-gap",
                     "--risk-unknown-score"):
            options.extend([(flag, "-1"), (flag, "101")])
        for flag, value in options:
            with self.subTest(flag=flag, value=value), mock.patch("sys.stderr"), \
                    mock.patch("sys.argv", ["harvest.py", flag, value]), \
                    self.assertRaises(SystemExit) as exit_info:
                harvest.main()
            self.assertEqual(exit_info.exception.code, 2)

    def test_custom_options(self):
        module = load_script("harvest.py")
        template = "https://risk.example/lookup?ip={ip}"
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch("sys.argv", ["harvest.py", "--dir", directory, "--no-ur",
                                        "--risk-scoring", "--risk-url-template", template,
                                        "--risk-cache-ttl", "0", "--risk-pin-min", "80",
                                        "--risk-candidate-max", "20", "--risk-switch-gap", "50",
                                        "--risk-unknown-score", "100"]), \
                mock.patch.object(module.shutil, "which", return_value="openvpn"), \
                mock.patch.object(module, "run", return_value=0):
            self.assertEqual(module.main(), 0)
        self.assertTrue(module.RISK_SCORING)
        self.assertEqual(module.RISK_URL_TEMPLATE, template)
        self.assertEqual(module.RISK_CACHE_TTL, 0)
        self.assertEqual(module.RISK_PIN_MIN, 80)
        self.assertEqual(module.RISK_CANDIDATE_MAX, 20)
        self.assertEqual(module.RISK_SWITCH_GAP, 50)
        self.assertEqual(module.RISK_UNKNOWN_SCORE, 100)
