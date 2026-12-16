"""Offline regression tests for gateway reliability policies."""
import base64
import io
import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_script(name):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name[:-3] + "_reliability", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


harvest = load_script("harvest.py")


def row(ip, proto=None):
    record = {"IP": ip, "HostName": "node-" + ip.rsplit(".", 1)[-1]}
    if proto is not None:
        config = ("remote 192.0.2.10 443\nproto %s\n" % proto).encode()
        record["OpenVPN_ConfigData_Base64"] = base64.b64encode(config).decode()
    return (1, 0, 0, record)


class TcpPreferenceTests(unittest.TestCase):
    def test_each_tier_prefers_tcp_and_missing_field_is_non_tcp(self):
        tcp = row("192.0.2.1", "tcp-client")
        udp = row("192.0.2.2", "udp")
        missing = row("192.0.2.3")
        with mock.patch.object(harvest, "log"):
            self.assertEqual(harvest._tcp_preferred([tcp, udp], "admitted"), [tcp])
            self.assertEqual(harvest._tcp_preferred([tcp, missing], "unknown"), [tcp])

    def test_tier_without_tcp_is_preserved(self):
        items = [row("198.51.100.1", "udp"), row("198.51.100.2")]
        with mock.patch.object(harvest, "log"):
            self.assertEqual(harvest._tcp_preferred(items, "admitted"), items)


class PoolVerificationTests(unittest.TestCase):
    def setUp(self):
        self.old_top_n = harvest.TOP_N
        self.old_verify = harvest.POOL_VERIFY
        harvest.TOP_N = 4
        harvest.POOL_VERIFY = True

    def tearDown(self):
        harvest.TOP_N = self.old_top_n
        harvest.POOL_VERIFY = self.old_verify

    def items(self, count, start=1):
        return [row("192.0.2.%d" % index, "tcp-client")
                for index in range(start, start + count)]

    def test_verified_pool_fills_and_pin_is_not_tested_twice(self):
        items = self.items(6)
        pin = items[0]
        with mock.patch.object(harvest, "mihomo_path_test", return_value=True) as test, \
                mock.patch.object(harvest, "log"):
            preferred, verified, tested = harvest._build_preferred(items, [], pin, "JP")
        self.assertEqual(len(preferred), 4)
        self.assertEqual(verified, 4)
        self.assertLessEqual(tested, 10)
        self.assertNotIn(pin[3]["IP"],
                         [call.args[0]["IP"] for call in test.call_args_list])

    def test_failed_candidates_obey_top_n_plus_six_limit(self):
        items = self.items(20)
        with mock.patch.object(harvest, "mihomo_path_test", return_value=False) as test, \
                mock.patch.object(harvest, "log"):
            preferred, verified, tested = harvest._build_preferred(items, [], items[0], "JP")
        self.assertEqual(verified, 1)
        self.assertEqual(tested, 10)  # pin does not consume the budget
        self.assertEqual(len(test.call_args_list), 10)
        self.assertLessEqual(len(preferred), 4)

    def test_less_than_three_verified_uses_unmeasured_admitted(self):
        items = self.items(14)
        outcomes = {items[1][3]["IP"]: True}
        with mock.patch.object(harvest, "mihomo_path_test",
                               side_effect=lambda record, country: outcomes.get(record["IP"], False)), \
                mock.patch.object(harvest, "log"):
            preferred, verified, _ = harvest._build_preferred(items, [], items[0], "JP")
        self.assertEqual(verified, 2)
        self.assertEqual(len(preferred), 4)
        self.assertTrue(all(item in preferred for item in (items[0], items[1],
                                                           items[11], items[12])))

    def test_degraded_pool_uses_failed_admitted_last_in_original_order(self):
        harvest.TOP_N = 5
        admitted = self.items(12)
        unknown = self.items(1, 20)
        with mock.patch.object(harvest, "mihomo_path_test",
                               side_effect=[False, True] + [False] * 9), \
                mock.patch.object(harvest, "log"):
            preferred, verified, tested = harvest._build_preferred(
                admitted, unknown, None, "JP")
        self.assertEqual((verified, tested), (1, 11))
        self.assertEqual(preferred, [admitted[1], admitted[11], unknown[0],
                                     admitted[0], admitted[2]])

    def test_three_verified_uses_unknown_but_never_failed_candidates(self):
        admitted = self.items(5)
        unknown = self.items(2, 20)
        with mock.patch.object(harvest, "mihomo_path_test",
                               side_effect=[True, True, False, False]), \
                mock.patch.object(harvest, "log"):
            preferred, verified, tested = harvest._build_preferred(
                admitted, unknown, admitted[0], "JP")
        self.assertEqual((verified, tested), (3, 4))
        self.assertEqual(preferred, admitted[:3] + [unknown[0]])

    def test_budget_stops_after_first_probe_and_preserves_unmeasured_tier(self):
        admitted = self.items(6)
        with mock.patch.object(harvest, "POOL_VERIFY_BUDGET", 5), \
                mock.patch.object(harvest.time, "monotonic", side_effect=[10, 10, 15]), \
                mock.patch.object(harvest, "mihomo_path_test", return_value=False) as probe, \
                mock.patch.object(harvest, "log"):
            preferred, verified, tested = harvest._build_preferred(
                admitted, self.items(1, 20), admitted[0], "JP")
        probe.assert_called_once_with(admitted[1][3], "JP")
        self.assertEqual((verified, tested), (1, 1))
        self.assertEqual(preferred, [admitted[0]] + admitted[2:5])

    def test_late_pin_counts_as_third_verified_after_budget_expires(self):
        admitted = self.items(5)
        with mock.patch.object(harvest, "POOL_VERIFY_BUDGET", 5), \
                mock.patch.object(harvest.time, "monotonic", side_effect=[0, 0, 2, 5]), \
                mock.patch.object(harvest, "mihomo_path_test", return_value=True), \
                mock.patch.object(harvest, "log"):
            result = harvest._build_preferred(admitted, self.items(1, 20), admitted[-1], "JP")
        self.assertEqual(result, (admitted[:2] + [admitted[-1]]
                                  + self.items(1, 20), 3, 2))

    def test_zero_budget_allows_slow_probes(self):
        admitted = self.items(4)
        with mock.patch.object(harvest, "POOL_VERIFY_BUDGET", 0), \
                mock.patch.object(harvest.time, "monotonic", side_effect=range(0, 6000, 500)), \
                mock.patch.object(harvest, "mihomo_path_test", return_value=True), \
                mock.patch.object(harvest, "log"):
            result = harvest._build_preferred(admitted, [], None, "JP")
        self.assertEqual(result, (admitted, 4, 4))

    def test_no_pool_verify_restores_old_order(self):
        harvest.POOL_VERIFY = False
        admitted = self.items(3)
        unknown = self.items(2, 20)
        with mock.patch.object(harvest, "mihomo_path_test") as test, \
                mock.patch.object(harvest, "log"):
            preferred, verified, tested = harvest._build_preferred(
                admitted, unknown, admitted[0], "JP")
        self.assertEqual(preferred, admitted + [unknown[0]])
        self.assertEqual((verified, tested), (0, 0))
        test.assert_not_called()


class ControllerTests(unittest.TestCase):
    def test_controller_secret_is_optional_and_restart_only(self):
        args = ({"JP": ([], ["node"])}, [], [], {"JP": "node"}, "stub", {"JP": "stub"})
        with mock.patch.object(harvest, "COUNTRIES", ["JP"]), \
                mock.patch.object(harvest, "PIN_PORTS", {"JP": 2053}):
            legacy = harvest.build_gateway_config(*args)
            current = harvest.build_gateway_config(*args, controller_secret="test-token")
            rotated = harvest.build_gateway_config(*args, controller_secret="rotated-token")
        self.assertNotRegex(legacy, r"(?m)^secret:")
        self.assertRegex(current, r'(?m)^external-controller: .*\nsecret: "test-token"$')
        self.assertNotEqual(harvest._restart_only_part(legacy), harvest._restart_only_part(current))
        self.assertNotEqual(harvest._restart_only_part(current), harvest._restart_only_part(rotated))

    def test_hot_reload_authorizes_both_requests_only_when_file_exists(self):
        for token in (None, "test-token"):
            with self.subTest(token=token), tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(harvest, "DIR", directory), \
                    mock.patch.object(harvest, "CONFIG", pathlib.Path(directory) / "config.yaml"), \
                    mock.patch.object(harvest.urllib.request, "urlopen") as urlopen:
                if token:
                    (pathlib.Path(directory) / "controller-secret.txt").write_text(token + "\n")
                responses = [mock.MagicMock(), mock.MagicMock()]
                for response, status in zip(responses, (204, 200)):
                    response.__enter__.return_value.status = status
                urlopen.side_effect = responses
                self.assertTrue(harvest._hot_reload())
                requests = [call.args[0] for call in urlopen.call_args_list]
                self.assertEqual([(req.get_method(), req.selector) for req in requests],
                                 [("PUT", "/configs"), ("GET", "/version")])
                for req in requests:
                    self.assertEqual(req.get_header("Authorization"),
                                     "Bearer " + token if token else None)

class MihomoPathTests(unittest.TestCase):
    def run_path(self, outputs):
        record = row("203.0.113.7", "tcp-client")[3]
        process = mock.Mock()
        with mock.patch.object(harvest, "MIHOMO", "mihomo"), \
                mock.patch.object(harvest, "proxy_block", return_value="proxy"), \
                mock.patch.object(harvest.subprocess, "Popen", return_value=process), \
                mock.patch.object(harvest.subprocess, "run",
                                  side_effect=[mock.Mock(stdout=value) for value in outputs]), \
                mock.patch.object(harvest.time, "sleep"), \
                mock.patch.object(harvest, "_exit_ok", return_value=False), \
                mock.patch("socket.socket") as socket_cls, \
                mock.patch.object(harvest.shutil, "rmtree"):
            socket_cls.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 18080)
            return harvest.mihomo_path_test(record, "JP")

    def test_two_successes_pass(self):
        self.assertTrue(self.run_path(["203.0.113.7", "203.0.113.7"]))

    def test_success_then_failure_fails_immediately(self):
        self.assertFalse(self.run_path(["203.0.113.7", "198.51.100.9"]))

    def test_three_failures_fail(self):
        self.assertFalse(self.run_path(["", "", ""]))


class GatewayConfigTests(unittest.TestCase):
    def test_gateway_health_and_controller_are_loopback_only(self):
        with mock.patch.object(harvest, "COUNTRIES", ["JP"]), \
                mock.patch.object(harvest, "PIN_PORTS", {"JP": 2053}):
            config = harvest.build_gateway_config(
                {"JP": (["proxy-block"], ["node"])}, [], [],
                {"JP": "node"}, "ss-password", {"JP": "pin-password"})
        self.assertEqual(config.count("interval: 30"), 3)
        self.assertEqual(config.count("timeout: 3000"), 3)
        self.assertIn("external-controller: 127.0.0.1:9090", config)

    def test_summary_tolerates_missing_stats(self):
        with mock.patch.object(harvest, "log") as log:
            harvest._log_harvest_summary("JP", {}, {})
        text = " ".join(call.args[0] for call in log.call_args_list)
        self.assertIn("pool_verified=0", text)

    def test_unchanged_activation_does_not_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            old_config = pathlib.Path(directory) / "config.yaml"
            new_config = pathlib.Path(directory) / "config.new.yaml"
            old_config.write_text("same\n")
            new_config.write_text("same\n")
            saved = (harvest.DIR, harvest.CONFIG, harvest.NEWCFG,
                     harvest.MIHOMO, harvest.SERVICE, harvest.NO_RESTART)
            harvest.DIR, harvest.CONFIG, harvest.NEWCFG = directory, str(old_config), str(new_config)
            harvest.MIHOMO, harvest.SERVICE, harvest.NO_RESTART = "mihomo", "svc", False
            try:
                with mock.patch.object(harvest.subprocess, "run",
                                       return_value=mock.Mock(returncode=0)), \
                        mock.patch.object(harvest, "_service_active",
                                          return_value=True), \
                        mock.patch.object(harvest, "_systemctl_restart") as restart:
                    self.assertTrue(harvest.activate())
                restart.assert_not_called()
            finally:
                (harvest.DIR, harvest.CONFIG, harvest.NEWCFG,
                 harvest.MIHOMO, harvest.SERVICE, harvest.NO_RESTART) = saved


class ActivateReloadTests(unittest.TestCase):
    def run_activate(self, old, new, active=True, reload_ok=True):
        directory = tempfile.mkdtemp()
        old_config = pathlib.Path(directory) / "config.yaml"
        new_config = pathlib.Path(directory) / "config.new.yaml"
        old_config.write_text(old)
        new_config.write_text(new)
        saved = (harvest.DIR, harvest.CONFIG, harvest.NEWCFG,
                 harvest.MIHOMO, harvest.SERVICE, harvest.NO_RESTART)
        harvest.DIR, harvest.CONFIG, harvest.NEWCFG = (
            directory, str(old_config), str(new_config))
        harvest.MIHOMO, harvest.SERVICE, harvest.NO_RESTART = (
            "mihomo", "svc", False)
        try:
            with mock.patch.object(harvest.subprocess, "run",
                                   return_value=mock.Mock(returncode=0)), \
                    mock.patch.object(
                        harvest, "_service_active",
                        side_effect=(active if isinstance(active, list)
                                     else lambda: active)), \
                    mock.patch.object(harvest, "_hot_reload",
                                      return_value=reload_ok) as reload_mock, \
                    mock.patch.object(harvest, "_systemctl_restart",
                                      return_value=True) as restart, \
                    mock.patch.object(harvest.time, "sleep"):
                result = harvest.activate()
            return result, reload_mock, restart
        finally:
            (harvest.DIR, harvest.CONFIG, harvest.NEWCFG,
             harvest.MIHOMO, harvest.SERVICE, harvest.NO_RESTART) = saved

    BASE = ("mixed-port: 7890\nexternal-controller: 127.0.0.1:9090\n"
            "proxies: [a]\nlisteners:\n  - name: gw\n    port: 443\n")

    def test_pool_churn_hot_reloads_without_restart(self):
        result, reload_mock, restart = self.run_activate(
            self.BASE, self.BASE.replace("[a]", "[b]"))
        self.assertTrue(result)
        reload_mock.assert_called_once()
        restart.assert_not_called()

    def test_listener_change_restarts(self):
        result, reload_mock, restart = self.run_activate(
            self.BASE, self.BASE.replace("port: 443", "port: 8443"))
        self.assertTrue(result)
        reload_mock.assert_not_called()
        restart.assert_called_once()

    def test_failed_hot_reload_falls_back_to_restart(self):
        result, reload_mock, restart = self.run_activate(
            self.BASE, self.BASE.replace("[a]", "[b]"), reload_ok=False)
        self.assertTrue(result)
        reload_mock.assert_called_once()
        restart.assert_called_once()

    def test_unchanged_but_service_dead_restarts(self):
        result, reload_mock, restart = self.run_activate(
            self.BASE, self.BASE, active=[False, True])
        self.assertTrue(result)
        reload_mock.assert_not_called()
        restart.assert_called_once()


class PoolVerifyCliTests(unittest.TestCase):
    def test_negative_budget_is_rejected_by_cli(self):
        module = load_script("harvest.py")
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch("sys.argv", ["harvest.py", "--dir", directory,
                                        "--pool-verify-budget", "-1"]), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as stderr, \
                mock.patch.object(module, "run"), self.assertRaises(SystemExit) as error:
            module.main()
        self.assertEqual(error.exception.code, 2)
        self.assertIn("--pool-verify-budget must be >= 0", stderr.getvalue())
    def test_no_pool_verify_flag_updates_global(self):
        module = load_script("harvest.py")
        with unittest.mock.patch("sys.argv", ["harvest.py", "--no-ur",
                                               "--no-pool-verify"]), \
                unittest.mock.patch.object(module.shutil, "which", return_value="openvpn"), \
                unittest.mock.patch.object(module, "run", return_value=0):
            self.assertEqual(module.main(), 0)
        self.assertFalse(module.POOL_VERIFY)
        self.assertEqual(module.POOL_VERIFY_BUDGET, 300)


if __name__ == "__main__":
    unittest.main()
