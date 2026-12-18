import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))
import build_clash as bc

class TestPresets(unittest.TestCase):
    def test_scenario_matrix(self):
        self.assertEqual(set(bc.SCENARIOS), {'privacy','ai','streaming','gaming','shopping','devtest','rotation'})
        self.assertEqual(bc.SCENARIOS['gaming'][1], 'fast')
    def test_default_unchanged(self):
        self.assertEqual(bc.expand_countries('JP,KR', None), ['JP','KR'])
    def test_presets(self):
        self.assertEqual(bc.expand_countries(None, '日韩'), ['JP','KR'])
        self.assertIn('US', bc.expand_countries(None, '欧美'))
        self.assertIn('SG', bc.expand_countries(None, '亚太'))
    def test_unknown_preset(self):
        with self.assertRaises(ValueError):
            bc.expand_countries(None, '不存在')
    def test_mirror_default_on(self):
        self.assertEqual(len(bc.API_URLS), 2)
        self.assertIn('vpngate.jp', bc.API_URLS[1])
        self.assertEqual(os.environ.get('VPNGATE_USE_MIRROR', '0'), '0')
        self.assertIn('cdn.jsdelivr.net', bc.MIRROR_URL)
    def test_recovery_intervals_and_pool_depth(self):
        self.assertGreaterEqual(bc.SCENARIOS['privacy'][2], 8)
        self.assertGreaterEqual(bc.SCENARIOS['gaming'][2], 8)
        self.assertTrue(all(row[3] <= 30 for row in bc.SCENARIOS.values()))
        for path in ('templates/gateway-config.yaml', 'templates/airport-merge.yaml', 'templates/worker-merge.yaml'):
            text = open(os.path.join(os.path.dirname(__file__), '..', path), encoding='utf-8').read()
            self.assertNotIn('interval: 180', text, path)
if __name__ == '__main__':
    unittest.main()
