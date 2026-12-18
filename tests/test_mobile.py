import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from build_mobile import merge

class MobileTests(unittest.TestCase):
    def setUp(self):
        self.pool = {'proxies': [{'name': 'home', 'type': 'openvpn', 'proto': 'tcp'}], 'proxy-groups': [{'name': '节点选择', 'type': 'select', 'proxies': ['home']}], 'rules': ['MATCH,节点选择']}
        self.fronts = {'proxies': [{'name': 'a', 'type': 'trojan'}, {'name': 'b', 'type': 'hysteria2'}]}
    def test_preserve(self):
        before = copy.deepcopy(self.pool)
        result = merge(self.pool, self.fronts)
        self.assertEqual(self.pool, before)
        self.assertEqual(result['proxy-groups'][0], before['proxy-groups'][0])
        self.assertEqual(result['proxies'][0]['dialer-proxy'], '前置')
        self.assertEqual(result['proxy-groups'][-1]['proxies'], ['a', 'b', 'REJECT'])
    def test_invalid(self):
        for edit in [lambda p,f: p['proxies'][0].update(proto='udp'), lambda p,f: f['proxies'][0].update(name='home'), lambda p,f: p['proxy-groups'][0]['proxies'].append('DIRECT'), lambda p,f: f['proxies'][0].update({'dialer-proxy':'home'}), lambda p,f: f['proxies'].pop()]:
            p,f=copy.deepcopy(self.pool),copy.deepcopy(self.fronts)
            edit(p,f)
            with self.assertRaises(ValueError): merge(p,f)
