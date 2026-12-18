#!/usr/bin/env python3
"""Merge a generated TCP pool and explicit front nodes; requires PyYAML."""
import argparse
import copy
import os
import tempfile
from pathlib import Path
import yaml


def merge(pool, fronts):
    result = copy.deepcopy(pool)
    nodes = copy.deepcopy(fronts.get('proxies', []))
    home = result.get('proxies', [])
    if len(nodes) < 2 or not home:
        raise ValueError('need at least two fronts and a nonempty home pool')
    names = [p['name'] for p in nodes]
    existing = [p['name'] for p in home] + [g['name'] for g in result.get('proxy-groups', [])]
    if len(set(names + existing + ['前置'])) != len(names + existing + ['前置']):
        raise ValueError('duplicate or reserved name')
    for p in nodes:
        if p.get('type') not in ('ss', 'trojan', 'vless', 'hysteria2', 'tuic', 'vmess') or 'dialer-proxy' in p:
            raise ValueError('front must be an independent supported proxy')
    for p in home:
        if p.get('type') != 'openvpn' or not str(p.get('proto', '')).startswith('tcp'):
            raise ValueError('home pool must contain only TCP OpenVPN nodes; use --tcp-only --no-ur')
        p['dialer-proxy'] = '前置'
    # Preserve country/manual/pinned groups, reject any bypass in input.
    for g in result.get('proxy-groups', []):
        if any(n in ('DIRECT', '前置') for n in g.get('proxies', [])) or g.get('use'):
            raise ValueError('unexpected bypass/provider in home groups')
    if result.get('rules') != ['MATCH,节点选择']:
        raise ValueError('expected generated catch-all rule')
    result['proxies'] = home + nodes
    result.setdefault('proxy-groups', []).append(dict(name='前置', type='fallback',
        proxies=names + ['REJECT'], url='https://1.1.1.1/cdn-cgi/trace',
        interval=60, lazy=False, timeout=5000, **{'expected-status': 200}))
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pool', required=True)
    ap.add_argument('--fronts', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    result = merge(yaml.safe_load(Path(a.pool).read_text()), yaml.safe_load(Path(a.fronts).read_text()))
    target = Path(a.out)
    fd, tmp = tempfile.mkstemp(dir=target.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            yaml.safe_dump(result, f, allow_unicode=True, sort_keys=False)
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

if __name__ == '__main__':
    main()
