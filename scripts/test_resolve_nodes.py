import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import yaml

import resolve_nodes as nodes


class RouteHistoryTest(unittest.TestCase):
    def test_rotation_and_expiry(self):
        day = 86400
        first = 1750000000
        ipv4 = 'IP-CIDR,93.184.216.0/24'
        ipv6 = 'IP-CIDR6,2606:2800:220:1::/64'
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / 'custom_routes.yaml'

            def update(age, ips, dns=(), failed=False):
                nodes.write_routes(output, {'a.example'}, set(ips), set(dns), failed, first + age)
                text = output.read_text(encoding='utf-8')
                rules = yaml.safe_load(text)['payload']
                self.assertEqual(rules, sorted(set(rules)))
                self.assertEqual(text.count('IP-CIDR'), len(rules) - 1)
                return rules

            update(0, ['93.184.216.107', '2606:2800:220:1::1'], ['1.1.1.1'])
            rotated = update(13 * day, ['93.184.216.109'])
            self.assertEqual(rotated, ['DOMAIN,a.example', ipv4, ipv6])
            self.assertIn(ipv6, update(14 * day - 1, []))
            self.assertEqual(update(14 * day, [], failed=True), ['DOMAIN,a.example', ipv4])
            self.assertEqual(update(27 * day, []), ['DOMAIN,a.example'])

    def test_legacy_and_partial_failure(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / 'custom_routes.yaml'
            output.write_text('payload:\n  - DOMAIN,old.example\n  - IP-CIDR,93.184.216.0/24\n'
                              '  - IP-CIDR,0.0.0.0/0\n  - DST-PORT,12345\n', encoding='utf-8')
            nodes.write_routes(output, set(), set(), set(), True, 1750000000)
            self.assertEqual(yaml.safe_load(output.read_text(encoding='utf-8'))['payload'],
                             ['DOMAIN,old.example', 'IP-CIDR,93.184.216.0/24'])

    def test_idn_domain_survives_partial_failure(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / 'custom_routes.yaml'
            output.write_text('payload:\n  - DOMAIN,节点.example\n', encoding='utf-8')
            nodes.write_routes(output, {'new.example', 'bad,name'}, set(), set(), True, 1750000000)
            rules = yaml.safe_load(output.read_text(encoding='utf-8'))['payload']
            self.assertEqual(rules, ['DOMAIN,new.example', 'DOMAIN,节点.example'])

    def test_all_failed_aborts_before_writing(self):
        with patch.dict(os.environ, {'AIRPORT1': 'test'}, clear=True), \
             patch.object(nodes, 'process_subscription', return_value=(set(), [], {})), \
             patch.object(nodes, 'write_routes') as write:
            with self.assertRaises(SystemExit):
                nodes.main()
            write.assert_not_called()
