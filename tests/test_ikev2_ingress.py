"""Verify AWS ingress changes stay limited to missing VPN ports."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import sys
import types
import unittest
from unittest.mock import Mock, patch
SCRIPT = Path(__file__).resolve().parents[1] / 'files/ensure_ikev2_ingress.py'

class IngressTests(unittest.TestCase):
    def run_helper(self, permissions, mode='--apply', account='095171621201'):
        ec2 = Mock()
        ec2.describe_security_groups.return_value = {'SecurityGroups': [{'IpPermissions': permissions}]}
        sts = Mock()
        sts.get_caller_identity.return_value = {'Account': account}
        session = Mock()
        session.client.side_effect = lambda name: {'ec2': ec2, 'sts': sts}[name]
        boto = types.SimpleNamespace(Session=Mock(return_value=session))
        out = io.StringIO()
        argv = ['helper', '--region', 'eu-central-1', '--group-id', 'sg-test',
                '--profile', 'provision', '--account-id', '095171621201', mode]
        with patch.dict(sys.modules, {'boto3': boto}), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(out):
            runpy.run_path(str(SCRIPT), run_name='__main__')
        return ec2, json.loads(out.getvalue())

    @staticmethod
    def udp(port):
        return {'IpProtocol': 'udp', 'FromPort': port, 'ToPort': port,
                'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}

    def test_existing_rules_are_untouched(self):
        ec2, result = self.run_helper([self.udp(500), self.udp(4500)])
        self.assertFalse(result['changed'])
        ec2.authorize_security_group_ingress.assert_not_called()
        ec2.revoke_security_group_ingress.assert_not_called()

    def test_only_missing_port_is_added(self):
        ec2, result = self.run_helper([self.udp(500)])
        self.assertEqual(result['missing_ports'], [4500])
        rules = ec2.authorize_security_group_ingress.call_args.kwargs['IpPermissions']
        self.assertEqual([(r['IpProtocol'], r['FromPort'], r['ToPort']) for r in rules], [('udp', 4500, 4500)])
        ec2.revoke_security_group_ingress.assert_not_called()

    def test_check_mode_never_writes(self):
        ec2, result = self.run_helper([], '--check')
        self.assertTrue(result['changed'])
        ec2.authorize_security_group_ingress.assert_not_called()

    def test_wrong_account_is_rejected(self):
        with self.assertRaisesRegex(AssertionError, 'wrong AWS account'):
            self.run_helper([], account='000000000000')

class PersistenceTests(unittest.TestCase):
    def test_forwarding_is_an_active_sysctl_line_after_yaml_parsing(self):
        import yaml
        tasks = yaml.safe_load((SCRIPT.parents[1] / 'roles/ikev2/tasks/main.yml').read_text())
        task = next(t for t in tasks if t.get('name') == 'Persist IPv4 forwarding')
        lines = task['ansible.builtin.copy']['content'].splitlines()
        self.assertIn('net.ipv4.ip_forward = 1', lines)

if __name__ == '__main__':
    unittest.main()
