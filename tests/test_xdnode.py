"""Offline regression tests; all network responses are simulated."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch, Mock

import xdnode_check as app


def capture(fn, *args):
    out = StringIO()
    with redirect_stdout(out):
        fn(*args)
    return out.getvalue()


class CheckTests(unittest.TestCase):
    def test_default_is_local(self):
        with patch.object(app.sys, 'argv', ['check']), patch.object(app.sys, 'platform', 'linux'), \
             patch.object(app.os, 'uname', return_value=Mock(machine='amd64'), create=True), \
             patch.object(app, 'read', return_value=''), patch.object(app, 'ssh_summary'), \
             patch.object(app, 'run', return_value=(127, '')) as run:
            text = capture(app.main)
        self.assertIn('未启用联网', text)
        self.assertIn('未尝试提权', text)
        for call in run.call_args_list:
            self.assertIn(call.args[0], ('ss', 'ip', 'nft', 'apt'))

    def test_invalid_options_do_not_enable_network(self):
        for options in (['--count','1'], ['--show-ip'], ['--reputation'], ['--web','--count','11'], ['-4','-6']):
            with patch.object(app.sys, 'argv', ['check'] + options), redirect_stderr(StringIO()), \
                 patch.object(app, 'curl') as curl, self.assertRaises(SystemExit) as ex:
                app.main()
            self.assertEqual(ex.exception.code, 2)
            curl.assert_not_called()

    def test_listeners_are_grouped_by_scope(self):
        rows = '''tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
tcp LISTEN 0 128 [::]:22 [::]:*
tcp LISTEN 0 128 [::1]:8080 [::]:*
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*
udp UNCONN 0 0 [fe80::1%eth0]:546 [::]:*
tcp LISTEN 0 64 *:443 *:*'''
        self.assertEqual(app.listeners(rows), {('TCP', '全部接口'): {22,443}, ('TCP', '回环'): {8080},
            ('UDP', '回环'): {53}, ('UDP', '指定非回环地址'): {546}})

    def test_interface_bytes_are_not_summed(self):
        data = 'header\nheader\n eth0: 1048576 0 0 0 0 0 0 0 2097152 0\n lo: 0 0 0 0 0 0 0 0 0'
        with patch.object(app, 'read', return_value=data), patch.object(app, 'run', return_value=(0, 'default via 192.0.2.1 dev eth0')):
            text = capture(app.local_network, [4])
        self.assertNotIn('192.0.2.1', text)
        self.assertIn('收 1.00 MiB   发 2.00 MiB', text)
        self.assertNotIn('IPv6', text)

    def test_ssh_allowlist(self):
        data = 'Port 22\nPermitRootLogin prohibit-password\n#Port 345\nHostKey /path/secret\nPasswordAuthentication no # note'
        with patch.object(app, 'read', return_value=data), patch.object(app.glob, 'glob', return_value=[]), \
             patch.object(app.Path, 'is_file', return_value=True), patch.object(app.Path, 'is_symlink', return_value=False):
            text = capture(app.ssh_summary)
        self.assertIn('port: 22', text)
        self.assertIn('passwordauthentication: no', text)
        self.assertNotIn('345', text)
        self.assertNotIn('secret', text)

    def test_probe_converts_cumulative_times(self):
        with patch.object(app, 'run', return_value=(0, '302 0.010 0.060 0.140 0.200')) as run:
            status, metrics = app.probe(6, app.SITES['Gemini'])
        self.assertEqual((status,metrics), ('302',(10,50,80,200)))
        cmd = run.call_args.args
        self.assertEqual(cmd[:2], ('curl','-q'))
        self.assertIn('-6', cmd)
        self.assertIn('--head', cmd)
        self.assertNotIn('-L', cmd)
        self.assertNotIn('-k', cmd)

    def test_errors_are_not_successes(self):
        with patch.object(app, 'curl', side_effect=[(28, ''), (0, '200 1 nan 2 3'), (0, '403 0.1 0.2 0.3 0.4')]), \
             patch.object(app, 'SITES', {'example':'test'}), patch.object(app.time,'sleep'):
            text = capture(app.https_summary, 4, 3)
        self.assertIn('curl:28', text)
        self.assertIn('1/3', text)
        self.assertIn('2xx/3xx 0/3', text)

    def test_reputation_requires_valid_matching_family(self):
        for data in ['{}', 'not json', '{"ip":"::1"}', '{"ip":"8.8.8.8"}', '{"ip":"fe80::1"}']:
            with patch.object(app, 'curl', return_value=(0, data)) as curl:
                text = capture(app.lookup, 6, False, 'dummy')
            self.assertIn('跳过', text)
            self.assertEqual(curl.call_count, 1)

    def test_default_geo_masks_ip_and_does_not_contact_abuse(self):
        geo = {'ip':'2001:4860:4860::8888', 'asn':15169, 'isp':'\x1b[34mISP'}
        with patch.object(app,'curl',return_value=(0,json.dumps(geo))) as curl:
            text = capture(app.lookup, 6, False, None)
        self.assertEqual(curl.call_count,1)
        self.assertNotIn(geo['ip'],text)
        self.assertNotIn('\x1b',text)
        self.assertIn('AS15169',text)

    def test_key_is_not_in_argv_or_output(self):
        geo = {'ip':'8.8.8.8'}
        abuse = {'data':{'ipAddress':geo['ip'], 'abuseConfidenceScore':5, 'totalReports':3}}
        key = 'placeholder-key'
        with patch.object(app, 'run', side_effect=[(0,json.dumps(geo)),(0,json.dumps(abuse))]) as run:
            text = capture(app.lookup, 4, False, key)
        self.assertIn('置信分 5/100', text)
        self.assertNotIn(geo['ip'],text)
        self.assertNotIn(key,text)
        self.assertNotIn(key,repr(run.call_args.args))
        self.assertEqual(run.call_args.kwargs['stdin'], 'Key: '+key+'\n')
        self.assertEqual(run.call_args.args[-1],app.ABUSE)

    def test_failed_report_is_unknown(self):
        with patch.object(app,'curl',side_effect=[(0,'{"ip":"8.8.8.8"}'),(22,'')]):
            text = capture(app.lookup, 4, False, 'dummy')
        self.assertIn('查询失败', text)
        self.assertNotIn('0/100', text)


if __name__ == '__main__':
    unittest.main()
