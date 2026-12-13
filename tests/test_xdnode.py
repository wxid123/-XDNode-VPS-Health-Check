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
        for options in (['--details'], ['--count','1'], ['--show-ip'], ['--reputation'], ['--web','--count','11'], ['-4','-6']):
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
        self.assertRegex(text, r'SSH 端口: +22')
        self.assertRegex(text, r'SSH 密码认证: +no')
        self.assertRegex(text, r'SSH root 登录: +prohibit-password')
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


class OutputTests(unittest.TestCase):
    def run_cli(self, *args, curl):
        with patch.object(app.sys, 'argv', ['check', *args]), patch.object(app.sys, 'platform', 'linux'), \
             patch.object(app.shutil, 'which', return_value='/usr/bin/curl'), \
             patch.object(app, 'system_info'), patch.object(app, 'local_network'), \
             patch.object(app, 'security'), patch.object(app.time, 'sleep'), \
             patch.object(app, 'curl', side_effect=curl) as calls:
            text = capture(app.main)
        return text, calls.call_args_list

    def test_one_command_both_families_with_geo_failure(self):
        def fake(family, url, *flags, stdin=None):
            if url == app.GEO:
                return (0, '{"ip":"8.8.8.8"}') if family == 4 else (6, '')
            return (0, '204 0.001 0.003 0.005 0.025') if family == 4 else (28, '')

        text, calls = self.run_cli('-a', curl=fake)
        for family in (4, 6):
            urls = [call.args[1] for call in calls if call.args[0] == family]
            self.assertEqual(urls, [app.GEO] + [url for url in app.SITES.values() for _ in range(3)])
            self.assertIn(f'IPv{family} / HTTPS', text)
        self.assertNotIn('8.8.8.8', text)
        self.assertNotIn('逐次结果', text)
        self.assertNotIn('\x1b', text)
        self.assertNotIn('\r', text)
        summary = text.split('[ 双栈对比 / HTTPS ]')[1]
        self.assertRegex(summary, r'HTTP 响应: +15/15 +0/15')
        self.assertRegex(summary, r'超时次数: +0 +15')
        self.assertRegex(summary, r'耗时中位数: +25.0 ms +--')

    def test_all_single_family_and_details(self):
        def fake(family, url, *flags, stdin=None):
            return (6, '') if url == app.GEO else (0, '302 0.010 0.030 0.070 0.090')

        for family in (4, 6):
            text, calls = self.run_cli('--all', f'-{family}', '--count', '1', '--details', curl=fake)
            self.assertEqual([c.args[0] for c in calls], [family] * (len(app.SITES)+1))
            self.assertNotIn('双栈对比', text)
            self.assertIn('逐次结果', text)
            self.assertIn('DNS 10.0  TCP 20.0  TLS 40.0  最慢 90.0', text)
            self.assertIn('跳转', text)
            self.assertNotIn('正常', text)

    def test_web_only_mixed_results(self):
        cases = [(0, '200 0 0 0 0.001'), (28, ''), (0, '403 0 0 0 0.007')]
        with patch.object(app, 'SITES', {'example':'test'}):
            text, calls = self.run_cli('--web', '-4', curl=cases)
        self.assertEqual(len(calls),3)
        self.assertNotIn(app.GEO, [c.args[1] for c in calls])
        self.assertIn('部分响应', text)
        self.assertIn('200  curl:28  403', text)
        self.assertIn('4.0 ms', text)
        self.assertIn('2xx/3xx 1/3', text)

    def test_legacy_geo_and_web_same_requests_as_all(self):
        def fake(family, url, *flags, stdin=None):
            if url == app.GEO:
                return 0, json.dumps({'ip': '8.8.8.8' if family == 4 else '2001:4860:4860::8888'})
            return 0, '200 0.010 0.030 0.070 0.090'

        both, combined = self.run_cli('-a', '--count', '1', curl=fake)
        old, separate = self.run_cli('--geo', '--web', '--count', '1', curl=fake)
        self.assertEqual(combined, separate)
        for text in (both, old):
            self.assertIn('双栈对比', text)
            self.assertEqual(text.count('已隐藏'), 2)
            self.assertNotIn('8.8.8.8', text)
            self.assertNotIn('2001:4860:', text)

    def test_outer_timeout_not_counted_as_success(self):
        with patch.object(app, 'curl', return_value=(124, '')), patch.object(app, 'SITES', {'Example':'test'}):
            with redirect_stdout(StringIO()):
                result = app.https_summary(6,1)
        self.assertEqual(result.summary(), ['0/1', '0/1', '1', '--', '--'])

    def test_colors_optional_and_no_progress_in_logs(self):
        with patch.object(app.sys.stdout, 'isatty', return_value=True), \
             patch.dict(app.os.environ, {'TERM':'xterm'}, clear=True):
            colored = app.Report()
            self.assertIn('\x1b[32m', colored.paint('正常', 'good'))
            self.assertIn('\x1b[31m', colored.paint('超时', 'bad'))
            self.assertFalse(app.Report(plain=True).color)
            with patch.dict(app.os.environ, {'NO_COLOR': '1'}):
                self.assertFalse(app.Report().color)
            with patch.dict(app.os.environ, {'TERM': 'dumb'}):
                self.assertFalse(app.Report().color)
        with redirect_stdout(StringIO()):
            plain = app.Report()
        self.assertEqual(capture(plain.progress,'testing'), '')
        self.assertEqual(plain.paint('正常', 'good'), '正常')

    def test_cjk_alignment_and_narrow_terminal(self):
        out = app.Report(plain=True)
        self.assertEqual(app.cells('IPv6 出口'), 9)
        for width in (32, 40, 56, 64, 72):
            out.width = width
            out.key_width = 18 if width >= 60 else 12
            a = capture(out.row, '内存', 'X').split('X')[0]
            b = capture(out.row, 'Gemini', 'X').split('X')[0]
            self.assertEqual(app.cells(a), app.cells(b))
            data = capture(out.row,'端口',', '.join(str(i) for i in range(10000,10035)))
            self.assertIn('10034', data)
            stats = app.WebStats(50, 50, 0, [1234.5] * 50)
            data += capture(app.compare, out, stats, stats)
            for line in data.splitlines():
                self.assertLessEqual(app.cells(line), width)

    def test_http_meanings_and_no_fake_success(self):
        for code, expected in [('200','正常'), ('302','跳转'), ('403','需检查'), ('503','服务错误')]:
            self.assertEqual(app.site_status([code],1)[0],expected)
        for code, expected in [('curl:6','解析失败'),('curl:7','连接失败'),('curl:28','超时'),('curl:60','证书错误')]:
            self.assertEqual(app.site_status([code],0), (expected, 'bad'))


if __name__ == '__main__':
    unittest.main()
