"""Offline regression tests; all network responses are simulated."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch, Mock

import xdnode_check as app


def response(data, status=200):
    # Mirror curl --write-out, including the separator after an empty body.
    body = data if isinstance(data, str) else json.dumps(data)
    return 0, f'{body}\n{status}'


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
        for options in (['--details'], ['--count','1'], ['--show-ip'], ['--reputation'], ['--mail'], ['--zen'],
                        ['--cross-check'], ['--ipapi'], ['--maxmind'], ['--web','--count','11'], ['-4','-6']):
            with patch.object(app.sys, 'argv', ['check'] + options), redirect_stderr(StringIO()), \
                 patch.object(app.sys, 'platform', 'linux'), patch.object(app.shutil, 'which') as which, \
                 patch.object(app, 'curl') as curl, self.assertRaises(SystemExit) as ex:
                app.main()
            self.assertEqual(ex.exception.code, 2)
            which.assert_not_called()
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
            with patch.object(app, 'curl', return_value=response(data)) as curl:
                text = capture(app.lookup, 6, False, 'dummy')
            self.assertIn('跳过', text)
            self.assertEqual(curl.call_count, 1)

    def test_default_geo_masks_ip_and_does_not_contact_abuse(self):
        geo = {'ip':'2001:4860:4860::8888', 'asn':15169, 'isp':'\x1b[34mISP'}
        with patch.object(app,'curl',return_value=response(geo)) as curl:
            text = capture(app.lookup, 6, False, None)
        self.assertEqual(curl.call_count,1)
        self.assertNotIn(geo['ip'],text)
        self.assertNotIn('\x1b',text)
        self.assertIn('AS15169',text)

    def test_empty_http_error_keeps_status_and_curl_defaults(self):
        result = Mock(returncode=0, stdout='\n429')
        with patch.object(app.subprocess, 'run', return_value=result) as run:
            text = capture(app.lookup, 4, False, None)
        self.assertIn('HTTP 429 请求限流', text)
        flags = run.call_args.args[0]
        self.assertEqual(flags[:2], ('curl', '-q'))
        self.assertIn('=https', flags)
        self.assertIn('--noproxy', flags)
        self.assertIn('\n%{http_code}', flags)
        self.assertNotIn('--insecure', flags)
        self.assertNotIn('--location', flags)
        self.assertEqual(run.call_args.kwargs['env'], app.ENV)

    def test_key_is_not_in_argv_or_output(self):
        geo = {'ip':'8.8.8.8'}
        abuse = {'data':{'ipAddress':geo['ip'], 'abuseConfidenceScore':5, 'totalReports':3}}
        key = 'placeholder-key'
        with patch.object(app, 'run', side_effect=[response(geo),response(abuse)]) as run:
            text = capture(app.lookup, 4, False, key)
        self.assertIn('置信分 5/100', text)
        self.assertNotIn(geo['ip'],text)
        self.assertNotIn(key,text)
        self.assertNotIn(key,repr(run.call_args.args))
        self.assertEqual(run.call_args.kwargs['stdin'], 'Key: '+key+'\n')
        self.assertEqual(run.call_args.args[-1],app.ABUSE)

    def test_failed_report_is_unknown(self):
        with patch.object(app,'curl',side_effect=[response({'ip':'8.8.8.8'}),(22,'')]):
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

    def test_quality_dual_stack_no_credentials_or_smtp(self):
        def fake(family, url, *flags, stdin=None):
            self.assertIsNone(stdin)
            ip = '8.8.8.8' if family == 4 else '2001:4860:4860::8888'
            if url == app.GEO:
                return response({'ip': ip, 'country_code': 'JP'})
            if url == app.IPQUERY:
                return response({'ip': ip, 'risk': {'is_datacenter': True, 'is_proxy': False,
                                                       'risk_score': 0 if family == 4 else 15}})
            self.assertIn('--head', flags)
            return 0, '200 0.001 0.002 0.005 0.030'
        with patch.object(app, 'smtp_connect') as smtp, patch.object(app.getpass, 'getpass') as prompt:
            text, calls = self.run_cli('--quality', curl=fake)
        smtp.assert_not_called()
        prompt.assert_not_called()
        for family in (4, 6):
            urls = [call.args[1] for call in calls if call.args[0] == family]
            self.assertEqual(urls, [app.GEO, app.IPQUERY, *app.SITES.values(), *app.EXTRA_SITES.values()])
            self.assertEqual(text.count(f'IPv{family} / '), 6)
        self.assertIn('0/100（策略分', text)
        self.assertIn('15/100（策略分', text)
        self.assertIn('代理 否  VPN 未知', text)
        self.assertNotIn('8.8.8.8', text)
        self.assertNotIn('2001:4860', text)
        self.assertNotIn('解锁', text)
        self.assertIn('12/12', text)

    def test_cross_check_dual_stack_no_credentials(self):
        def fake(family, url, *flags, stdin=None):
            self.assertIsNone(stdin)
            ip = '8.8.8.8' if family == 4 else '2001:4860:4860::8888'
            if url == app.GEO:
                return response({'ip': ip, 'country_code': 'JP', 'timezone': 'Asia/Tokyo'})
            if url == app.IPQUERY:
                return response({'ip': ip, 'location': {'country_code': 'jp'},
                                 'risk': {'is_tor': False, 'risk_score': 15}})
            if url == app.IPWHOIS:
                return response({'ip': ip, 'country_code': 'JP' if family == 4 else 'CH', 'success': True,
                                 'city': 'Tokyo', 'timezone': {'id': 'Asia/Tokyo'},
                                 'connection': {'asn': 15169, 'org': 'Example'}})
            if url == app.TORCHECK:
                return response({'IP': ip, 'IsTor': family == 6})
            if family == 6 and url == app.SITES['Antigravity']:
                return 28, ''
            return 0, '200 0.001 0.002 0.005 0.030' if family == 4 else '403 0.01 0.02 0.03 0.1'

        with patch.object(app.getpass, 'getpass') as prompt:
            text, calls = self.run_cli('--quality', '--cross-check', '--details', curl=fake)
        prompt.assert_not_called()
        self.assertEqual(len(calls), 32)
        for family in (4, 6):
            self.assertEqual([c.args[1] for c in calls if c.args[0] == family],
                             [app.GEO, app.IPQUERY, app.IPWHOIS, app.TORCHECK, *app.SITES.values(), *app.EXTRA_SITES.values()])
        self.assertIn('AS15169  Example', text)
        self.assertIn('IP.SB 时区', text)
        self.assertIn('本次请求未识别为 Tor 出口', text)
        self.assertIn('Tor 标记有差异', text)
        self.assertNotIn('8.8.8.8', text)
        self.assertNotIn('2001:4860', text)
        summary = text.split('[ 双栈对比 / 出口与 AI ]')[1]
        self.assertRegex(summary, r'使用地: +JP · 3 个来源一致 +JP/CH 不一致')
        self.assertRegex(summary, r'Tor Project: +否 +是')
        self.assertRegex(summary, r'Gemini: +200 1/1 30.0 ms +403 1/1 100.0 ms')
        self.assertRegex(summary, r'AI Studio: +200 1/1 30.0 ms +403 1/1 100.0 ms')
        self.assertRegex(summary, r'Antigravity: +200 1/1 30.0 ms +超时 0/1')

    def test_countries_ignore_registration_and_invalid_fields(self):
        info = app.ExitInfo(records={app.GEO: {'country_code': 'JP-1'}, app.IPQUERY: {'location': None},
                                     app.MAXMIND: {'registered_country': {'iso_code': 'CH'}}})
        self.assertEqual(info.comparison()[0], '未知')
        info.records[app.GEO]['country_code'] = 'jp'
        self.assertEqual(info.comparison()[0], 'JP · 单一来源')
        info.records[app.MAXMIND]['country'] = {'iso_code': 'JP'}
        self.assertEqual(info.comparison()[0], 'JP · 2 个来源一致')
        info.records[app.IPAPI] = {'location': {'country_code': 'au'}}
        self.assertEqual(info.comparison(), ('JP/AU 不一致', 'warn'))

    def test_cross_check_mismatched_address_suppresses_secondary_lookups(self):
        calls = [response({'ip': '8.8.8.8'}), response({'ip': '8.8.8.8', 'risk': {'risk_score': 13}}),
                 response({'ip': '1.1.1.1', 'success': True, 'city': 'OtherCity'}),
                 response({'IP': '1.1.1.1', 'IsTor': True})] + [(7, '')] * 12
        with patch.object(app.sys.stdin, 'isatty', return_value=True), \
             patch.object(app.getpass, 'getpass', return_value='placeholder-key'):
            text, actual = self.run_cli('--quality', '--cross-check', '-4', '--reputation', '--zen', curl=calls)
        self.assertEqual(len(actual), 16)
        self.assertEqual(text.count('出口地址不一致'), 2)
        self.assertEqual(text.count('未查询（无可确认的出口地址）'), 2)
        self.assertNotIn('OtherCity', text)
        self.assertNotIn('本次请求识别为 Tor 出口', text)
        self.assertNotIn('1.1.1.1', text)

    def test_cross_check_requires_success_and_strict_boolean(self):
        for tor in ({}, {'IsTor': 'false'}, {'IsTor': 0}, {'IsTor': None}):
            calls = [(7, ''), (6, ''), response({'ip': '8.8.8.8'}),
                     response({'IP': '8.8.8.8', **tor})] + [(6, '')] * 12
            text, _ = self.run_cli('--quality', '--cross-check', '-4', curl=calls)
            self.assertIn('缺少有效的 Tor 标记', text)
            self.assertIn('缺少成功标记', text)
            self.assertNotIn('本次请求未识别', text)
            self.assertNotIn('已隐藏  /', text)

    def test_quality_retries_only_unauthenticated_timeouts(self):
        data = [(28, ''), response({'ip': '8.8.8.8'}), (124, ''), (28, ''),
                response('', 429), response('', 403), response('', 401), (28, '')] + [(28, '')] * 12
        with patch.object(app.sys.stdin, 'isatty', return_value=True), \
             patch.object(app.getpass, 'getpass', side_effect=['1234', 'maxmind-secret', 'ipapi-secret']):
            text, calls = self.run_cli('--quality', '--cross-check', '-4', '--ipapi', '--maxmind', curl=data)
        self.assertEqual([c.args[1] for c in calls[:8]], [app.GEO, app.GEO, app.IPQUERY, app.IPQUERY,
                         app.IPWHOIS, app.TORCHECK, app.MAXMIND, app.IPAPI])
        self.assertEqual(len(calls), 20)
        self.assertEqual(text.count('首次超时，补试 1 次'), 2)
        self.assertIn('HTTP 429 请求限流', text)
        self.assertIn('HTTP 403 访问被拒绝', text)
        self.assertIn('HTTP 401 认证失败', text)
        self.assertEqual(text.count('未知（请求超时）'), 2)
        self.assertIn('已隐藏  /  IP.SB', text)

    def test_lookup_errors_never_echo_remote_messages(self):
        marker = 'private-do-not-print'
        for result, reason in [((6, marker), '解析失败'), ((7, marker), '连接失败'),
                               ((60, marker), '证书校验失败'), ((63, marker), '响应过大'),
                               (response(marker, 500), 'HTTP 500'), (response(marker), '不是有效 JSON'),
                               (response({'success': False, 'message': marker}), '未返回有效数据'),
                               (response({'ip': '8.8.8.8', 'test': '中'*24000}), '响应过大'),
                               ((0, marker), '未取得 HTTP 状态')]:
            with self.subTest(reason=reason), patch.object(app, 'curl', return_value=result) as curl:
                text = capture(app.lookup, 4, False, None)
                self.assertIn(reason, text)
                self.assertNotIn(marker, text)
                self.assertEqual(curl.call_count, 1)

    def test_authenticated_errors_are_not_clean_reports(self):
        data = [response({'ip': '8.8.8.8'}), (6, ''), response('secret response', 429)] + \
               [(7, '')] * 12 + [response('secret response', 401)]
        with patch.object(app.sys.stdin, 'isatty', return_value=True), \
             patch.object(app.getpass, 'getpass', return_value='placeholder-key'):
            text, calls = self.run_cli('-4', '--quality', '--reputation', '--zen', curl=data)
        self.assertEqual(len(calls), 16)
        self.assertIn('HTTP 429 请求限流', text)
        self.assertIn('HTTP 401 认证失败', text)
        for value in ('未命中 ZEN', '0/100', 'secret response', 'placeholder-key', '8.8.8.8'):
            self.assertNotIn(value, text)

    def test_quality_summary_on_narrow_terminal_and_unavailable_ipv6(self):
        out = app.Report(plain=True)
        exits = {4: app.ExitInfo(records={app.GEO: {'country_code': 'JP'},
                                          app.IPQUERY: {'risk': {'risk_score': 20, 'is_vpn': True}}}),
                 6: app.ExitInfo()}
        stats = {4: app.WebStats(focus={'Gemini': '混合 10/10 1500.0 ms'}),
                 6: app.WebStats(focus={'Gemini': '连接失败 0/10'})}
        for width in (32, 36, 40, 56, 60, 64, 72):
            out.width = width
            out.key_width = 18 if width >= 60 else 12
            text = capture(app.compare_quality, out, exits, stats, True)
            for line in text.splitlines():
                self.assertLessEqual(app.cells(line), width, line)
            self.assertIn('连接失败', text)
            self.assertIn('未知', text)
            self.assertIn('1500.0', text)
            self.assertNotIn('0/100（策略分', text)
        exits[4].conflict = True
        text = capture(app.compare_quality, out, exits, stats)
        self.assertIn('出口不一致', text)
        self.assertNotIn('20/100', text)
        self.assertNotIn('Tor Project', text)

    def test_quality_one_family_offline_is_not_low_risk(self):
        def fake(family, url, *flags, stdin=None):
            if family == 6:
                return 7, ''
            if url == app.GEO:
                return 6, ''
            if url == app.IPQUERY:
                return response({'ip': '8.8.8.8', 'risk': {'risk_score': 0}})
            return 0, '200 0.01 0.02 0.03 0.04'

        text, calls = self.run_cli('--quality', '--show-ip', curl=fake)
        self.assertEqual(len(calls), 28)
        self.assertEqual(text.count('8.8.8.8'), 1)
        self.assertIn('IPv6 / 六、邮件与名单', text)
        summary = text.split('[ 双栈对比 / HTTPS ]')[1]
        self.assertRegex(summary, r'HTTP 响应: +12/12 +0/12')
        self.assertRegex(summary, r'IPQuery 分值: +0/100 +未知')
        self.assertRegex(summary, r'Gemini: +200 1/1 40.0 ms +连接失败 0/1')
        self.assertNotIn('Tor Project', summary)

    def test_quality_fallback_and_single_stack(self):
        def fake(family, url, *flags, stdin=None):
            if url == app.IPQUERY:
                return response({'ip':'8.8.8.8', 'isp':{'asn':'AS15169'}, 'risk':{'is_vpn':'false','risk_score':True}})
            return 28, ''
        text, calls = self.run_cli('--quality', '--count', '2', '-4', curl=fake)
        self.assertEqual(len(calls), 27)
        self.assertIn('首次超时，补试 1 次', text)
        self.assertEqual(sum(c.args[1] == app.GEO for c in calls), 2)
        self.assertIn('AS15169', text)
        self.assertIn('VPN 未知', text)
        self.assertNotIn('0/100', text)
        self.assertNotIn('IPv6', text)

    def test_quality_inconsistent_exits_skip_secondary_submissions(self):
        def fake(family, url, *flags, stdin=None):
            if url == app.GEO:
                return response({'ip':'8.8.8.8'})
            if url == app.IPQUERY:
                return response({'ip':'1.1.1.1','risk':{'risk_score':95}})
            return 28, ''
        with patch.object(app.sys.stdin, 'isatty', return_value=True), \
             patch.object(app.getpass, 'getpass', return_value='placeholder-key'):
            text, calls = self.run_cli('--quality', '-4', '--reputation', '--zen', curl=fake)
        self.assertIn('出口地址不一致', text)
        self.assertNotIn('95/100', text)
        self.assertEqual(len(calls), 14)
        self.assertEqual(text.count('未查询（无可确认的出口地址）'), 2)

    def test_quality_private_keys_and_sources(self):
        address = '2001:4860:4860::8888'
        data = {app.GEO: {'ip':address}, app.IPQUERY: {'ip':address, 'risk':None},
                app.MAXMIND: {'traits':{'ip_address':address}, 'country':{'iso_code':'JP'},
                              'registered_country':{'iso_code':'CH'}, 'city':{'names':{'en':'Tokyo'}}},
                app.IPAPI: {'ip':address, 'company':{'abuser_score':'0.0212 (High)'}, 'is_abuser':False},
                app.ABUSE: {'data':{'ipAddress':address,'totalReports':2,'abuseConfidenceScore':11}}}
        def fake(family, url, *flags, stdin=None):
            if url in data:
                return response(data[url])
            if url == app.ZEN + address:
                return 0, '{"status":200,"resp":[1010,1011]}\n200'
            return 6, ''
        keys = ['abuse-secret-key', '87654321', 'maxmind-secret', 'ipapi-secret-key', 'zen-secret-key']
        with patch.object(app.sys.stdin, 'isatty', return_value=True), \
             patch.object(app.getpass, 'getpass', side_effect=keys):
            text, calls = self.run_cli('--quality', '-6', '--ipapi', '--maxmind', '--reputation', '--zen', curl=fake)
        self.assertIn('使用地 JP / Tokyo  注册地 CH', text)
        self.assertIn('2.12% (High)', text)
        self.assertIn('置信分 11/100', text)
        self.assertIn('命中 PBL', text)
        self.assertIn('本身不是滥用证据', text)
        encoded = app.base64.b64encode(b'87654321:maxmind-secret').decode()
        expected = {app.ABUSE:'Key: abuse-secret-key\n', app.MAXMIND:'Authorization: Basic '+encoded+'\n',
                    app.IPAPI:'Authorization: Bearer ipapi-secret-key\n',
                    app.ZEN+address:'Authorization: Bearer zen-secret-key\n'}
        for call in calls:
            self.assertEqual(call.kwargs.get('stdin'), expected.get(call.args[1]))
            for secret in keys+[encoded]:
                self.assertNotIn(secret, repr(call.args)+text)
        self.assertNotIn(address, text)

    def test_invalid_secret_fails_before_network(self):
        with patch.object(app.sys.stdin, 'isatty', return_value=True), redirect_stderr(StringIO()), \
             patch.object(app.getpass, 'getpass', return_value='placeholder-key\nextra-header'), \
             patch.object(app, 'run') as run, self.assertRaises(SystemExit):
            self.run_cli('--quality', '--ipapi', curl=[])
        run.assert_not_called()

    def test_quality_no_real_ip_no_score(self):
        for value in ['::ffff:8.8.8.8', '127.0.0.1', 'localhost', '224.0.0.1', '8.8.8.8%eth0', 42]:
            with self.assertRaises(ValueError):
                app.public_address(value, 6 if ':' in str(value) else 4)
        text, calls = self.run_cli('--quality', '-6', curl=[(22,''), response('not JSON')] + [(28,'')]*12)
        self.assertIn('未知（无有效评分）', text)
        self.assertNotIn('0/100', text)
        self.assertIn('0/12', text)

    def test_spamhaus_only_verified_404_is_negative(self):
        address = app.public_address('8.8.8.8', 4)
        for body in ['not HTML\n404', '{"status":404,"error":"bad"}\n404', '{"status":404}\n429', '{"status":401}\n401',
                     '{"status":200,"resp":[999]}\n200', '{"status":200,"resp":[]}\n200']:
            with patch.object(app, 'curl', return_value=(0, body)):
                self.assertIn('未知', app.zen_lookup(address, 'header')[0])
        with patch.object(app, 'curl', return_value=(0, '{"status":404}\n404')):
            self.assertIn('未命中', app.zen_lookup(address, 'header')[0])

    def test_smtp_only_one_handshake_no_mail(self):
        with patch.object(app, 'run', return_value=(0, '127.0.0.1 STREAM mx\n8.8.8.8 STREAM mx')) as run, \
             patch.object(app.socket, 'socket') as sock:
            self.assertEqual(app.smtp_connect(4)[1], 'good')
        run.assert_called_once_with('getent', 'ahostsv4', app.SMTP_HOST, timeout=5)
        conn = sock.return_value.__enter__.return_value
        conn.connect.assert_called_once_with(('8.8.8.8',25))
        conn.send.assert_not_called()
        conn.sendall.assert_not_called()
        with patch.object(app, 'run', return_value=(0, '::ffff:8.8.8.8 STREAM mx')), \
             patch.object(app.socket, 'socket') as sock:
            self.assertIn('未知', app.smtp_connect(6)[0])
            sock.assert_not_called()

    def test_one_command_both_families_with_geo_failure(self):
        def fake(family, url, *flags, stdin=None):
            if url == app.GEO:
                return response({'ip':'8.8.8.8'}) if family == 4 else (6, '')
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
                return response({'ip': '8.8.8.8' if family == 4 else '2001:4860:4860::8888'})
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
