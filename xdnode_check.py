#!/usr/bin/env python3
"""XDNode Check: local Linux inventory and opt-in checks of this VPS's exits."""
import argparse
import base64
from dataclasses import dataclass, field
import datetime as dt
import getpass
import glob
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import statistics
import subprocess
import sys
import time
import unicodedata
import warnings

VERSION = '1.2.1'
# Deliberately no arbitrary URL, port or shell command parameters.
SITES = {
    'Google': 'https://www.google.com/generate_204',
    'Gemini': 'https://gemini.google.com/',
    'AI Studio': 'https://aistudio.google.com/',
    'Antigravity': 'https://antigravity.google/',
    'GitHub': 'https://github.com/',
}
EXTRA_SITES = {
    'ChatGPT': 'https://chatgpt.com/',
    'YouTube': 'https://www.youtube.com/',
    'Netflix': 'https://www.netflix.com/',
    'Disney+': 'https://www.disneyplus.com/',
    'Prime Video': 'https://www.primevideo.com/',
    'TikTok': 'https://www.tiktok.com/',
    'Reddit': 'https://www.reddit.com/',
}
GEO = 'https://api.ip.sb/geoip'
IPQUERY = 'https://api.ipquery.io/?format=json'
IPWHOIS = 'https://ipwho.is/'
TORCHECK = 'https://check.torproject.org/api/ip'
MAXMIND = 'https://geolite.info/geoip/v2.1/city/me'
IPAPI = 'https://api.ipapi.is/'
ZEN = 'https://apibl.spamhaus.net/lookup/v1/zen/'
SMTP_HOST = 'aspmx.l.google.com'
ABUSE = 'https://api.abuseipdb.com/api/v2/check'
FOCUS_SITES = ('Gemini', 'AI Studio', 'Antigravity')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/nonexistent'}


def run(*args, stdin=None, timeout=10):
    """Return (exit status, stdout); never print raw stderr or inherit proxy/key env."""
    try:
        result = subprocess.run(args, input=stdin or '', capture_output=True, timeout=timeout,
                                encoding='utf-8', errors='replace', env=ENV, check=False)
        return result.returncode, result.stdout.rstrip()
    except subprocess.TimeoutExpired:
        return 124, ''
    except OSError:
        return 127, ''


def read(path):
    try:
        return Path(path).read_text(encoding='utf-8', errors='replace').strip()
    except OSError:
        return ''


def label(value):
    # Disallow control sequences, IP literals and arbitrary long provider strings.
    if not isinstance(value, str) or not value:
        return '未知'
    value = ''.join(c for c in value[:128] if c.isprintable())
    value = re.sub(r'\d+(?:\.\d+){3}|[\da-fA-F]*:[\da-fA-F:]+', '***', value)
    return value[:64] or '未知'


def cells(text):
    """Terminal columns for plain Chinese/ASCII text; apply ANSI only after layout."""
    return sum(2 if unicodedata.east_asian_width(c) in 'WF' else 1
               for c in text if not unicodedata.combining(c))


def padded(text, width):
    return text + ' ' * max(0, width - cells(text))


def wrapped(text, width):
    while cells(text) > width:
        used = 0
        for i, char in enumerate(text):
            used += cells(char)
            if used > width:
                break
        space = text.rfind(' ', 0, i + 1)
        cut = space if space > 0 and space >= i // 2 else i
        yield text[:cut].rstrip()
        text = text[cut:].lstrip()
    if text:
        yield text


class Report:
    """A compact terminal report. Redirected output never receives control codes."""
    colors = {'title': '1;36', 'line': '36', 'good': '32', 'warn': '33', 'bad': '31', 'hint': '2'}

    def __init__(self, plain=False):
        tty = sys.stdout.isatty()
        self.color = tty and not plain and 'NO_COLOR' not in os.environ and os.getenv('TERM') != 'dumb'
        columns = shutil.get_terminal_size().columns if tty else 80
        self.width = max(32, min(columns - 1, 72))
        self.key_width = 18 if self.width >= 60 else 12

    def paint(self, text, tone):
        if self.color and tone and text:
            return f'\033[{self.colors[tone]}m{text}\033[0m'
        return text

    def section(self, title):
        title = f'[ {title} ]'
        space = max(0, self.width - cells(title))
        print('\n' + self.paint('=' * (space // 2), 'line') + self.paint(title, 'title') +
              self.paint('=' * (space - space // 2), 'line'), flush=True)

    def row(self, name, value, tone=''):
        prefix = ' ' + padded(name + ':', self.key_width) + ' '
        if cells(prefix) > self.width - 16:
            print(' ' + name + ':')
            prefix = '   '
        for part in wrapped(value, self.width - cells(prefix)):
            print(prefix + self.paint(part, tone), flush=True)
            prefix = ' ' * cells(prefix)

    def note(self, text):
        for line in wrapped(text, self.width - 2):
            print('  ' + self.paint(line, 'hint'))

    def progress(self, message):
        # Only repaint our transient status line, never clear the terminal history.
        if self.color:
            print('\r\033[2K' + self.paint(message, 'line'), end='', flush=True)


def system_info(out):
    out.section('系统资源')
    name = next((s.partition('=')[2].strip('"') for s in read('/etc/os-release').splitlines()
                 if s.startswith('PRETTY_NAME=')), 'Linux')
    out.row('操作系统', label(name))
    out.row('CPU', f'{os.uname().machine}  /  {os.cpu_count() or "?"} 线程')
    mem = {k: int(v) // 1024 for k, v in re.findall(r'^(\w+):\s*(\d+) kB', read('/proc/meminfo'), re.M)}
    out.row('可用内存', f'{mem.get("MemAvailable", "?")} / {mem.get("MemTotal", "?")} MiB')
    out.row('空闲 Swap', f'{mem.get("SwapFree", "?")} / {mem.get("SwapTotal", "?")} MiB')
    disk = shutil.disk_usage('/')
    out.row('根分区可用', f'{disk.free/2**30:.2f} / {disk.total/2**30:.2f} GiB')


def local_network(families, out=None):
    out = out or Report()
    out.section('网卡与累计流量')
    for family in families:
        rc, data = run('ip', f'-{family}', 'route', 'show', 'default')
        devs = set(re.findall(r'\bdev\s+(\S+)', data))
        status = '查询失败或缺少 ip' if rc else ', '.join(map(label, sorted(devs))) or '主表未见默认路由'
        out.row(f'IPv{family} 默认网卡', status, 'warn' if rc or not devs else '')
    for line in read('/proc/net/dev').splitlines()[2:]:
        dev, _, rest = line.rpartition(':')
        fields = rest.split()
        if dev.strip() == 'lo' or len(fields) < 9 or not (fields[0].isdigit() and fields[8].isdigit()):
            continue
        out.row(label(dev.strip()), f'收 {int(fields[0])/2**20:,.2f} MiB   发 {int(fields[8])/2**20:,.2f} MiB')
    out.note('按接口累计，重启可能清零；不是月账单，勿叠加隧道流量。')


def listeners(data):
    ports = {}
    for line in data.splitlines():
        row = line.split()
        if len(row) < 5 or row[0] not in ('tcp', 'udp'):
            continue
        addr, _, port = row[4].rpartition(':')
        if not port.isdecimal():
            continue
        addr = addr.strip('[]').split('%')[0]
        try:
            ip = ipaddress.ip_address(addr)
            ip = getattr(ip, 'ipv4_mapped', None) or ip
            scope = '回环' if ip.is_loopback else '全部接口' if ip.is_unspecified else '指定非回环地址'
        except ValueError:
            scope = '全部接口' if addr == '*' else '未知范围'
        ports.setdefault((row[0].upper(), scope), set()).add(int(port))
    return ports


def ssh_summary(out=None):
    out = out or Report()
    # Read only the main config and ordinary Debian snippets, never keys or arbitrary Includes.
    files = ['/etc/ssh/sshd_config'] + sorted(glob.glob('/etc/ssh/sshd_config.d/*.conf'))
    titles = {'port': 'SSH 端口', 'permitrootlogin': 'SSH root 登录', 'passwordauthentication': 'SSH 密码认证',
              'pubkeyauthentication': 'SSH 公钥认证', 'kbdinteractiveauthentication': 'SSH 交互认证',
              'permitemptypasswords': 'SSH 空密码'}
    found = {}
    for path in files:
        if Path(path).is_symlink() or not Path(path).is_file():
            continue
        for line in read(path).splitlines():
            parts = re.split(r'[\s=]+', line.split('#', 1)[0].strip())
            key = parts[0].lower()
            if key in titles and len(parts) == 2 and re.fullmatch(r'[a-zA-Z0-9-]+', parts[1]):
                found.setdefault(key, set()).add(parts[1])
    if not found:
        out.row('SSH 配置', '无可读的显式配置项', 'warn')
    for key, title in titles.items():
        if key in found:
            out.row(title, ', '.join(sorted(found[key])))
    out.note('SSH 仅展示配置片段，未解析 Include、Match 和默认值。')


def security(out):
    out.section('本机监听与配置')
    rc, data = run('ss', '-H', '-lntu')
    ports = listeners(data)
    if rc or not ports:
        out.row('监听端口', '查询失败或缺少 ss' if rc else '未识别到 TCP/UDP 监听项', 'warn')
    for (proto, scope), values in sorted(ports.items()):
        shown = ', '.join(map(str, sorted(values)[:35]))
        out.row(f'{proto} {scope}', shown + (f' … 共 {len(values)} 个' if len(values) > 35 else ''))
    rc, data = run('nft', '-n', 'list', 'ruleset')
    if rc:
        out.row('nftables', '未知（缺权限或未安装），未尝试提权', 'warn')
    else:
        policies = re.findall(r'\bhook input\b[^{}]*?\bpolicy (accept|drop)\b', data)
        out.row('入站链默认策略', ', '.join(policies) or '未识别')
    out.note('监听和默认策略不能证明端口已向公网开放。')
    ssh_summary(out)
    indexes = [p for p in Path('/var/lib/apt/lists').glob('*_Packages*') if p.is_file()]
    if not indexes:
        out.row('APT', '无本地索引，未联网刷新', 'warn')
        return
    try:
        age = max(0, int((time.time() - max(p.stat().st_mtime for p in indexes)) / 86400))
    except OSError:
        age = '?'
    rc, data = run('apt', '-o', 'Dir::Cache::pkgcache=', '-o', 'Dir::Cache::srcpkgcache=',
                   'list', '--upgradable', timeout=20)
    count = sum('[upgradable from:' in s for s in data.splitlines())
    out.row('APT 可升级包', f'{count if not rc else "未知"}（本地索引约 {age} 天前，未刷新）', 'warn' if rc else '')


def curl(family, url, *flags, stdin=None):
    # -q must be first: ignore .curlrc. No redirection following or certificate bypass.
    return run('curl', '-q', '--silent', '--proto', '=https', '--noproxy', '*', f'-{family}',
               '--connect-timeout', '4', '--max-time', '8', '--user-agent', 'XDNodeCheck/' + VERSION,
               *flags, url, stdin=stdin)


def probe(family, url):
    fmt = '%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_total}'
    rc, text = curl(family, url, '--head', '--output', os.devnull, '--write-out', fmt)
    if rc:
        return ('执行超时' if rc == 124 else f'curl:{rc}'), None
    try:
        code, *timings = text.split()
        dns, connected, tls, total = [float(x) * 1000 for x in timings]
        if not re.fullmatch(r'[1-5]\d\d', code) or not all(math.isfinite(t) and t >= 0 for t in (dns, connected, tls, total)):
            raise ValueError
    except ValueError:
        return '无有效响应', None
    return code, (dns, max(0, connected-dns), max(0, tls-connected), total)


@dataclass
class WebStats:
    attempts: int = 0
    accepted: int = 0
    timeouts: int = 0
    times: list = field(default_factory=list)
    focus: dict = field(default_factory=dict)

    def add(self, code, values):
        self.attempts += 1
        self.timeouts += int(code in ('curl:28', '执行超时'))
        if values is not None:
            self.times.append(values[-1])
            self.accepted += int(code[0] in '23')

    def summary(self):
        return [f'{len(self.times)}/{self.attempts}', f'{self.accepted}/{self.attempts}', str(self.timeouts),
                f'{statistics.median(self.times):.1f} ms' if self.times else '--',
                f'{max(self.times):.1f} ms' if self.times else '--']


def site_status(codes, n):
    if not n:
        reasons = {'curl:6': '解析失败', 'curl:7': '连接失败', 'curl:28': '超时', '执行超时': '超时',
                   'curl:60': '证书错误'}
        return (reasons.get(codes[0], '无响应') if len(set(codes)) == 1 else '无响应'), 'bad'
    if n < len(codes):
        return '部分响应', 'warn'
    if all(c.startswith('2') for c in codes):
        return '正常', 'good'
    if all(c.startswith('3') for c in codes):
        return '跳转', 'line'
    if all(c.startswith('5') for c in codes):
        return '服务错误', 'bad'
    return ('需检查' if len(set(codes)) == 1 else '响应不一'), 'warn'


def https_summary(family, count, out=None, details=False, quality=False):
    out = out or Report()
    sites = {**SITES, **EXTRA_SITES} if quality else SITES
    if quality:
        out.section(f'IPv{family} / 五、流媒体与 AI')
        out.note('仅测 HTTPS 响应，不验证地区版权、登录或账号资格。')
    else:
        out.section(f'IPv{family} / HTTPS')
    if out.width >= 64:
        out.row('站点', '结果      状态码       响应    中位耗时', 'hint')
    else:
        out.note('结果 / 状态码 / 响应 / 中位耗时')
    stats = WebStats()
    for site, url in sites.items():
        samples, codes = [], []
        for i in range(count):
            if i:
                time.sleep(0.5)
            out.progress(f' IPv{family}  {site}  {i+1}/{count} ...')
            code, values = probe(family, url)
            codes.append(code)
            stats.add(code, values)
            if values is not None:
                samples.append(values)
        out.progress('')
        status, tone = site_status(codes, len(samples))
        if quality and status == '正常':
            status = '已响应'
        mixed = len(set(codes)) > 1
        code = '多种' if mixed else ('HTTP ' + codes[0] if samples else codes[0])
        times = [s[-1] for s in samples]
        elapsed = f'{statistics.median(times):.1f} ms' if times else '--'
        ratio = f'{len(samples)}/{count}'
        if quality and site in FOCUS_SITES:
            result = codes[0] if not mixed else '混合'
            stats.focus[site] = f'{result} {ratio} {elapsed}' if times else f'{status} {ratio}'
        if out.width >= 64:
            line = f'{padded(status, 8)}  {padded(code, 10)}  {ratio:>5}  {elapsed:>10}'
        else:
            short_code = code.removeprefix('HTTP ')
            line = f'{status} {short_code} {ratio} {elapsed.replace(" ", "")}'
        out.row(site, line, tone)
        if details or mixed:
            out.row('逐次结果', '  '.join(codes), 'hint')
        if details and samples:
            stages = [statistics.median(col) for col in zip(*samples)]
            out.row('分段 (ms)', f'DNS {stages[0]:.1f}  TCP {stages[1]:.1f}  TLS {stages[2]:.1f}  最慢 {max(times):.1f}', 'hint')
    n, total = len(stats.times), stats.attempts
    rate = f' ({n/total:.0%})' if out.width >= 48 else ''
    out.row('HTTP 响应', f'{n}/{total}{rate}  2xx/3xx {stats.accepted}/{total}')
    return stats


def compare(out, ipv4, ipv6):
    out.section('双栈对比 / HTTPS')
    # Keep the summary on one screen, even in a narrow phone terminal.
    if out.width < 36:
        for family, result in ((4, ipv4), (6, ipv6)):
            n, ok, timeouts, median, slowest = result.summary()
            out.row(f'IPv{family}', f'响应 {n}  2xx/3xx {ok}  超时 {timeouts}  中位 {median}  最慢 {slowest}')
        return
    col = (out.width - out.key_width - 2) // 2
    titles = ['HTTP 响应', '2xx/3xx', '超时次数', '耗时中位数', '最慢响应']
    print(' ' * (out.key_width + 2) + out.paint(padded('IPv4', col) + 'IPv6', 'title'))
    for title, left, right in zip(titles, ipv4.summary(), ipv6.summary()):
        out.row(title, padded(left, col) + right)


class LookupFailed(ValueError):
    """Only short, local diagnostics may be printed, never remote payloads."""


class LookupTimeout(LookupFailed):
    pass


def api(family, url, *args, stdin=None, statuses=('200',)):
    rc, text = curl(family, url, '--max-filesize', '65536', '--header', 'Accept: application/json',
                    '--write-out', '\n%{http_code}', *args, stdin=stdin)
    if rc in (28, 124):
        raise LookupTimeout('请求超时')
    if rc:
        reason = {6: '解析失败', 7: '连接失败', 60: '证书校验失败', 63: '响应过大'}
        raise LookupFailed(f'{reason.get(rc, "请求失败")} curl:{rc}')
    body, sep, status = text.rpartition('\n')
    if not sep or not re.fullmatch(r'[1-5][0-9]{2}', status):
        raise LookupFailed('未取得 HTTP 状态')
    if status not in statuses:
        hint = {'401': '认证失败', '403': '访问被拒绝', '429': '请求限流'}.get(status, '响应异常')
        raise LookupFailed(f'HTTP {status} {hint}')
    if len(body.encode('utf-8')) > 65536:
        raise LookupFailed('响应过大')
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        raise LookupFailed('不是有效 JSON') from None
    if (not isinstance(data, dict) or data.get('error') or data.get('error_code')
            or data.get('success') is False):
        raise LookupFailed('接口未返回有效数据')
    return status, data


def public_address(value, family):
    if not isinstance(value, str) or '%' in value:
        raise ValueError
    address = ipaddress.ip_address(value)
    if (address.version != family or not address.is_global or address.is_multicast
            or address.is_reserved or getattr(address, 'ipv4_mapped', None) is not None):
        raise ValueError
    return address


def obj(value):
    return value if isinstance(value, dict) else {}


def read_exit(family, url, header=None):
    # Ask for the caller only. Keys go to their own endpoint via curl's stdin.
    flags = ('--header', '@-') if header else ()
    _, data = api(family, url, *flags, stdin=header)
    if url == MAXMIND:
        raw = obj(data.get('traits')).get('ip_address')
    elif url == TORCHECK:
        raw = data.get('IP')
        if type(data.get('IsTor')) is not bool:
            raise LookupFailed('缺少有效的 Tor 标记')
    else:
        raw = data.get('ip')
    if url == IPWHOIS and data.get('success') is not True:
        raise LookupFailed('缺少成功标记')
    try:
        return public_address(raw, family), data
    except ValueError:
        raise LookupFailed(f'未取得有效的公网 IPv{family} 地址') from None


def show_geo(out, data, quality=False):
    asn = str(data.get('asn', ''))
    asn = 'AS' + asn if re.fullmatch(r'[0-9]{1,10}', asn) else '未知'
    places = [label(data.get(k)) for k in ('country_code', 'region', 'city') if data.get(k)]
    out.row('IP.SB 归属地' if quality else '归属地', ' / '.join(dict.fromkeys(places)) or '未知')
    if quality and data.get('timezone'):
        out.row('IP.SB 时区', label(data['timezone']))
    out.row('自治系统', f'{asn}  {label(data.get("asn_organization"))}')
    out.row('运营商', label(data.get('isp')))


def abuse_lookup(address, key):
    try:
        _, data = api(address.version, ABUSE, '--get', '--data-urlencode', f'ipAddress={address}',
                      '--data', 'maxAgeInDays=90', '--header', '@-', stdin=f'Key: {key}\n')
        info = data['data']
        score, reports = info['abuseConfidenceScore'], info['totalReports']
        if (public_address(info['ipAddress'], address.version) != address or type(score) is not int
                or not 0 <= score <= 100 or type(reports) is not int or reports < 0):
            raise ValueError
        return info, ''
    except LookupFailed as error:
        return {}, str(error)
    except (KeyError, TypeError, ValueError, RecursionError):
        return {}, '数据不完整或地址不匹配'


def show_abuse(out, info, error):
    if info:
        out.row('AbuseIPDB', f'90 天举报 {info["totalReports"]} 条  /  置信分 {info["abuseConfidenceScore"]}/100')
        out.note('举报记录不是账号风险评分。')
    else:
        out.row('AbuseIPDB', f'查询失败（{error}），不代表零举报', 'warn')


def lookup(family, reveal, key, out=None):
    out = out or Report()
    out.section(f'IPv{family} / 出口信息')
    try:
        address, data = read_exit(family, GEO)
    except LookupFailed as error:
        out.row('IP.SB', f'{error}，跳过归属与信誉查询', 'warn')
        return
    out.row('出口 IP (IP.SB)', str(address) if reveal else '已隐藏', 'line')
    show_geo(out, data)
    if key is not None:
        show_abuse(out, *abuse_lookup(address, key))


def flag(value):
    # False is a negative match. Missing values, 0, "false", etc. are not.
    return '是' if value is True else '否' if value is False else '未知'


def show_maxmind(out, data, details):
    country = label(obj(data.get('country')).get('iso_code'))
    registered = label(obj(data.get('registered_country')).get('iso_code'))
    names = obj(obj(data.get('city')).get('names'))
    city = label(names.get('zh-CN') or names.get('en'))
    loc = obj(data.get('location'))
    out.row('MaxMind GeoLite', f'使用地 {country} / {city}  注册地 {registered}')
    out.row('时区 (MaxMind)', label(loc.get('time_zone')))
    lat, lon = loc.get('latitude'), loc.get('longitude')
    radius = loc.get('accuracy_radius')
    if (details and type(lat) in (float, int) and type(lon) in (float, int)
            and -90 <= lat <= 90 and -180 <= lon <= 180 and type(radius) is int and 0 < radius <= 65535):
        out.row('估算区域中心', f'{lat:.3f}, {lon:.3f}  半径约 {radius} km')
        out.note('这是数据库的估算区域，不是实际机柜位置。')


@dataclass
class ExitInfo:
    address: object = None
    records: dict = field(default_factory=dict)
    conflict: bool = False

    @property
    def verified(self):
        return None if self.conflict else self.address

    @property
    def risk(self):
        return obj(self.records.get(IPQUERY, {}).get('risk'))

    @property
    def score(self):
        value = self.risk.get('risk_score')
        return f'{value}/100' if type(value) is int and 0 <= value <= 100 else '未知'

    def countries(self):
        # Compare usage countries only. Never mix in the registration country.
        fields = [self.records.get(GEO, {}).get('country_code'),
                  obj(self.records.get(IPQUERY, {}).get('location')).get('country_code'),
                  self.records.get(IPWHOIS, {}).get('country_code'),
                  obj(self.records.get(MAXMIND, {}).get('country')).get('iso_code'),
                  obj(self.records.get(IPAPI, {}).get('location')).get('country_code')]
        return [v.upper() for v in fields if isinstance(v, str) and re.fullmatch('[A-Za-z]{2}', v)]

    def comparison(self):
        if self.conflict:
            return '出口不一致', 'warn'
        codes = self.countries()
        if not codes:
            return '未知', 'warn'
        if len(set(codes)) > 1:
            return '/'.join(dict.fromkeys(codes)) + ' 不一致', 'warn'
        return (f'{codes[0]} · {len(codes)} 个来源一致', 'line') if len(codes) > 1 else (f'{codes[0]} · 单一来源', '')


def collect_exit(family, reveal, headers, cross_check, out):
    sources = [('IP.SB', GEO), ('IPQuery', IPQUERY)]
    if cross_check:
        sources += [('IPWHOIS', IPWHOIS), ('Tor Project', TORCHECK)]
    if MAXMIND in headers:
        sources.append(('MaxMind', MAXMIND))
    if IPAPI in headers:
        sources.append(('ipapi.is', IPAPI))
    info = ExitInfo()
    for name, url in sources:
        out.progress(f' IPv{family}  {name} ...')
        try:
            try:
                current, data = read_exit(family, url, headers.get(url))
            except LookupTimeout:
                if url in headers:
                    raise
                out.progress('')
                out.row(name, '首次超时，补试 1 次', 'warn')
                time.sleep(0.5)
                current, data = read_exit(family, url)
        except LookupFailed as error:
            out.progress('')
            out.row(name, f'未知（{error}）', 'warn')
            continue
        out.progress('')
        if info.address is None:
            info.address = current
            out.row('出口 IP', f'{current if reveal else "已隐藏"}  /  {name}', 'line')
        elif info.address != current:
            out.row(name, '出口地址不一致，不合并该来源', 'warn')
            info.conflict = True
            continue
        info.records[url] = data
    if info.conflict:
        out.note('各来源返回的地址不同，跳过按地址查询的信誉及名单检查。')
    elif info.address is None:
        out.row('出口 IP', '未知（仍继续测试站点）', 'warn')
    return info


def quality_info(family, reveal, key, headers, details, out, cross_check=False):
    out.section(f'IPv{family} / 一、基础信息')
    info = collect_exit(family, reveal, headers, cross_check, out)
    records, address = info.records, info.verified
    if GEO in records:
        show_geo(out, records[GEO], quality=True)
    if IPQUERY in records:
        loc = obj(records[IPQUERY].get('location'))
        out.row('IPQuery', ' / '.join(label(loc.get(k)) for k in ('country_code', 'city', 'timezone')))
        isp = obj(records[IPQUERY].get('isp'))
        if GEO not in records or details:
            out.row('IPQuery 网络', f'{label(isp.get("asn"))}  {label(isp.get("org"))}')
    if IPWHOIS in records:
        who = records[IPWHOIS]
        country, city = label(who.get('country_code')), label(who.get('city'))
        out.row('IPWHOIS', f'{country} / {city} / {label(obj(who.get("timezone")).get("id"))}')
        if details or not (GEO in records or IPQUERY in records):
            network = obj(who.get('connection'))
            asn = network.get('asn')
            prefix = f'AS{asn}' if type(asn) is int and 0 < asn < 2**32 else '未知'
            out.row('IPWHOIS 网络', f'{prefix}  {label(network.get("org"))}')
    if MAXMIND in records:
        show_maxmind(out, records[MAXMIND], details)
    elif MAXMIND not in headers:
        out.row('GeoLite 直查', '未查询（可选 --maxmind）', 'hint')

    out.row('使用地对照', *info.comparison())
    if GEO in records and MAXMIND in records:
        out.note('IP.SB 与 GeoLite 的地理数据可能同源，不能当作独立证据。')
    risk = info.risk
    ipapi = records.get(IPAPI, {})
    company = obj(ipapi.get('company'))
    abuse, error = abuse_lookup(address, key) if key and address is not None else ({}, '')
    out.section(f'IPv{family} / 二、IP 类型属性')
    out.row('IPQuery', f'机房 {flag(risk.get("is_datacenter"))}  移动网络 {flag(risk.get("is_mobile"))}')
    if ipapi:
        out.row('ipapi.is', f'机房 {flag(ipapi.get("is_datacenter"))}  公司类型 {label(company.get("type"))}')
        out.row('ipapi.is 归属', f'使用地 {label(obj(ipapi.get("location")).get("country_code"))}  '
                f'ASN 类型 {label(obj(ipapi.get("asn")).get("type"))}')
    if abuse:
        out.row('AbuseIPDB 用途', label(abuse.get('usageType')))
    out.note('机房未命中不代表住宅 IP。')

    out.section(f'IPv{family} / 三、风险评分')
    if info.score != '未知':
        out.row('IPQuery', f'{info.score}（策略分，非概率）', 'line')
    else:
        out.row('IPQuery', '未知（无有效评分）', 'warn')
    if ipapi:
        ratio = company.get('abuser_score')
        match = re.fullmatch(r'(0(?:\.[0-9]{1,10})?|1(?:\.0+)?) \((Very Low|Low|Elevated|High|Very High)\)',
                             ratio) if isinstance(ratio, str) else None
        out.row('ipapi.is 网段', f'{float(match[1]):.2%} ({match[2]})' if match else '未知')
        out.note('公司网段的滥用地址占比，不是单个 IP 的风险概率。')
    if not key:
        out.row('AbuseIPDB', '未查询（可选 --reputation）', 'hint')
    elif address is None:
        out.row('AbuseIPDB', '未查询（无可确认的出口地址）', 'warn')
    else:
        show_abuse(out, abuse, error)

    out.section(f'IPv{family} / 四、风险因子')
    for name, values in [('IPQuery', risk), ('ipapi.is', ipapi)]:
        if name == 'ipapi.is' and IPAPI not in headers:
            out.row(name, '未查询（可选 --ipapi）', 'hint')
            continue
        indicators = [('代理', 'is_proxy'), ('VPN', 'is_vpn'), ('Tor', 'is_tor')]
        out.row(name, '  '.join(f'{title} {flag(values.get(k))}' for title, k in indicators))
    if TORCHECK in records:
        tor = records[TORCHECK]['IsTor']
        out.row('Tor Project', '本次请求识别为 Tor 出口' if tor else '本次请求未识别为 Tor 出口', 'warn' if tor else '')
        if type(risk.get('is_tor')) is bool and tor != risk['is_tor']:
            out.note('Tor 标记有差异：IPQuery 的地址分类与本次请求判断不同。')
    if ipapi:
        crawler = ipapi.get('is_crawler')
        bot = '是' if isinstance(crawler, str) and crawler.strip() else flag(crawler)
        out.row('ipapi.is 补充', f'滥用 {flag(ipapi.get("is_abuser"))}  爬虫 {bot}')
    if abuse:
        out.row('AbuseIPDB', f'Tor {flag(abuse.get("isTor"))}')
    out.note('“否”只表示该库未命中。各来源独立展示，不合成总分。')
    return info


def compare_quality(out, exits, results, cross_check=False):
    out.section('双栈对比 / 出口与 AI')
    rows = {'使用地': [], '机房': [], '代理 / VPN': [], 'Tor (IPQuery)': []}
    if cross_check:
        rows['Tor Project'] = []
    rows['IPQuery 分值'] = []
    for family in (4, 6):
        info = exits[family]
        risk = info.risk if not info.conflict else {}
        rows['使用地'].append(info.comparison()[0])
        rows['机房'].append(flag(risk.get('is_datacenter')))
        rows['代理 / VPN'].append(f'{flag(risk.get("is_proxy"))} / {flag(risk.get("is_vpn"))}')
        rows['Tor (IPQuery)'].append(flag(risk.get('is_tor')))
        if cross_check:
            tor = info.records.get(TORCHECK, {}).get('IsTor')
            rows['Tor Project'].append('未知' if info.conflict else flag(tor))
        rows['IPQuery 分值'].append('未知' if info.conflict else info.score)
        for name in FOCUS_SITES:
            rows.setdefault(name, []).append(results[family].focus.get(name, '未测'))
    col = (out.width - out.key_width - 2) // 2
    if out.width >= 60:
        print(' ' * (out.key_width + 2) + out.paint(padded('IPv4', col) + 'IPv6', 'title'))
    for name, (v4, v6) in rows.items():
        if out.width < 60 or max(cells(v4), cells(v6)) >= col:
            out.row(name, f'v4: {v4}  |  v6: {v6}')
        else:
            out.row(name, padded(v4, col) + v6)
    out.note('机房、代理、VPN 与分值取自 IPQuery。未知不等于否。')
    out.note('AI 站点：状态码、响应次数/请求次数、耗时中位数。')


def smtp_connect(family):
    # Limit both name resolution and the one TCP handshake. No SMTP commands.
    rc, text = run('getent', f'ahostsv{family}', SMTP_HOST, timeout=5)
    if not rc:
        for row in text.splitlines():
            parts = row.split()
            if len(parts) < 2 or parts[1] != 'STREAM':
                continue
            try:
                target = public_address(parts[0], family)
            except ValueError:
                continue
            try:
                af = socket.AF_INET6 if family == 6 else socket.AF_INET
                with socket.socket(af, socket.SOCK_STREAM) as sock:
                    sock.settimeout(4)
                    sock.connect((str(target), 25))
                return '握手成功', 'good'
            except socket.timeout:
                return '握手超时', 'warn'
            except OSError:
                return '未建立 TCP 连接', 'warn'
    return '未知（解析失败、缺少 getent 或无对应公网地址）', 'warn'


def zen_lookup(address, header):
    # Use the subscriber's HTTPS API, not public DNS mirrors or an untrusted relay.
    codes = {1002: 'SBL', 1003: 'CSS', 1004: 'XBL', 1009: 'DROP',
             1010: 'PBL', 1011: 'PBL', 1030: 'BCL'}
    try:
        status, data = api(address.version, ZEN + str(address), '--header', '@-',
                           stdin=header, statuses=('200', '404'))
    except LookupFailed as error:
        return f'未知（{error}）', 'warn'
    if status == '404' and data == {'status': 404}:
        return '未命中 ZEN（仅此列表）', 'line'
    hits = data.get('resp')
    if (status == '200' and data.get('status') == 200 and isinstance(hits, list)
            and hits and all(type(x) is int and x in codes for x in hits)):
        return '命中 ' + ' / '.join(sorted({codes[x] for x in hits})), 'warn'
    return '未知（请检查 HTTPS 查询权限、额度或响应）', 'warn'


def mail_summary(family, address, mail, zen_header, out):
    out.section(f'IPv{family} / 六、邮件与名单')
    if mail:
        out.row('Google MX :25', *smtp_connect(family))
        out.note('仅测试单一目标，不发邮件。失败不等于服务商封禁 25 端口。')
    else:
        out.row('TCP/25 出站', '未检测（可选 --mail）', 'hint')
    if not zen_header:
        out.row('Spamhaus ZEN', '未查询（--zen 需 HTTPS 查询权限）', 'hint')
    elif address is None:
        out.row('Spamhaus ZEN', '未查询（无可确认的出口地址）', 'warn')
    else:
        result, tone = zen_lookup(address, zen_header)
        out.row('Spamhaus ZEN', result, tone)
        if 'PBL' in result:
            out.note('PBL 表示邮件直投策略限制，本身不是滥用证据。')


def secret(parser, name, pattern=r'[a-zA-Z0-9._~-]{12,256}'):
    if not sys.stdin.isatty():
        parser.error('需要交互式终端输入密钥。')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            value = getpass.getpass(name + '（不显示，仅本次使用）：')
        except (getpass.GetPassWarning, EOFError, OSError):
            parser.error('无法安全读取密钥。')
    if not re.fullmatch(pattern, value):
        parser.error(name + ' 格式无效。')
    return value


def main():
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    parser = argparse.ArgumentParser(description='XDNode Check · 默认仅查看本机，不主动联网。', allow_abbrev=False)
    parser.add_argument('--version', action='version', version=VERSION)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('-4', dest='families', action='store_const', const=(4,), help='路由和联网检查仅 IPv4')
    group.add_argument('-6', dest='families', action='store_const', const=(6,), help='路由和联网检查仅 IPv6')
    parser.set_defaults(families=(4, 6))
    parser.add_argument('-a', '--all', action='store_true', help='一键联网：--geo --web，默认双栈，不自动查信誉库')
    parser.add_argument('--quality', action='store_true', help='扩展联网：IP.SB、IPQuery 及 12 个站点，默认双栈，各 1 次')
    parser.add_argument('--cross-check', action='store_true', help='配合 --quality：另向 IPWHOIS 和 Tor Project 复核本机出口，无需密钥')
    parser.add_argument('--maxmind', action='store_true', help='配合 --quality：直查 GeoLite City，需账号 ID 和许可密钥')
    parser.add_argument('--ipapi', action='store_true', help='配合 --quality：查询 ipapi.is，需 API Key')
    parser.add_argument('--mail', action='store_true', help='配合 --quality：仅尝试连接 Google MX 的 TCP 25 端口')
    parser.add_argument('--zen', action='store_true', help='配合 --quality：将出口 IP 提交到 Spamhaus ZEN，需 HTTPS 查询密钥')
    parser.add_argument('--details', action='store_true', help='展开逐次状态码和 DNS、TCP、TLS 各段耗时')
    parser.add_argument('--no-color', action='store_true', help='关闭颜色和动态进度，适合复制输出')
    parser.add_argument('--web', action='store_true', help='联网：向五个固定站点发 HTTPS HEAD 请求')
    parser.add_argument('--count', type=int, choices=range(1, 11), help='每站每协议请求次数，扩展模式默认 1，其余默认 3，需 --web、-a 或 --quality')
    parser.add_argument('--geo', action='store_true', help='联网：通过 IP.SB 获取出口归属地及 ASN')
    parser.add_argument('--show-ip', action='store_true', help='显示完整出口 IP，需 --geo、-a 或 --quality')
    parser.add_argument('--reputation', action='store_true', help='联网：将出口 IP 提交至 AbuseIPDB，需 --geo、-a 或 --quality')
    args = parser.parse_args()
    if not args.quality and (args.cross_check or args.maxmind or args.ipapi or args.mail or args.zen):
        parser.error('--cross-check / --maxmind / --ipapi / --mail / --zen 需要 --quality')
    if args.all or args.quality:
        args.geo = args.web = True
    if (args.count or args.details) and not args.web:
        parser.error('--count / --details 需要 --web、-a 或 --quality')
    if (args.show_ip or args.reputation) and not args.geo:
        parser.error('--show-ip / --reputation 需要 --geo、-a 或 --quality')
    if sys.platform != 'linux':
        parser.error('请在 Linux VPS 运行，非 Windows 客户端。')
    if (args.web or args.geo) and not shutil.which('curl', path=ENV['PATH']):
        parser.error('联网模式需要 curl；不会自动安装。')
    key = secret(parser, 'AbuseIPDB API Key') if args.reputation else None
    headers = {}
    if args.maxmind:
        account = secret(parser, 'MaxMind Account ID', r'[0-9]{1,16}')
        license_key = secret(parser, 'MaxMind License Key')
        encoded = base64.b64encode(f'{account}:{license_key}'.encode('ascii')).decode('ascii')
        headers[MAXMIND] = f'Authorization: Basic {encoded}\n'
    if args.ipapi:
        headers[IPAPI] = 'Authorization: Bearer ' + secret(parser, 'ipapi.is API Key') + '\n'
    if args.zen:
        headers[ZEN] = 'Authorization: Bearer ' + secret(parser, 'Spamhaus HTTPS Query Key') + '\n'
    out = Report(plain=args.no_color)
    started = time.monotonic()
    count = args.count or (1 if args.quality else 3)
    out.section('XDNode VPS Health Check')
    out.row('版本', f'v{VERSION}')
    out.row('检测时间', f'{dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M UTC}')
    modes = []
    if args.geo:
        modes.append('IP.SB')
    for enabled, name in ((args.quality, 'IPQuery'), (args.cross_check, 'IPWHOIS + Tor Project'),
                          (args.maxmind, 'GeoLite'), (args.ipapi, 'ipapi.is'),
                          (args.reputation, 'AbuseIPDB'), (args.mail, 'Google MX:25'), (args.zen, 'Spamhaus ZEN')):
        if enabled:
            modes.append(name)
    if args.geo or args.web:
        families = ' + '.join(f'IPv{family}' for family in args.families)
        out.row('检测范围', families + (f'  /  HTTPS 每站 {count} 次' if args.web else ''), 'line')
        if modes:
            out.row('查询来源', '、'.join(modes))
        out.note('联网检测，目标可见出口 IP。' + ('本次显示完整地址。' if args.show_ip else '默认隐藏地址。'))
    else:
        out.row('检测范围', '仅本机，未启用联网检查')
    system_info(out)
    local_network(args.families, out)
    security(out)
    results, exits = {}, {}
    for family in args.families:
        if args.quality:
            exits[family] = quality_info(family, args.show_ip, key, headers, args.details, out, args.cross_check)
        elif args.geo:
            lookup(family, args.show_ip, key, out)
        if args.web:
            results[family] = https_summary(family, count, out, args.details, args.quality)
        if args.quality:
            mail_summary(family, exits[family].verified, args.mail, headers.get(ZEN), out)
    if len(results) == 2:
        compare(out, results[4], results[6])
        if args.quality:
            compare_quality(out, exits, results, args.cross_check)
    if args.web:
        out.note('只测 VPS 出口，不跟随跳转。4xx/5xx 计入响应。')
        out.note('HTTP 响应不能证明账号或应用可用。')
    print(out.paint('=' * out.width, 'line'))
    out.row('检测结束', f'用时 {time.monotonic() - started:.1f} 秒')
    if not (args.geo or args.web):
        out.note('快速双栈检测：python3 -I xdnode_check.py -a')
        out.note('六项出口体检：python3 -I xdnode_check.py --quality --cross-check')


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\n已中止检测。')
        sys.exit(130)
