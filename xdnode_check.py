#!/usr/bin/env python3
"""XDNode Check: local Linux inventory and explicit outbound HTTPS checks."""
import argparse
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
import statistics
import subprocess
import sys
import time
import unicodedata
import warnings

VERSION = '1.1.0'
# Deliberately no arbitrary URL, port or shell command parameters.
SITES = {
    'Google': 'https://www.google.com/generate_204',
    'Gemini': 'https://gemini.google.com/',
    'AI Studio': 'https://aistudio.google.com/',
    'Antigravity': 'https://antigravity.google/',
    'GitHub': 'https://github.com/',
}
GEO = 'https://api.ip.sb/geoip'
ABUSE = 'https://api.abuseipdb.com/api/v2/check'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/nonexistent'}


def run(*args, stdin=None, timeout=10):
    """Return (exit status, stdout); never print raw stderr or inherit proxy/key env."""
    try:
        result = subprocess.run(args, input=stdin or '', capture_output=True, timeout=timeout,
                                encoding='utf-8', errors='replace', env=ENV, check=False)
        return result.returncode, result.stdout.strip()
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
    value = ''.join(c for c in value if c.isprintable())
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


def https_summary(family, count, out=None, details=False):
    out = out or Report()
    out.section(f'IPv{family} / HTTPS')
    if out.width >= 64:
        out.row('站点', '结果      状态码       响应    中位耗时', 'hint')
    else:
        out.note('结果 / 状态码 / 响应 / 中位耗时')
    stats = WebStats()
    for site, url in SITES.items():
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
        mixed = len(set(codes)) > 1
        code = '多种' if mixed else ('HTTP ' + codes[0] if samples else codes[0])
        times = [s[-1] for s in samples]
        elapsed = f'{statistics.median(times):.1f} ms' if times else '--'
        ratio = f'{len(samples)}/{count}'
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


def api(family, url, *args, stdin=None):
    rc, body = curl(family, url, '--fail', '--max-filesize', '65536', '--header',
                    'Accept: application/json', *args, stdin=stdin)
    if rc:
        raise ValueError(f'curl:{rc}')
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError
    return data


def lookup(family, reveal, key, out=None):
    out = out or Report()
    out.section(f'IPv{family} / 出口信息')
    try:
        data = api(family, GEO)
        address = ipaddress.ip_address(str(data['ip']))
        if address.version != family or not address.is_global or '%' in str(address) or address.is_multicast:
            raise ValueError
    except (ValueError, KeyError, RecursionError):
        out.row('IP.SB', '未获得有效公网地址，跳过归属与信誉查询', 'warn')
        return
    out.row('出口 IP (IP.SB)', str(address) if reveal else '已隐藏', 'line')
    asn = str(data.get('asn', ''))
    asn = 'AS' + asn if re.fullmatch(r'[0-9]{1,10}', asn) else '未知'
    places = [label(data.get(k)) for k in ('country_code', 'region', 'city') if data.get(k)]
    out.row('归属地', ' / '.join(dict.fromkeys(places)) or '未知')
    out.row('自治系统', f'{asn}  {label(data.get("asn_organization"))}')
    out.row('运营商', label(data.get('isp')))
    if key is None:
        return
    try:
        info = api(family, ABUSE, '--get', '--data-urlencode', f'ipAddress={address}',
                   '--data', 'maxAgeInDays=90', '--header', '@-', stdin=f'Key: {key}\n')['data']
        score, reports = info['abuseConfidenceScore'], info['totalReports']
        if (ipaddress.ip_address(str(info['ipAddress'])) != address or type(score) is not int
                or not 0 <= score <= 100 or type(reports) is not int or reports < 0):
            raise ValueError
        out.row('AbuseIPDB', f'90 天举报 {reports} 条  /  置信分 {score}/100')
        out.note('举报记录不是账号风险评分。')
    except (KeyError, TypeError, ValueError, RecursionError):
        out.row('AbuseIPDB', '查询失败或数据不匹配，不代表零举报', 'warn')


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
    parser.add_argument('--details', action='store_true', help='展开逐次状态码和 DNS、TCP、TLS 各段耗时')
    parser.add_argument('--no-color', action='store_true', help='关闭颜色和动态进度，适合复制输出')
    parser.add_argument('--web', action='store_true', help='联网：向五个固定站点发 HTTPS HEAD 请求')
    parser.add_argument('--count', type=int, choices=range(1, 11), help='每站每协议请求次数，默认 3，需 --web 或 -a')
    parser.add_argument('--geo', action='store_true', help='联网：通过 IP.SB 获取出口归属地及 ASN')
    parser.add_argument('--show-ip', action='store_true', help='显示完整出口 IP，需 --geo 或 -a')
    parser.add_argument('--reputation', action='store_true', help='联网：将出口 IP 提交至 AbuseIPDB，需 --geo 或 -a')
    args = parser.parse_args()
    if args.all:
        args.geo = args.web = True
    if (args.count or args.details) and not args.web:
        parser.error('--count / --details 需要 --web 或 -a')
    if (args.show_ip or args.reputation) and not args.geo:
        parser.error('--show-ip / --reputation 需要 --geo 或 -a')
    if sys.platform != 'linux':
        parser.error('请在 Linux VPS 运行，非 Windows 客户端。')
    if (args.web or args.geo) and not shutil.which('curl', path=ENV['PATH']):
        parser.error('联网模式需要 curl；不会自动安装。')
    key = None
    if args.reputation:
        if not sys.stdin.isatty():
            parser.error('需要交互式终端输入密钥。')
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            try:
                key = getpass.getpass('AbuseIPDB API Key（不显示，仅本次使用）：')
            except (getpass.GetPassWarning, EOFError):
                parser.error('无法安全读取密钥。')
        if not re.fullmatch(r'[a-zA-Z0-9._~-]{12,256}', key):
            parser.error('密钥格式无效。')
    out = Report(plain=args.no_color)
    started = time.monotonic()
    count = args.count or 3
    out.section('XDNode VPS Health Check')
    out.row('版本', f'v{VERSION}')
    out.row('检测时间', f'{dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M UTC}')
    modes = []
    if args.geo:
        modes.append('IP.SB')
    if args.reputation:
        modes.append('AbuseIPDB')
    if args.web:
        modes.append(f'HTTPS 每站 {count} 次')
    if modes:
        families = ' + '.join(f'IPv{family}' for family in args.families)
        out.row('检测范围', families + '  /  ' + '  /  '.join(modes), 'line')
        out.note('联网检测，目标可见出口 IP。' + ('本次显示完整地址。' if args.show_ip else '默认隐藏地址。'))
    else:
        out.row('检测范围', '仅本机，未启用联网检查')
    system_info(out)
    local_network(args.families, out)
    security(out)
    results = {}
    for family in args.families:
        if args.geo:
            lookup(family, args.show_ip, key, out)
        if args.web:
            results[family] = https_summary(family, count, out, args.details)
    if len(results) == 2:
        compare(out, results[4], results[6])
    if args.web:
        out.note('只测 VPS 出口，不跟随跳转。4xx/5xx 计入响应。')
        out.note('HTTP 响应不能证明账号或应用可用。')
    print(out.paint('=' * out.width, 'line'))
    out.row('检测结束', f'用时 {time.monotonic() - started:.1f} 秒')
    if not modes:
        out.note('双栈联网检测：python3 -I xdnode_check.py -a')


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\n已中止检测。')
        sys.exit(130)
