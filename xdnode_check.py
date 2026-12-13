#!/usr/bin/env python3
"""XDNode Check: local Linux inventory and explicit outbound HTTPS checks."""
import argparse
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
import warnings

VERSION = '1.0.0'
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


def section(title):
    print('\n── ' + title + ' ──', flush=True)


def system_info():
    section('01  系统资源')
    name = next((s.partition('=')[2].strip('"') for s in read('/etc/os-release').splitlines()
                 if s.startswith('PRETTY_NAME=')), 'Linux')
    print(f'{label(name)} · {os.uname().machine} · CPU {os.cpu_count() or "?"} 线程')
    mem = {k: int(v) // 1024 for k, v in re.findall(r'^(\w+):\s*(\d+) kB', read('/proc/meminfo'), re.M)}
    print('内存可用/总量：{}/{} MiB   Swap 空闲/总量：{}/{} MiB'.format(
        *(mem.get(k, '?') for k in ('MemAvailable', 'MemTotal', 'SwapFree', 'SwapTotal'))))
    disk = shutil.disk_usage('/')
    print(f'根分区可用/总量：{disk.free/2**30:.2f}/{disk.total/2**30:.2f} GiB')


def local_network(families):
    section('02  网络与流量 · 不输出网关或公网地址')
    for family in families:
        rc, data = run('ip', f'-{family}', 'route', 'show', 'default')
        devs = set(re.findall(r'\bdev\s+(\S+)', data))
        status = '查询失败或缺少 ip' if rc else ', '.join(map(label, sorted(devs))) or '主路由表未见默认网卡'
        print(f'IPv{family} 默认网卡：{status}')
    for line in read('/proc/net/dev').splitlines()[2:]:
        dev, _, rest = line.rpartition(':')
        fields = rest.split()
        if dev.strip() == 'lo' or len(fields) < 9 or not (fields[0].isdigit() and fields[8].isdigit()):
            continue
        print(f'{label(dev.strip()):12} 收 {int(fields[0])/2**20:,.2f} MiB   发 {int(fields[8])/2**20:,.2f} MiB')
    print('各接口独立累计，重启或重建接口后可能重置；不是月账单，不要叠加隧道流量。')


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


def ssh_summary():
    # Read only the main config and ordinary Debian snippets, never keys or arbitrary Includes.
    files = ['/etc/ssh/sshd_config'] + sorted(glob.glob('/etc/ssh/sshd_config.d/*.conf'))
    allowed = {'port', 'permitrootlogin', 'passwordauthentication', 'pubkeyauthentication',
               'kbdinteractiveauthentication', 'permitemptypasswords'}
    found = {}
    for path in files:
        if Path(path).is_symlink() or not Path(path).is_file():
            continue
        for line in read(path).splitlines():
            parts = re.split(r'[\s=]+', line.split('#', 1)[0].strip())
            key = parts[0].lower()
            if key in allowed and len(parts) == 2 and re.fullmatch(r'[a-zA-Z0-9-]+', parts[1]):
                found.setdefault(key, set()).add(parts[1])
    print('SSH 配置片段（不解析 Include、Match、优先级或默认值，非生效结论）：')
    if not found:
        print('  无可读的显式配置项')
    for key, values in sorted(found.items()):
        print('  ' + key + ': ' + ', '.join(sorted(values)))


def security():
    section('03  本机监听与配置 · 监听不等于公网放行')
    rc, data = run('ss', '-H', '-lntu')
    ports = listeners(data)
    if rc or not ports:
        print('监听：查询失败或缺少 ss' if rc else '没有识别到 TCP/UDP 监听项')
    for (proto, scope), values in sorted(ports.items()):
        shown = ', '.join(map(str, sorted(values)[:35]))
        print(f'{proto} {scope}：{shown}' + (f' … 共 {len(values)} 个' if len(values) > 35 else ''))
    ssh_summary()
    rc, data = run('nft', '-n', 'list', 'ruleset')
    if rc:
        print('nftables：未知（缺权限或未安装）；未尝试提权')
    else:
        policies = re.findall(r'\bhook input\b[^{}]*?\bpolicy (accept|drop)\b', data)
        print('nftables 入站链默认策略：' + (', '.join(policies) or '未识别') + '（不代表最终放行结果）')
    indexes = [p for p in Path('/var/lib/apt/lists').glob('*_Packages*') if p.is_file()]
    if not indexes:
        print('APT：无本地索引，未联网刷新')
        return
    try:
        age = max(0, int((time.time() - max(p.stat().st_mtime for p in indexes)) / 86400))
    except OSError:
        age = '?'
    rc, data = run('apt', '-o', 'Dir::Cache::pkgcache=', '-o', 'Dir::Cache::srcpkgcache=',
                   'list', '--upgradable', timeout=20)
    count = sum('[upgradable from:' in s for s in data.splitlines())
    print(f'APT：最新本地包索引文件约 {age} 天前；可升级包数：{count if not rc else "未知"}（未刷新）')


def curl(family, url, *flags, stdin=None):
    # -q must be first: ignore .curlrc. No redirection following or certificate bypass.
    return run('curl', '-q', '--silent', '--proto', '=https', '--noproxy', '*', f'-{family}',
               '--connect-timeout', '4', '--max-time', '8', '--user-agent', 'XDNodeCheck/' + VERSION,
               *flags, url, stdin=stdin)


def probe(family, url):
    fmt = '%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_total}'
    rc, text = curl(family, url, '--head', '--output', os.devnull, '--write-out', fmt)
    if rc:
        return f'curl:{rc}', None
    try:
        code, *timings = text.split()
        dns, connected, tls, total = [float(x) * 1000 for x in timings]
        if not re.fullmatch(r'[1-5]\d\d', code) or not all(math.isfinite(t) and t >= 0 for t in (dns, connected, tls, total)):
            raise ValueError
    except ValueError:
        return '无有效响应', None
    return code, (dns, max(0, connected-dns), max(0, tls-connected), total)


def https_summary(family, count):
    section(f'IPv{family}  HTTPS · 各阶段中位数，单位 ms')
    responses = successes = 0
    print('站点          响应/次数     DNS     TCP     TLS    总计    最慢   HTTP 或错误码')
    for site, url in SITES.items():
        samples, codes = [], []
        for i in range(count):
            if i:
                time.sleep(0.5)
            code, values = probe(family, url)
            codes.append(code)
            if values is not None:
                samples.append(values)
                responses += 1
                successes += int(code[0] in '23')
        metrics = [statistics.median(col) for col in zip(*samples)] + [max(s[-1] for s in samples)] if samples else []
        stats = ''.join(f'{n:8.1f}' for n in metrics) if metrics else '       —' * 5
        print(f'{site:<13} {len(samples):>2}/{count:<2} {stats}   {" ".join(codes)}', flush=True)
    total = len(SITES) * count
    print(f'收到 HTTP 响应 {responses}/{total}（{responses / total:.0%}） · 2xx/3xx {successes}/{total}')
    print('只测 HEAD，4xx/5xx 也计入响应；不代表账号权限或实际业务可用。')


def api(family, url, *args, stdin=None):
    rc, body = curl(family, url, '--fail', '--max-filesize', '65536', '--header',
                    'Accept: application/json', *args, stdin=stdin)
    if rc:
        raise ValueError(f'curl:{rc}')
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError
    return data


def lookup(family, reveal, key):
    section(f'IPv{family}  出口查询 · IP.SB')
    try:
        data = api(family, GEO)
        address = ipaddress.ip_address(str(data['ip']))
        if address.version != family or not address.is_global or '%' in str(address) or address.is_multicast:
            raise ValueError
    except (ValueError, KeyError, RecursionError):
        print('未获得有效公网地址，跳过后续查询。')
        return
    print('出口：' + (str(address) if reveal else '已隐藏'))
    asn = str(data.get('asn', ''))
    print('地区：' + ' / '.join(label(data.get(k)) for k in ('country_code', 'region', 'city')))
    print('网络：' + ('AS' + asn if re.fullmatch(r'[0-9]{1,10}', asn) else '未知') +
          ' · ' + label(data.get('asn_organization')) + ' · ISP ' + label(data.get('isp')))
    if key is None:
        return
    try:
        info = api(family, ABUSE, '--get', '--data-urlencode', f'ipAddress={address}',
                   '--data', 'maxAgeInDays=90', '--header', '@-', stdin=f'Key: {key}\n')['data']
        score, reports = info['abuseConfidenceScore'], info['totalReports']
        if (ipaddress.ip_address(str(info['ipAddress'])) != address or type(score) is not int
                or not 0 <= score <= 100 or type(reports) is not int or reports < 0):
            raise ValueError
        print(f'AbuseIPDB · 90 天举报 {reports} 条 · 置信分 {score}/100（不是账号风险评分）')
    except (KeyError, TypeError, ValueError, RecursionError):
        print('AbuseIPDB：查询失败或数据不匹配，不代表零举报。')


def main():
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    parser = argparse.ArgumentParser(description='XDNode Check · 默认仅查看本机，不主动联网。', allow_abbrev=False)
    parser.add_argument('--version', action='version', version=VERSION)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('-4', dest='families', action='store_const', const=(4,), help='路由和联网检查仅 IPv4')
    group.add_argument('-6', dest='families', action='store_const', const=(6,), help='路由和联网检查仅 IPv6')
    parser.set_defaults(families=(4, 6))
    parser.add_argument('--web', action='store_true', help='联网：向五个固定站点发 HTTPS HEAD 请求')
    parser.add_argument('--count', type=int, choices=range(1, 11), help='每站每协议请求次数，默认 3，需 --web')
    parser.add_argument('--geo', action='store_true', help='联网：通过 IP.SB 获取出口归属地及 ASN')
    parser.add_argument('--show-ip', action='store_true', help='显示完整出口 IP，需 --geo')
    parser.add_argument('--reputation', action='store_true', help='联网：将出口 IP 提交至 AbuseIPDB，仅配合 --geo')
    args = parser.parse_args()
    if args.count and not args.web:
        parser.error('--count 需要 --web')
    if (args.show_ip or args.reputation) and not args.geo:
        parser.error('--show-ip / --reputation 需要 --geo')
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
    print(f'XDNode Check  {VERSION}  |  {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M UTC}')
    print('主动联网检查开启 · 目标可见出口 IP' if args.web or args.geo else '本机模式 · 未启用联网检查')
    system_info()
    local_network(args.families)
    security()
    for family in args.families:
        if args.geo:
            lookup(family, args.show_ip, key)
        if args.web:
            https_summary(family, args.count or 3)
    print('\n检查结束 · 仅终端输出，分享前请检查端口、网络及其他信息。')


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
