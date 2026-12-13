# XDNode VPS Health Check

轻量的 Linux VPS 验收脚本，面向 Debian 12。一个 Python 文件，默认只查本机，不主动联网，不需要 `pip`、Docker 或常驻服务。**不会重装系统、修改防火墙、安装软件、上传报告或执行下载的代码。**

## 第一次运行

推荐在 VPS 的 **普通用户 SSH 终端**执行。需要 Python 3.9+（含标准库）；`ip`、`ss`、`nft`、`apt` 缺失或权限不足时，相关项会标为未知或跳过。联网测试额外需要 `curl` 和系统 CA 证书。用 `python3 --version` 确认版本。

从自己已核对的副本运行：

```bash
python3 -I xdnode_check.py
```

如果尚未下载，以下命令在一个新目录中下载 **1.0.0 的脚本**并检查文件摘要，不直接执行。网址指向 main；日后 main 有更新时旧摘要会拒绝新文件。建议另行核对信任的提交及摘要，哈希不是作者签名。

```bash
mkdir -m 700 xdnode-check-1.0.0 && cd xdnode-check-1.0.0 &&
curl -q --proto '=https' -fsS --max-time 30 \
  'https://raw.githubusercontent.com/wxid123/-XDNode-VPS-Health-Check/main/xdnode_check.py' \
  -o xdnode_check.py &&
printf '%s  %s\n' 'afa9c45976b9e0104c60785b36301d8d18fb734e48f0df21cf941219616bdffa' xdnode_check.py | sha256sum -c -
```

看到 `xdnode_check.py: OK` 后再查看源码并运行。下载失败或校验不一致时不要继续，勿使用 `curl | bash`。如果已经下载过，请进入之前的目录，不要重复创建。

## 可以检查什么？

| 命令（在脚本所在目录） | 行为与访问对象 |
| --- | --- |
| `python3 -I xdnode_check.py` | 本机资源、默认路由网卡、接口收发量、监听端口、SSH 配置片段、nftables 默认策略、APT 本地索引 |
| `python3 -I xdnode_check.py -4 --web --count 1` | 仅 IPv4，每站 1 次。对 Google、Gemini、AI Studio、Antigravity、GitHub 各发一个 HTTPS HEAD 请求 |
| `python3 -I xdnode_check.py -6 --web` | 同上，仅 IPv6，每站 3 次。省略 `-4` 和 `-6` 则依次检查双栈 |
| `python3 -I xdnode_check.py --geo` | 通过 IP.SB 查询出口国家、地区、城市、ASN 与 ISP，默认不打印完整出口 IP |
| `python3 -I xdnode_check.py -4 --geo --show-ip` | 额外显示完整 IPv4，不宜直接分享输出 |
| `python3 -I xdnode_check.py -4 --geo --reputation` | 把 IP.SB 返回并经格式校验的 IPv4 提交给 AbuseIPDB，查询 90 天举报数及置信分。需要用户自己的 API Key |
| `python3 -I xdnode_check.py -h` | 查看所有参数 |

所有模式均包含本机报告。`-4`、`-6` 只约束默认路由与对外请求，不过滤本机监听和接口统计。`--count` 取 1–10；默认双栈 `--web` 共 30 个请求，逐个进行，单次最多 8 秒。无 IPv6 时建议先使用 `-4`。

## 如何读结果

- **方向**：`--web` 测量的是 VPS 到目标网站，不是电脑或手机到 VPS。它不会测速下载大文件、测丢包、验证账号资格或模拟实际登录。也不能证明主机未被入侵。
- **耗时**：DNS、TCP、TLS 是各阶段耗时，不是从请求开始累计的时间；总计还包含等待 HTTP 回复的时间。显示有效响应的中位数、最慢总计及各次状态。一次请求一个新 curl 进程，不复用连接。
- **响应率**：收到 403、405 也算收到 HTTP 回复，不算 2xx/3xx。3xx 不继续跳转。站点可能不支持 HEAD。`curl:6` 表示域名解析失败，`curl:7` 表示连接失败，`curl:28` 表示超时，`curl:60` 表示证书校验失败。某项失败仍会继续检查其他项目，退出码 0 仅表示报告已生成。
- **安全**：监听不代表可从公网访问；指定地址可能是内网地址。SSH 仅列出主配置和常见 Debian 配置片段中的少量显式设置，不读取密钥、不等于实际生效配置。nftables 默认策略不代表最终匹配结果。APT 不刷新软件源，索引过旧可能低估可升级包数。
- **流量**：按网卡累计的收发量可能在重启或接口重建时清零。不要将物理接口与隧道接口相加，也不要直接当作服务商的账单。

## 隐私边界

联网只在显式启用 `--web`、`--geo` 后发生。curl 忽略用户的 `.curlrc` 和环境变量代理，保留 TLS 证书校验；仍使用系统 DNS、路由与网络接口。目标可见请求的出口 IP，DNS 服务可能看到查询域名。脚本不建立公开报告链接，也不写入日志文件。终端回滚、会话录屏等不受脚本控制，分享前仍应检查地理位置、端口等信息。

`--reputation` 只在 `--geo` 下可用。密钥由终端隐藏输入，通过标准输入传递给访问 AbuseIPDB 的 curl，不进入命令行参数，不保存。被查询的地址会出现在该次 curl 的请求参数中。不要向脚本提供 SSH 密码、Google 密码、订阅链接或其他密钥。没有 AbuseIPDB API Key 就跳过该选项。查询失败不等于无举报，零举报也不保证服务可用。

## 开发测试

```bash
python3 -B -m unittest discover -s tests -v
```

测试使用模拟网络响应，不使用真实密钥，不访问第三方接口。目标平台为 Linux，Windows 上可以运行离线测试，但不能用它替代服务器实测。
