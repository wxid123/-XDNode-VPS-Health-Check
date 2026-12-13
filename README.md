# XDNode VPS Health Check

轻量的 Linux VPS 体检脚本，面向 Debian 12。一个 Python 文件，默认只检查本机。无需 root、pip、Docker 或常驻服务；不自动安装软件，不改防火墙，不执行下载的代码，不上传完整报告。

**v1.2.1** 可以一条命令对照 IPv4 和 IPv6 的出口归属、风险标记以及 Gemini、AI Studio、Antigravity 的响应。无需注册、密钥或本地 IP 数据库。默认隐藏完整出口地址。

```bash
# 已下载并核对脚本后，在 Linux VPS 的脚本目录运行
python3 -I xdnode_check.py --quality --cross-check
```

第一次使用请先按下方说明下载并校验。以下是终端输出节选，使用**模拟数据**，并非某台服务器的检测结论。

![IPv4 和 IPv6 的 HTTPS、出口与 AI 响应对比，模拟数据](preview.png)

## 下载与校验

推荐在 VPS 的普通用户 SSH 终端执行。需要 Python 3.9+ 及标准库。联网检查还需要 `curl` 和系统 CA 证书。`ip`、`ss`、`nft`、`apt` 等工具缺失或权限不足时，相应项目会标为未知或跳过。

以下命令新建独立目录，下载**固定提交**的单文件脚本并校验 SHA-256；不会执行脚本，也不覆盖旧目录。

```bash
mkdir -m 700 ~/xdnode-check-1.2.1 && cd ~/xdnode-check-1.2.1 &&
curl -q --proto '=https' -fsS --max-time 30 \
  'https://raw.githubusercontent.com/wxid123/-XDNode-VPS-Health-Check/c1a6f0fbebb649ee4214b668b4549d9161184590/xdnode_check.py' \
  -o xdnode_check.py &&
printf '%s  %s\n' '0454a3e0e27d206b0fc839e120097335a2a09c674c4d433e5220b6e8e83c9c01' xdnode_check.py | sha256sum -c -
```

看到 `xdnode_check.py: OK` 后，先检查源码，再选下方一条命令运行。校验失败就停止。摘要只能验证文件与指定版本是否一致，不能替代审核来源与代码。不要把远程脚本直接交给 shell 执行。已下载的用户再次登录后用 `cd ~/xdnode-check-1.2.1` 进入目录即可。

## 选择检测范围

| 命令 | 检测内容 |
| --- | --- |
| `python3 -I xdnode_check.py` | 仅检查本机资源、路由网卡、累计流量、监听端口、SSH 配置片段、nftables 默认策略、APT 本地索引。 |
| `python3 -I xdnode_check.py -a` | 保留原有模式，等价于 `--geo --web`：IP.SB 与 5 个站点，默认每站 3 次。 |
| `python3 -I xdnode_check.py --quality` | 六项出口体检：IP.SB、IPQuery 和 12 个站点，默认每站 1 次。邮件和名单默认跳过。 |
| `python3 -I xdnode_check.py --quality --cross-check` | 另外用 IPWHOIS 比对使用地、用 Tor Project 检查本次请求。无需密钥。 |
| `python3 -I xdnode_check.py --quality --cross-check --mail` | 再尝试连接 Google 邮件服务器的 TCP/25，不发邮件。 |
| `python3 -I xdnode_check.py --quality --cross-check --count 3 --details` | 每站每种协议检查 3 次，展开逐次结果、DNS、TCP、TLS 和最慢响应。 |
| `python3 -I xdnode_check.py -4 --quality` | 只测 IPv4；换成 `-6` 只测 IPv6。 |
| `python3 -I xdnode_check.py --geo` | 只通过 IP.SB 查询双栈出口归属与 ASN。加 `--show-ip` 才显示完整出口 IP。 |
| `python3 -I xdnode_check.py -6 --web --count 1` | 仅对 5 个站点各发 1 次 IPv6 HTTPS HEAD 请求，不查 IP 库。 |
| `python3 -I xdnode_check.py -h` | 查看所有参数。 |

所有体检模式都包含本机报告。`-4`、`-6` 只约束默认路由与对外请求，不过滤本机监听和接口统计。加 `--no-color` 关闭颜色和动态进度；重定向输出、`NO_COLOR` 或 `TERM=dumb` 也会自动关闭。

双栈 `--quality` 默认尝试 **28 次 HTTPS 请求**（每种协议 2 次归属查询 + 12 次站点检查）。`--cross-check` 额外增加 4 次。仅在 `--quality` 中，免密出口接口超时会补试一次；认证请求、限流和站点检查均不自动重试。`--count 1` 至 `--count 10` 只控制每个站点的次数，不重复查库。请求逐个进行，单次 curl 最长 8 秒。一个接口或一种协议失败，不会阻止后续检测。

## 六项体检分别查什么？

| 分区 | 免注册来源 | 可选补充 |
| --- | --- | --- |
| 一、基础信息 | [IP.SB](https://ip.sb/api/) 提供国家或地区、城市、时区、ASN 与运营商；[IPQuery](https://ipquery.io/developers) 提供地区和网络信息。`--cross-check` 再查 [IPWHOIS](https://ipwhois.io/documentation)。 | `--maxmind` 通过 [GeoLite City](https://dev.maxmind.com/geoip/geolocate-an-ip/web-services/) 查询使用地、注册地和时区，需要个人账号 ID 与 License Key。加 `--details` 时，若有定位半径则显示估算中心。 |
| 二、IP 类型属性 | IPQuery 的机房和移动网络标记。 | `--ipapi` 用 [ipapi.is](https://ipapi.is/developers.html) 查询公司与 ASN 类型；`--reputation` 补充 AbuseIPDB 用途。 |
| 三、风险评分 | [IPQuery 策略分](https://ipquery.io/sources) 取威胁与匿名性两项中较高者，不是概率。 | `--reputation` 查询 [AbuseIPDB](https://docs.abuseipdb.com/) 的 90 天举报数及置信分；`--ipapi` 提供公司网段滥用地址占比。三者不合成总分。 |
| 四、风险因子 | IPQuery 的代理、VPN、Tor 标记。`--cross-check` 另通过 [Tor Project](https://check.torproject.org/api/ip) 判断本次请求是否来自 Tor 出口。 | `--ipapi` 补充代理、VPN、Tor、滥用和爬虫标记。`--reputation` 补充 AbuseIPDB 的 Tor 标记。 |
| 五、流媒体与 AI | 原有 Google、Gemini、AI Studio、Antigravity、GitHub 五站，加 ChatGPT、YouTube、Netflix、Disney+、Prime Video、TikTok、Reddit。 | 只发 HTTPS HEAD，不登录、不测试播放或生成内容，不判断“解锁”。 |
| 六、邮件与名单 | 默认未检测。`--mail` 用 `getent` 解析 `aspmx.l.google.com`，每种协议最多选一个公网地址，尝试一次 TCP/25 握手。 | `--zen` 使用 [Spamhaus HTTPS API](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/web-query-service/040-api-queries.html) 查 ZEN，需要有权限的 Query Key，不代表所有黑名单。 |

### 怎样看双栈对比

- **使用地**：`JP · 3 个来源一致` 表示三份有效响应的国家代码相同，不表示三个独立数据库。[IP.SB 的地理数据](https://ip.sb/about/) 来自 MaxMind。注册地不参与比较；坐标不是机房定位。`JP/CH 不一致` 是地理判断有分歧，与出口地址冲突不同。
- **出口不一致**：同一协议下，不同服务看到不同的公网 IP。脚本不合并与首个有效出口冲突的来源，汇总中不展示该协议的风险结论，并跳过向 AbuseIPDB 和 ZEN 提交地址。IPv4 和 IPv6 互相独立。
- **风险标记**：`否` 只是该库未命中，`未知` 不等于 `否` 或零风险。机房标签不是滥用证据，未命中也不代表住宅 IP。Tor Project 针对这次请求，IPQuery 是地址分类，两者可能不同。
- **AI 响应**：`200 3/3 45.0 ms` 表示三次均收到 HTTP 200，耗时中位数为 45 ms。`混合 2/3` 表示只有两次收到 HTTP 回复且逐次结果不一致。超时或域名解析失败没有 HTTP 状态码。不论分值高低或是否返回 200，都不能据此推断 Gemini 账号资格或 Antigravity 客户端可用性。
- **邮件与名单**：单一邮件服务器握手失败不代表所有 TCP/25 出站被禁。PBL 是邮件直投策略名单，不等同于恶意记录。

### 怎样看延迟与本机信息

- **方向**：只测 VPS 到目标站点，不是电脑或手机到 VPS。脚本不会下载大文件测速、测丢包或判断是否被入侵。
- **状态**：绿色表示全部返回 2xx，青色表示全部返回 3xx，黄色表示部分响应、4xx 或混合状态，红色表示无有效响应或全部 5xx。3xx 不跟随跳转，403 和 405 也记作一次 HTTP 响应。部分站点不支持 HEAD。
- **耗时**：先比较响应次数，再比较收到回复的请求总耗时中位数。没有有效响应时显示 `--`，不是 0 ms。双栈 HTTPS 汇总不含出口查询。`--details` 的 DNS、TCP、TLS 是各阶段耗时，非累计值。每次请求都新建 curl 进程，不复用连接。
- **错误**：`curl:6` 是域名解析失败，`curl:7` 是连接失败，`curl:28` 是超时，`curl:60` 是证书校验失败。查询接口的 HTTP 401、403、429 分别提示认证失败、访问被拒绝、请求限流。退出码 0 仅表示生成了报告。
- **配置**：监听不表示向公网开放；SSH 只列主配置和常见 Debian 配置片段中的少量显式设置，不读取密钥；nftables 默认策略不等于实际匹配结果。APT 不刷新软件源，过旧的索引可能低估可升级包数。
- **流量**：按网卡累计，重启或接口重建可能清零。不要把物理接口与隧道接口相加，也不要直接当作月账单。

## 隐私与凭据

只有显式指定 `--geo`、`--web`、`-a` 或 `--quality` 才会联网。curl 忽略用户 `.curlrc` 和环境代理，校验 TLS 证书，仍使用系统 DNS、路由和网络接口。服务方可见请求的出口 IP，DNS 服务可能看到查询域名。隐藏 IP 仅影响终端显示。脚本不调用 Check.Place，不托管第三方数据库，不生成公开报告链接，不写日志。分享前仍请检查地理位置、端口和终端历史。

`--maxmind`、`--ipapi`、`--zen` 需配合 `--quality`。`--reputation` 可配合 `--geo`、`-a` 或 `--quality`。只有主动选择这些参数时才会在交互终端隐藏输入对应凭据。凭据只通过标准输入交给对应服务的 curl，不放在命令行、文件或报告中。AbuseIPDB 和 ZEN 的查询目标 IP 会进入 curl 参数，可能对本机其他用户可见。使用自己的授权并留意配额；不要输入 SSH 密码、Google 密码或订阅链接。

## 开发测试

在含有 `tests` 目录的仓库根目录运行：

```bash
python3 -B -m unittest discover -s tests -v
```

测试使用模拟网络响应，不使用真实密钥，不访问第三方接口。在 Windows 运行离线测试不能替代 Linux 双栈 VPS 实测。
