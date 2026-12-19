# ConnVerifier

[![license](https://img.shields.io/github/license/Lynthar/ConnVerifier)](LICENSE)

用一个 Go 程序维持上万条空闲 TCP 长连接，测出 NAT 在多久后丢弃映射，附 RTT 百分位与掉线归因

[English](README.md) | 简体中文

> **施工中。** 下面写的它都能做，测试也是过的，但**还没有 release**，只能从源码构建。

运营商和家用路由器都有一张连接表，装不下的、空闲太久的，会被悄悄丢掉。这东西就是用来测「装得下多少、空闲多久会丢」的。
你在自己控制的服务器上跑一个**节点**，再给要测的人发**邀请串**；`connverifier capacity`
先逐步向节点加 TCP 连接、再加 UDP 映射，直到路上不再接纳新的，确认还剩多少条活着，并说清撞到的是路、本机还是节点。
加 `-hold N` 则改成挂住 N 条连接、用很小的心跳维持，告诉你有多少条活下来、活了多久——
每一次掉线都归因到悄悄超时、被关闭、被重置，还是节点说明原因后关闭。节点满了会直说，
结果也会写明上限是节点定的，不是你的网络。

`connverifier check` 先测本机到默认网关的往返（IPv4、IPv6 各一组）和到每个 DNS 解析器的往返，不需要节点。有邀请串时，再沿到节点的路径并排测 UDP 和 TCP 的往返时延及其变化，以及 UDP 丢包——
不用对时，也能把丢包拆成去程和回程。接着先用 TCP、再用 QUIC（HTTP/3）把路径跑满——下行、上行、
双向——分别报 goodput，以及同样的往返时延在跑满时涨了多少，响应度按 IETF 草案 `draft-ietf-ippm-responsiveness` 的口径给出。
最后单用 UDP 把路径灌满，两个方向各一次，按 RFC 9097 的定义报 IP 层容量，报文用 RFC 9946 的。
每个地址族还会找出到节点、从节点回来各自最大能走多大的包，更大的包是被告知太大还是无声丢掉，
以及路上的 NAT 怎样改写、过滤 UDP，并由此说明从这里 P2P 能不能直连。

没有节点也能测带宽，默认检查在终端里会先问你要不要测到 M-Lab。你也可以点名 Cloudflare 或 LibreSpeed，
或把本机装的 Ookla Speedtest CLI 和 iperf3 的结果放进同一份报告。用法见[公共测速与外部工具](#公共测速与外部工具)。

不想用命令行的话，`connverifier ui` 会在本机浏览器里打开一个页面，测的是同样的东西；在 Windows 上双击程序就是这样打开的（见[在浏览器里用](#在浏览器里用)）。

单个程序。依赖是 Go 项目自己的 `golang.org/x/term`、`golang.org/x/sys`、`golang.org/x/crypto` 与
`golang.org/x/net`，以及做 QUIC 的 [quic-go](https://github.com/quic-go/quic-go) 和 ndt7 用的
[`github.com/coder/websocket`](https://github.com/coder/websocket)。

## 安装

还没有发过 release；在那之前请[从源码构建](#从源码构建)。

每个 release 按平台各有一个压缩包，名为 `connverifier_<版本>_<平台>`：Windows 是
`.zip`，其余是 `.tar.gz`。包里是程序本身、它的许可证，以及编进程序的代码的许可证。
同时发布的还有 `SHA256SUMS`、一份 SBOM，和 `connverifier_<版本>_attestations.jsonl`，
后者证明每个压缩包都是本仓库的发版工作流从打了标签的那次提交编出来的。

| 平台 | 压缩包 |
|---|---|
| x86-64 上的 Linux | `linux_amd64` |
| 64 位 ARM 上的 Linux | `linux_arm64` |
| 带 VFPv3 及以上的 32 位 ARM（Cortex-A7 以来的多数）上的 Linux | `linux_armv7` |
| 更老的 32 位 ARM 上的 Linux | `linux_armv5` |
| 大端 MIPS 上的 Linux | `linux_mips` |
| 小端 MIPS 上的 Linux | `linux_mipsle` |
| Windows 10 及以上 | `windows_amd64`、`windows_arm64` |
| macOS 13 及以上 | `macos_amd64`（Intel）、`macos_arm64`（Apple 芯片） |

MIPS 的两个版本和 `linux_armv5` 不需要浮点单元。`linux_armv7` 一启动就说 CPU 没有
VFPv3 的话，换 `linux_armv5`。

### 核对下载的文件

把 `SHA256SUMS` 和证明文件跟压缩包一起下载，然后：

```bash
sha256sum -c --ignore-missing SHA256SUMS            # macOS：shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify connverifier_<版本>_linux_amd64.tar.gz \
  --repo Lynthar/ConnVerifier --bundle connverifier_<版本>_attestations.jsonl
```

第二条命令要装 [GitHub CLI](https://cli.github.com/)，不需要 GitHub 账号；它核对的是记在
Sigstore 公开透明日志里的签名。release 一经发布就不能再改。

### 在 macOS 与 Windows 上第一次运行

程序没有经过 Apple 或微软签名。

- **macOS**：用 `curl` 下载的文件在终端里直接能跑。用浏览器下载的会被 Gatekeeper 拦下：
  在「系统设置 › 隐私与安全性」里点「仍要打开」，或者运行
  `xattr -d com.apple.quarantine connverifier`。

  ```bash
  curl -LO https://github.com/Lynthar/ConnVerifier/releases/download/<版本>/connverifier_<版本>_macos_arm64.tar.gz
  tar -xzf connverifier_<版本>_macos_arm64.tar.gz
  ./connverifier
  ```

- **Windows**：从 PowerShell 或命令提示符启动，直接能跑。浏览器下载、用 Windows 自带的
  「全部解压缩」解开后双击，SmartScreen 会说「Windows 已保护你的电脑」：点「更多信息 ›
  仍要运行」。用不传下载标记的工具解压（如默认设置的 7-Zip），双击直接运行、不提示。Windows 11 开着智能应用控制时
  会直接拒绝它，这时请从源码构建。

### 在 OpenWrt 路由器上

在路由器上跑，测量里就没有 Wi-Fi 的影响。程序约 14 MB，比小路由器的闪存剩余空间还大，
所以放在内存里的 `/tmp` 跑，用完删掉；检查运行时还要约 30 MB 内存。128 MB 内存的路由器
两样都放得下，64 MB 的不一定。按 `/etc/openwrt_release` 里的 `DISTRIB_ARCH` 挑压缩包：

| `DISTRIB_ARCH` | 压缩包 |
|---|---|
| `x86_64` | `linux_amd64` |
| `aarch64_…` | `linux_arm64` |
| 带 `vfpv3`、`vfpv4` 或 `neon` 的 `arm_…` | `linux_armv7` |
| 其余 `arm_…` | `linux_armv5` |
| `mips_…` | `linux_mips` |
| `mipsel_…` | `linux_mipsle` |

```sh
cd /tmp
wget https://github.com/Lynthar/ConnVerifier/releases/download/<版本>/SHA256SUMS
wget https://github.com/Lynthar/ConnVerifier/releases/download/<版本>/connverifier_<版本>_linux_mipsle.tar.gz
grep _linux_mipsle SHA256SUMS | sha256sum -c
tar -xzf connverifier_<版本>_linux_mipsle.tar.gz connverifier
./connverifier check -node @alice.invite
rm connverifier connverifier_<版本>_linux_mipsle.tar.gz SHA256SUMS
```

### 复现一个 release

release 的压缩包只取决于提交：从标签重新编，逐字节相同。`go run ./scripts/release`
用它写死的 Go 版本编（没有的话 `go` 命令会自己下载），工作区有改动或未跟踪的文件时拒绝运行。

```bash
git clone https://github.com/Lynthar/ConnVerifier.git
cd ConnVerifier
git checkout <版本>
go run ./scripts/release
diff dist/SHA256SUMS /path/to/the/release/SHA256SUMS
```

### 从源码构建

需要 Go 1.26 以上：

```bash
go install github.com/Lynthar/ConnVerifier/cmd/connverifier@latest
```

或者克隆下来自己编：

```bash
git clone https://github.com/Lynthar/ConnVerifier.git
cd ConnVerifier
go build -o bin/connverifier ./cmd/connverifier
```

## 用法

在服务器上起节点，给每个要来测的人各建一张邀请串。节点只开一个 TCP 端口（默认 7443），
所有 TCP 流量都走它；UDP 探测在同号端口上应答，QUIC 走下一个 UDP 端口（7444），UDP 速度测试再下一个（7445）——防火墙四样都要放行：

```bash
ulimit -n 20480
./bin/connverifier serve -max-conns 20000
./bin/connverifier invite create -label alice -addr <服务器IP>:7443 > alice.invite
```

第一次 `serve` 或 `invite` 会在用户配置目录下生成节点密钥（`-state-dir` 可改位置）。
`invite list` 列出邀请串，`invite revoke -label alice` 吊销一张。

在要测网络的那台机器上，把邀请串交给 `capacity`——从文件读，或放进 `CONNVERIFIER_NODE`
环境变量，就不会留在 shell 历史里。它对邀请串里的每个地址族（先 IPv4）依次找 TCP 连接数和 UDP 映射数的上限（每项最多 2 万），
每两项之间等 4 分钟让路由器清掉上一项的表项，两个地址族约 20 分钟。开跑前它会先说明要做什么并请你确认——
占满连接表可能让同一网络里的其他设备断网，测完后几分钟内也可能；`-yes` 跳过确认，标准输入不是终端时必须加：

```bash
ulimit -n 20480
./bin/connverifier capacity -node @alice.invite
./bin/connverifier capacity -node @alice.invite -only tcp-capacity -family 4 -max 5000 -yes
./bin/connverifier capacity -node @alice.invite -hold 10000 -rate 500 -heartbeat 30s
./bin/connverifier capacity -node @alice.invite -hold 1000 -duration 1h -yes
```

`check` 先向每个地址族的默认网关在 5 秒内发 100 个探测——ICMP 回显，网关不回 ICMP 时改用 TCP 53、80 或 443
端口的握手——向每个解析器在 2 秒内发 20 个查询，再在 UDP 和 TCP 上各发每秒 50 个小包，持续 20 秒（`-rate`、`-duration`），再用 TCP
分三段把路径跑满，每段至多 20 秒（`-load-time`），然后用 QUIC 再跑同样的三段，最后单发 UDP，每个方向 10 秒，
由节点搜出这条路最多送得到多少。一段的数值稳定了就结束，
所以流量随线路速率增长。节点检查在 100 Mbit/s 下约用 1–2 GB，1 Gbit/s 下 10–20 GB，每段每个方向至多
25 000 MB（`-load-mb`）；其中 UDP 跑满在 1 Gbit/s 下每个地址族约 2 GB。开跑前先说明最多会用掉多少流量并请你确认，和 `capacity` 一样。UDP 探测出现之前
建的邀请串里没有 UDP 端口，这时 UDP 那一项报 `UNSUPPORTED`；不支持负载的旧节点或邀请串，几项负载
都报 `UNSUPPORTED`，节点不提供 QUIC 时 QUIC 那一项报 `UNSUPPORTED`，没开 UDP 速度测试端口时 `udp-load` 报 `UNSUPPORTED`。`-only` 只跑列出的检查——
`-only udp-baseline` 就是单跑 20 秒的空闲部分——其余报 `SKIP`；两项基线是同一次并排测量，选哪一项都两项一起跑。
没有邀请串时 `check` 只跑网关和 DNS 两项，要节点的几项报 `SKIP`。公共测速与外部工具要点名才跑（见[下文](#公共测速与外部工具)），
摘要里不列没点名的那几项，只用一行列出它们的开关。

在基线和负载之间，每个地址族的 NAT 测试用几秒、几十个小包：`pmtu` 搜两个方向的最大包，`nat` 从新开的端口发往节点的几个 UDP 端口，
再等节点发回的探测包。要判断 NAT 对另一个目的地址是否区别对待，节点要有第二个地址（`serve -listen-alt`）；没有时那一半报「不知道」。
另有两项要点名才跑，并在确认时说明：`-inbound` 在一个端口上监听至多 10 秒，让节点回连，看从外面能不能连进来（`-inbound-port N` 用来验某个转发）；
`-lan` 问路由器是否支持 UPnP、NAT-PMP、PCP 和它的外部地址，由此看出它外面还有没有一层 NAT（比如运营商的 CGN）。它只问，从不建或删端口映射。

邀请串同时有 IPv4、IPv6 地址时，每项检查在两族上各跑一次，一族跑完再跑另一族，IPv4 在先；每族各出一行，不合并。
所以整次检查的时间和流量都翻倍，确认时报的流量按两族合计。`-family 4` 或 `-family 6` 只跑一族。本机到节点没有那一族的路由，
那一族报 `SKIP`；哪一族都没有路由时，要节点的检查报 `ERROR`。有路由却连不上节点，那一族报 `ERROR`，另一族照跑。

```bash
./bin/connverifier check -node @alice.invite
./bin/connverifier                 # 在终端里：同一个检查
```

在终端里不带任何命令，`connverifier` 就跑 `check`（在 Windows 上双击则打开[浏览器界面](#在浏览器里用)）。手头没有邀请串时（`CONNVERIFIER_NODE` 没设、也没有记住的），
它请你粘贴一段，并问要不要记住——记在一个只有你能读的文件里，`connverifier forget` 删掉它。各个命令都一样：
`-node` 与环境变量排在记住的邀请串之前。

`check -detail` 的节选：

```
UDP 往返时延与丢包：注意（WARN）
节点：192.0.2.10:7443 · IPv4 · UDP
观测
  发出的探测：1000
  丢失（未按时收到回包）：21
  丢包率：2.1%（95% 区间 1.38–3.19%，1000 个样本）
  去程丢失：10
  回程丢失：11
  往返时延 p50：34 ms（979 个样本）
推断
  - 没有按时收到回包的探测：21 个，其中迟到的：1 个。
```

`ports` 向节点的每个 TCP 端口和每个 UDP 端口（或 `-ports` 列出的那些）各发探测，报告哪些端口探测到得了、
也回得来，其余是怎么不通的：被拒、被滤、被路上的设备代答，UDP 还分去程丢和回程丢。按地址族依次跑，先 TCP 后 UDP；
只说端口通不通，不说好不好。每个探测都在你的路由器里占一条连接状态，所以它是压力项：自己控速（`-rate`，每秒 400 个；
`-states`，同时至多 4000 条状态），节点上的对照端口不回应时就暂停，开跑前像 `capacity` 一样先确认。端口大多通时全部端口
每族约二十分钟，大多被丢时更久。有的运营商条款限制端口扫描；`ports` 只探邀请串里的那个节点。

节点要为它配好，且得是 Linux：主机的其余端口由 `serve -print-ports-rules` 打印的 nftables 规则转到节点的端口检查套接字上。
主机上别的服务都要列进 `-ports-exclude`（默认 `22`）——漏掉的服务在规则装着时就收不到连接；云厂商的防火墙要放行全部 TCP
与 UDP 端口，否则那些端口会被测成不通：

```bash
./bin/connverifier serve -listen-ports :7445 -ports-exclude 22 -print-ports-rules > ports.nft
sudo nft -f ports.nft        # 撤掉：sudo nft delete table inet connverifier_ports
./bin/connverifier serve -listen-ports :7445 -ports-exclude 22
./bin/connverifier ports -node @alice.invite
```

`connverifier stability` 盯着到节点的这条路跑一段时间——默认 32 分钟，`-duration` 最长 24 小时，每族每小时每方向约 4 MB，
所以不用确认。它回答两件事。一是空闲多久会断：几条连接和几个 UDP 映射建好后什么都不发，节点在静默 15 秒到一小时之后各发一个包过来，
结果把超时夹在「活过的最长静默」和「没活过的最短静默」之间，并按前者的 0.8 倍建议心跳间隔。二是这段时间里出过什么事：每秒 5 个 STAMP 包、
四条带心跳的长连接、每分钟问一次节点看到的地址，按 10 秒一段列出到不了节点、丢包或时延变差、连接掉线、公网地址或出口变了的时刻与长短。
它还据空闲超时判「挂长连接」行不行，和 `check` 判视频会议、游戏一样。结果边跑边写盘，中途崩溃也读得回来：

```bash
./bin/connverifier stability -node @alice.invite -duration 2h
```

`check`、`capacity`、`ports` 和 `stability` 都在 stderr 显示进度，终端里一行原地刷新，重定向时每项开始和结束各写一行。
各命令结束时结果写到 stdout：默认是一份白话摘要，
加 `-detail` 是全部指标，`-format json` 则输出 JSON。`check` 的摘要：

```
ConnVerifier · 2026-01-02 03:04 · 用时 4 分 12 秒 · 节点 example

IPv4，到节点 example
  视频会议：勉强（丢包 2.1%）
    有人同时下载时：勉强（往返 p95 190 ms，时延多出 160 ms）
  联机游戏：不行（丢包 2.1%）
    有人同时下载时：不行（往返 p95 190 ms，时延多出 160 ms）
  大文件下载：勉强（下行 93.5 Mbit/s）

各项
  默认网关（IPv4）：注意，往返 1.61 ms，丢包 4%
  UDP 往返与丢包（IPv4）：注意，往返 34 ms，丢包 2.1%
  TCP 跑满（IPv4）：注意，下行 93.5 Mbit/s，上行 ≥ 19.9 Mbit/s；上传时本机还有别的流量
  ……

要知道的
  - 走 Wi-Fi 出去的流量：无线这一段的时延与丢包都算在结果里。
  - 用节点数据得出的结论只对到该节点的路径成立。……
```

对着节点的 `check` 按地址族各说一遍：到这个节点的路上，视频会议、联机游戏、大文件下载行不行，
由哪些量决定：判「行」也给出丢包与往返；前两样分线路空闲时与被占满时，占满时按起决定作用的那个阶段说成「有人同时下载时」这样的场景。到节点的往返时延是其中一个量，节点离得远，光这一项就过不了线
（[各条线与出处](docs/methods/uses.md)，英文）。

某个地址族没有可用的节点 TCP 下行值时，「大文件下载」按 ndt7、Cloudflare、LibreSpeed 的顺序取第一个确切的下行值。
如果拿到的都只是下限，就取同一顺序里的第一个。下限达到 100 Mbit/s 就能判「行」，低于这条线只能报「没法判」。
结论只对到那台服务器的路径成立。视频会议和联机游戏仍需要节点。

`capacity -detail` 其中一项的节选：

```
TCP 连接上限：通过（PASS）
节点：192.0.2.10:7443 · IPv4 · TCP
节点自报
  名称：tokyo-test
  批给的额度：20000 条连接 · 每秒新建 200 条 · 时长 60 min · 空闲 1 min
观测
  最多同时：640
  拨号：663
  建成：640
  握手超时：16
  不可达：5
  被重置或拒绝：2
  加压用时：12 s
  回显往返时延 p95：36.3 ms（1920 个样本）
推断
  - 到 640 条时路上不再接纳新连接，已建的都还在：这是这条路此刻剩给这台主机的条数（家用路由器或运营商的连接表）。
```

结果里写出到节点的路由走哪类接口：Wi-Fi、有线、隧道、PPP 或其他，走 Wi-Fi
或隧道时加一条注记（[怎么判断的](docs/methods/README.md#this-host)，英文）。

文本语言跟随 `LC_ALL`、`LC_MESSAGES` 或 `LANG`，三个都没设时跟随 macOS 或 Windows 设置里的首选语言，
支持中文和英文；`C` 与 `POSIX` 区域用英文，
其余一律用中文；`-lang en` 或 `-lang zh-CN` 可以覆盖。每个状态和数字是什么意思、什么时候不该信，见
[docs/methods](docs/methods/README.md)（英文）；节点协议见 [docs/protocol.md](docs/protocol.md)。

`check`、`capacity`、`ports`、`stability` 每跑一次，还把完整结果（同一份 JSON）存成一个只有本人能读的文件：Linux 在
`~/.local/state/connverifier/results`（设了 `$XDG_STATE_HOME` 就在它下面），macOS 在
`~/Library/Application Support/connverifier/results`，Windows 在 `%LocalAppData%\connverifier\results`。
只留最近 200 份；加 `-no-save` 就不存——不在终端里跑、又要测 M-Lab 或 LibreSpeed 公共服务器时例外，这时 `-no-save`
会被拒绝（退出码 2），因为这两家的每日次数要从这些文件里数。结果里有节点的地址和节点看到的本机公网地址。
`connverifier report` 把最近一份重新打印出来，`report 文件` 打印另一份，可以是摘要、`-detail` 或
`-format json`；`report -list` 列出存着的各份。`stability` 还另存一个同名目录，放边跑边写的窗口和事件；
没跑完的那次在列表里标「中断」，`report` 能把写到盘上的部分重放出来。

`connverifier share` 把一份存下的结果（最近一份，或指定的文件）打印成可以交给别人的样子：节点的地址和名字换成
`node-1`，节点看到的本机地址去掉，报错文字里的地址、网卡硬件地址和主目录路径里的用户名都拿掉。
测速服务器的地点、ndt7 的测试 UUID、LibreSpeed 的服务器名和赞助方、Ookla 的结果链接也会去掉。默认打印摘要，
`-format json` 与 `-o 文件` 得到一份文件。时间和各项测得的值都保留；每次开始时相对 UTC 的偏移不保留，时区能缩小本机所在的范围。

全部走旗标。`check`：`-node`、`-only`、`-family`（两族）、`-rate`（50）、`-duration`（20s）、`-dial-timeout`（5s）、
`-load-interval`（1s）、`-load-time`（20s）、`-load-mb`（25000）、`-mlab`、`-ndt7-server`、`-cloudflare`、`-librespeed`、`-librespeed-server`、
`-ookla`、`-iperf3`、`-inbound`、`-inbound-port`、`-lan`、`-format`、`-detail`、`-no-save`、`-fail-on`、`-lang`、`-yes`。`capacity`：`-node`、`-only`（两项）、`-family`（两族）、`-max`（20000）、`-rate`（200）、`-local-addr`、`-dial-timeout`（5s）、
`-hold`（0＝找上限），以及只配 `-hold` 用的 `-heartbeat`（30s）、`-io-timeout`（5s）、`-min-backoff`（500ms）、`-max-backoff`（1m）、
`-duration`（0＝直到中断）、`-log-drops`；`-format`（text）、`-detail`、`-no-save`、`-fail-on`、`-lang`、`-yes`。`ports`：`-node`、`-only`（两项）、
`-family`（两族）、`-ports`（全部）、`-rate`（400）、`-states`（4000）、`-dial-timeout`（5s）、`-format`、`-detail`、`-no-save`、`-fail-on`、`-lang`、`-yes`。`stability`：`-node`、`-only`（三项）、
`-family`（两族）、`-duration`（32m）、`-dial-timeout`（5s）、`-format`、`-detail`、`-no-save`、`-fail-on`、`-lang`。`report`：`-list`、`-detail`、`-format`、`-lang`。`share`：`-o`、`-detail`、`-format`、`-lang`。`compare`：`-node`、`-family`（两族）、`-days`（0＝全部已存结果）、`-format`、`-lang`。`serve`：
`-listen`（:7443）、`-listen-udp`（同 `-listen`）、`-listen-quic`（`-listen` 的端口 + 1；`off` 关闭）、
`-quic-port`（经端口映射时）、`-listen-udpstp`（`-listen` 的端口 + 2；`off` 关闭）、`-udpstp-port`（经端口映射时）、`-state-dir`、`-max-conns`（20000；macOS 上至多为它每个程序的网络流上限减 1664，默认 8336）、
`-max-sessions`（64）、`-max-load-sessions`（1）、`-log-connections`、`-listen-ports`（关）、`-ports-exclude`（22）、
`-print-ports-rules`、`-listen-alt`（无；本机每个地址族的另一个地址，供 NAT 测试用，端口不写就用 `-listen` 的端口 + 3；IPv6 的那个加地址时带 `preferred_lft 0`，让本机仍从主地址发包）。`invite create`：`-label`、`-addr`（可重复）、
`-udp-port`（第一个 `-addr` 的端口）、`-max-sessions`（2）、`-max-connections`（20000）、
`-max-dial-rate`（1000）、`-max-stamp-rate`（100）、`-max-duration`（24h）、`-max-idle`（1h）、
`-max-load-mb`（10000）、`-max-load-mb-per-day`（100000）、`-max-load-connections`（48）、`-max-port-rate`（500）。

两端都不开 TCP keepalive：keepalive 会不断刷新 NAT 映射，那样测出来的结果永远是「NAT 很稳」。

### 高峰对比其他时段

`connverifier compare` 把本机存下的结果并排起来：每条到节点的路径，周一至周五当地时间 19:00–23:00
开始的那些次（美国、澳大利亚和中国的宽带测量项目都以此为高峰），对比其余所有时段。用途读的每个量
（丢包、往返时延、高出最小值的时延、上下行带宽，空闲与占满时各一份）都给出两组的中位数和范围、相差多少、
这个差是否超出每次测量本来就有的起伏，以及差别跨过了哪些用途的好坏线。每组至少要 5 次，十来个量一起比时
大约要 6 次。经 Wi-Fi 和经网线的分开比，只知道下界的带宽不算。它不发任何流量；方法见
[docs/methods/compare.md](docs/methods/compare.md)（英文）。

它不替你安排时间。请在每个时段里随机取一个时刻重跑检查，这样一次结果代表的是整个时段，而不是那一分钟。
只跑基线（`-only udp-baseline`）只有几百 KB；完整的 `check` 要几 GB，还算进邀请串的每日负载额度，一周跑几次即可。
不在终端里跑时，用 `-yes` 确认负载。下面这个脚本（这里存为 `~/bin/recheck`）先等一段不超过给定秒数的随机时间，再跑检查：

```sh
#!/bin/sh
sleep $(( $(od -An -N2 -tu2 /dev/urandom) % ${1:-3300} ))
exec connverifier check -node @"$HOME/alice.invite" -only udp-baseline -yes >/dev/null
```

用 cron 的话，工作日晚上两次、白天两次，每次都落在所写时刻之后的一小时里：

```cron
0 19,21 * * 1-5  $HOME/bin/recheck 3300
0 10,15 * * *    $HOME/bin/recheck 3300
```

launchd 用 `StartCalendarInterval` 跑同一个脚本。systemd 的用户定时器不用脚本：`OnCalendar=Mon..Fri 19:00`
加 `RandomizedDelaySec=3h50m`，检查会在 19:00 到 22:50 之间的任意时刻开始。Windows 任务计划程序里，给触发器设
「随机延迟任务时间」，运行 `connverifier.exe check -node @%USERPROFILE%\alice.invite -only udp-baseline -yes`。

### 在浏览器里用

`connverifier ui` 在本机起一个页面并用浏览器打开；在 Windows 上双击 `connverifier.exe` 也是这样。
页面上能安排 `check`，另一页是 `capacity` 和 `ports`，开跑前的告知与确认和命令行一样。测的时候逐项显示进度和实时速率；
测完打开结果：先是视频会议、联机游戏、大文件下载各一句结论，再是每项检查一行，点开能看全部指标，
最后可以复制或下载脱敏的分享版。结果存在命令行存的同一个地方，两边都看得到对方存的。

页面只在 127.0.0.1 上，程序开着才有。地址里带一把每次启动都换的钥匙，所以要用程序打出来的那个地址打开
（`-no-browser` 只打地址、不开浏览器）。关掉程序的窗口或按 Ctrl+C 就退出；这时还在测的那一次可能来不及保存。

### 公共测速与外部工具

在终端里跑 `check`，没有邀请串、没给 `-only`、也没点名 ndt7 时，会单独问这一次要不要用 M-Lab，并告诉你它会公开什么。
不带命令启动也一样。答 `y` 就测，直接回车就跳过，其他检查照跑。单给 `-yes` 不算同意这项测试。
有邀请串时要主动选 ndt7。Cloudflare、LibreSpeed 和两个外部工具都要点名才跑。点名的测试合在一次负载确认里。
标准输入不是终端时，既要点名，也要加 `-yes`。

M-Lab 会按 CC0 永久公开你的公网 IP、测试时间和测量值。Cloudflare 把测试记在令牌所属账号下，连到的各台服务器都能看到你的来源地址。
各家收到什么、分享版留下什么，见[隐私说明](PRIVACY.md)。

表里的流量是一个地址族上下行的合计。两族都能测时先测 IPv4，`-family 4` 或 `-family 6` 可指定一族。
Ookla 自己选地址族，整次只跑一次。

| `check` 开关 | 测到哪里、怎么测 | 1 Gbit/s 线路的流量 |
|---|---|---|
| `-mlab` | 由 Locate 找附近的 M-Lab 服务器，ndt7 每个方向一条 TCP 连接，至多 13 秒。 | 至多约 3250 MB，每族负载上限 6000 MB |
| `-ndt7-server URL` | 直接测指定的 `ws://` 或 `wss://` 服务器，跳过 Locate，与 `-mlab` 互斥。 | 同 `-mlab` |
| `-cloudflare` | 用四条并行连接测到 Cloudflare，Network Quality 账号令牌从 `CONNVERIFIER_CLOUDFLARE_TOKEN` 读。 | 约 3125 MB |
| `-librespeed` | 从公共列表里挑往返最快的服务器，下行六条连接，上行三条。 | 约 3125 MB |
| `-librespeed-server URL` | 直接测指定的 `http://` 或 `https://` 后端目录，跳过公共列表。 | 同 `-librespeed` |
| `-ookla` | 调本机装的 Ookla Speedtest CLI，首次使用要先自己运行 `speedtest` 接受条款。 | 由 Ookla 决定，整次通常 1–2 GB |
| `-iperf3 HOST[:PORT]` | 调本机的 iperf3 测指定服务器（默认端口 5201），先上传 10 秒，再下载 10 秒。 | 约 2500 MB |

Cloudflare、LibreSpeed 每个方向跑 10 秒，在途的上传最多再给 5 秒。这两项和外部工具都没有本工具设的字节上限，
Cloudflare 的令牌额度用完会停。LibreSpeed 在确认后才从公共列表里选服务器，选中的服务器名和赞助方记在本机结果里。

上表的开关会把相应测试加进来，即使 `-only` 列的是其他检查。也可以在 `-only` 里写
`ndt7`、`cloudflare`、`librespeed`、`ookla`、`iperf3`。点名 Cloudflare 仍要给令牌，点名 iperf3 仍要给服务器。

非交互运行时，M-Lab 和 LibreSpeed 公共服务器各有独立的限额，滚动 24 小时内各至多 4 次。
次数从本机存下的结果里数，每测一个地址族算一次。交互测过的和失败的也算，跳过的和自定服务器不算。
这两项只要有一项会跑，就必须存结果，加 `-no-save` 会以退出码 2 结束。交互运行时本机不限次，M-Lab 要求交互测试每天至多 40 次。

用 cron 时要自行打散启动时间。下面的 crontab 每天在 03:00 到 04:00 之间测一次，`connverifier` 需在 cron 的 `PATH` 里。

```cron
SHELL=/bin/bash
0 3 * * * sleep $((RANDOM * 3600 / 32768)) && connverifier check -only ndt7 -yes
```

### 在中国大陆

从中国大陆测这三家公共设施，测到的路径包含出境链路。截至 2026 年 12 月，M-Lab 在大陆没有站点，邻近的在香港、台北和东京。
Cloudflare 的测速域名在大陆时通时断，LibreSpeed 公共列表上最近的服务器在东京。

想测境内的宽带，可以在国内云主机或熟人的宽带上起一个节点。云主机先碰到带宽上限时，测出来的就是云主机的限速，看不出宽带还能有多快。
本机装了 Ookla CLI，`-ookla` 可以自动选到国内运营商的服务器，不过 speedtest.net 在大陆也时通时断。
手上有允许程序访问的国内 LibreSpeed 服务器，可以用 `-librespeed-server` 直接指定。

## 能力边界

- **公共测速只测到选中的那台服务器。** 三家的连接数和时长不同，数值不能直接比较。ndt7 每个方向只有一条 TCP 连接，可能跑不满线路。
- **外部工具的数值按原工具转述。** 本工具不验证 Ookla 或 iperf3 的测法，也不用它们判断三种用途。Ookla 自己选地址族，`-family` 对它无效。
- **NAT 行为是整条路叠加的结果。** 本机防火墙、路由器、运营商的 CGN 都算在内；RFC 5780 也提醒，测试只反映 NAT 当时对那台服务器的表现。
  TCP 的映射可能和 UDP 不同，只记 TCP 是否保持端口号。
- **ICMP「太大」只在部分系统上看得到。** Linux 看得到，macOS 与 Windows 暂时看不到。看不到时，丢掉的大包只记「未能证明」，不判黑洞。
- **两个方向都无声丢大包的路，TCP 也会坏。** 除非路上有设备改小 TCP 的 MSS，到节点的 TLS 连接建不起来，要节点的检查报 `ERROR`，而不是给出一个大小。
- **UDP 容量是单流、到一个节点的。** `udp-load` 只发一条流，IP 包至多 1250 字节；约 1 Gbit/s 以上本机或节点可能先到头，
  那时报的是下限。它的数值在受控链路上验到 1 Gbit/s，并与参考实现在同一条链路上对过；真实线路只验过一条，在 500 Mbit/s 以下。
  `quic-load` 的 goodput 是 QUIC 自己的拥塞控制跑出来的，比 TCP 低不能证明网络在限 UDP。
  没有 STUN、没有 DNS；时延只有往返，从不报单向。容量与 goodput 都是到一个节点的：瓶颈是你的宽带还是节点机房的上行，不作判定。
- **节点的机房可能把 UDP 速度测试当成攻击。** 下行时节点向你灌 10 秒 UDP，最高到线路速率；有的机房会过滤或标记
  服务器发出的这种突发。`serve -listen-udpstp off` 关掉这项测试，`udp-load` 就报 `UNSUPPORTED`。
- **小节点自己可能就是 `udp-load` 量到的上限。** 虚拟服务器的网卡每秒可能只发得出几万个包——实测一台 2 vCPU 的服务器约 4.8 万个，
  按测试用的包约 460 Mbit/s——这时下行报成下限。上行时节点要 7 MiB 的接收缓冲：以 root（或带 `CAP_NET_ADMIN`）运行就拿得到，
  否则 Linux 只给到 `net.core.rmem_max`，常见是 208 KiB，上行超过约 200 Mbit/s 就可能报成下限；`sysctl -w net.core.rmem_max=8388608` 能放开。
- **macOS 上 QUIC 会先卡在 Mac 自己身上。** macOS 把收到的 UDP 一个包一个包地交给 socket，
  每条 QUIC 连接一个 socket 时，内核给 `quic-load` 封了顶，多出来的排在内核里：测过的那台 Mac 约 1.4 Gbit/s，旧一些的会更低。
  路径更快时，QUIC 的 goodput 是 Mac 的上限，跑满时延里也多出几十毫秒这段排队；同一次检查里
  对照 `tcp-load` 看出这种情形时，`quic-load` 会加一条注记。`tcp-load` 不受影响。
- **端口检查只说通不通。** 端口要么到得了要么到不了，各端口的时延、丢包和限速都不测。被节点那一侧拦掉的端口（没放行的云防火墙）
  和被路上拦掉的看起来一样；按内容过滤的设备对真实应用的处理也可能和对探测不同。
- **JSON 的 schema 还是 `v0`。** 不同构建之间仍可能变；要解析就固定一个构建，别解析文本。
- **退出码默认不评判网络质量。** 0 表示跑完了，不管各项状态如何；1 表示有检查没拿到有效
  测量（状态 `ERROR`，比如节点连不上），或工具自己出错；2 表示什么都没跑：参数不对，或
  没有确认。加 `-fail-on WARN,FAIL,INVALID`（三个里任选），跑完的运行里只要有一项检查或一条用途结论
  落在点到的状态上，就退出 3。
- **悄悄的掉线要靠心跳发现。** 关闭和重置一到就能看见，但被 NAT 悄悄遗忘的连接要等心跳
  没有回应才发现，这类掉线的存活时长是上界。
- **本机上限会框住结果。** 一条连接占一个文件描述符；单个源地址对同一个目标只有约 28000 个
  临时端口（macOS 与 Windows 约 16000）。macOS 还限制一个程序同时持有的网络流（默认 10000，
  sysctl `net.necp.max_flows_per_client`），所以在 Mac 上连接数或 UDP 映射只数到约 9870。客户端上限低于目标，或拨号因此失败，结果会标成
  `INVALID`，而不是当成网络的上限报出来。
- **本机别的流量会算，别的设备的不会。** 在 Linux、macOS 和 Windows 上，检查会读出口网卡的字节计数，
  报出除自己以外还有多少流量经过；负载某个方向上它超过检查自身流量的一成，那个方向的 goodput
  就按下限报。检查自己的流量宁可多算，所以到六分之一左右（Windows 上五分之一）也可能报不出来，双向同时跑时最明显。
  同一网络里其他设备的流量，在这台机器上看不到。

## 与上游的区别

本仓库 fork 自 [codeberg.org/woq/ConnVerifier](https://codeberg.org/woq/ConnVerifier)。
我在它基础上加的是：单个 `connverifier` 程序与测试、带邀请串和逐张配额的鉴权节点协议、
RTT 百分位、掉线归因、带抖动的指数退避重连，以及给无人值守长跑用的 `-duration`。

## 安全

- **邀请串等同于密码。** 谁拿到它，谁就能在那张邀请串的额度内使用节点。私下发送；
  用 `invite revoke` 吊销。
- **节点只接待持邀请串的人。** 10 秒内完不成 TLS 或有效票据的连接会被断开，每个地址同时
  只能挂几条这样的连接。节点从不替客户端去连别处；UDP 探测只回应用活会话密钥签过名的包，
  回包不比来包大。
- **端口检查会让节点主机的每个端口都开着。** 规则装上之后，谁来都能在任何端口上完成握手；只有用活会话的密钥签名的探测才有回答。
  只在主机别的服务都列进了 `-ports-exclude` 的机器上装。
- **客户端会核对节点的密钥。** 邀请串钉住了节点公钥；节点出示别的密钥，客户端在发出令牌
  之前就会拒绝。
- **节点能看到你的公网地址**——你连的任何服务器都能。结果会在本地记下它，但结果里永远不含
  邀请串。

完整的威胁模型见 [docs/threat-model.md](docs/threat-model.md)。
各项检查的数据去向和分享版保留的内容见[隐私说明](PRIVACY.md)。

## 许可证

MIT —— 见 [LICENSE](LICENSE)。版权行写的是「2025 woq」，即上游作者。
