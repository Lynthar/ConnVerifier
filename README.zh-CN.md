# ConnVerifier

[![license](https://img.shields.io/github/license/Lynthar/ConnVerifier)](LICENSE)

一个 Go 程序：维持上万条空闲 TCP 长连接，测定 NAT 在空闲多久后丢弃映射，并给出 RTT 百分位与连接中断归因

[English](README.md) | 简体中文

> **开发中。** 下文所述功能均已实现并通过测试，但**尚未发布 release**，目前只能从源码构建。

运营商和家用路由器都维护一张连接表，超出容量或空闲过久的连接会被静默丢弃。本工具用于测量连接表能容纳多少条连接、连接空闲多久后会被丢弃。
使用方式是在自行管理的服务器上运行一个**节点**，并向需要测量的人发放**邀请码**。`connverifier capacity`
先逐步增加到节点的 TCP 连接，再逐步增加 UDP 映射，直至路径不再接纳新的连接或映射，确认其中仍保持的数量，并判定限制来自路径、本机还是节点。
指定 `-hold N` 时改为维持 N 条连接、以小流量心跳保活，报告其中多少条存活、存活了多长时间；
每一次连接中断都归因为静默超时、被关闭、被重置，或节点说明原因后关闭。节点已满时会明确告知，
结果中也会注明该上限来自节点，而非用户的网络。

`connverifier check` 首先测量本机到默认网关（IPv4、IPv6 各一组）和到每个 DNS 解析器的往返时延，这部分不需要节点。提供邀请码时，再在到节点的路径上同时测量 UDP 与 TCP 的往返时延及其变化，以及 UDP 丢包；
无需两端时钟同步即可将丢包区分为去程与回程。随后先用 TCP、再用 QUIC（HTTP/3）使路径满载（下行、上行、双向），
分别报告有效吞吐量，以及满载时上述往返时延的增幅；响应度按 IETF 草案 `draft-ietf-ippm-responsiveness` 的定义给出。
最后单独用 UDP 使路径满载，两个方向各测一次，按 RFC 9097 的定义报告 IP 层容量，所用报文遵循 RFC 9946。
在每个地址族上，它还测定到节点和来自节点两个方向可通过的最大包长、更大的包是收到「包过大」通知还是被静默丢弃，
以及路径上的 NAT 如何改写和过滤 UDP，并据此说明从本网络能否建立 P2P 直连。

没有节点时也可以测量带宽：在终端中运行默认检测时，会先询问是否测量到 M-Lab 的带宽。也可以指定 Cloudflare 或 LibreSpeed，
或将本机安装的 Ookla Speedtest CLI 和 iperf3 的结果纳入同一份报告。用法见[公共测速与外部工具](#公共测速与外部工具)。

如不使用命令行，`connverifier ui` 会在本机浏览器中打开一个页面，提供相同的检测；在 Windows 上双击程序即以此方式打开（见[在浏览器中使用](#在浏览器中使用)）。

本工具为单个程序。依赖包括 Go 项目自身的 `golang.org/x/term`、`golang.org/x/sys`、`golang.org/x/crypto` 与
`golang.org/x/net`，以及用于 QUIC 的 [quic-go](https://github.com/quic-go/quic-go) 和用于 ndt7 的
[`github.com/coder/websocket`](https://github.com/coder/websocket)。

## 安装

目前尚未发布 release；在此之前请[从源码构建](#从源码构建)。

每个 release 为每个平台提供一个压缩包，名为 `connverifier_<版本>_<平台>`：Windows 为
`.zip`，其余平台为 `.tar.gz`。压缩包内含程序本身、程序的许可证，以及编译进程序的代码的许可证。
随同发布的还有 `SHA256SUMS`、一份 SBOM 和 `connverifier_<版本>_attestations.jsonl`；
后者证明每个压缩包均由本仓库的发布工作流从打标签的提交构建而成。

| 平台 | 压缩包 |
|---|---|
| x86-64 上的 Linux | `linux_amd64` |
| 64 位 ARM 上的 Linux | `linux_arm64` |
| 支持 VFPv3 及以上的 32 位 ARM（Cortex-A7 及之后的多数型号）上的 Linux | `linux_armv7` |
| 较早的 32 位 ARM 上的 Linux | `linux_armv5` |
| 大端 MIPS 上的 Linux | `linux_mips` |
| 小端 MIPS 上的 Linux | `linux_mipsle` |
| Windows 10 及以上 | `windows_amd64`、`windows_arm64` |
| macOS 13 及以上 | `macos_amd64`（Intel）、`macos_arm64`（Apple 芯片） |

两个 MIPS 版本和 `linux_armv5` 不需要浮点运算单元。若 `linux_armv7` 启动时即提示 CPU 不支持
VFPv3，请改用 `linux_armv5`。

### 核对下载的文件

将 `SHA256SUMS` 和证明文件与压缩包一并下载，然后执行：

```bash
sha256sum -c --ignore-missing SHA256SUMS            # macOS：shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify connverifier_<版本>_linux_amd64.tar.gz \
  --repo Lynthar/ConnVerifier --bundle connverifier_<版本>_attestations.jsonl
```

第二条命令需要安装 [GitHub CLI](https://cli.github.com/)，但不需要 GitHub 账号；它核验的是记录在
Sigstore 公开透明日志中的签名。release 一经发布即不可更改。

### 在 macOS 与 Windows 上首次运行

程序未经 Apple 或微软签名。

- **macOS**：用 `curl` 下载的文件可直接在终端中运行。通过浏览器下载的文件会被 Gatekeeper 阻止：
  在「系统设置 › 隐私与安全性」中点击「仍要打开」，或运行
  `xattr -d com.apple.quarantine connverifier`。

  ```bash
  curl -LO https://github.com/Lynthar/ConnVerifier/releases/download/<版本>/connverifier_<版本>_macos_arm64.tar.gz
  tar -xzf connverifier_<版本>_macos_arm64.tar.gz
  ./connverifier
  ```

- **Windows**：从 PowerShell 或命令提示符启动可直接运行。通过浏览器下载、用 Windows 自带的
  「全部解压缩」解压后双击运行时，SmartScreen 会提示「Windows 已保护你的电脑」：点击「更多信息 ›
  仍要运行」。使用不传递下载标记的工具解压（如默认设置下的 7-Zip）时，双击即可运行，不会出现提示。
  Windows 11 启用智能应用控制时会直接阻止该程序，此时请从源码构建。

### 在 OpenWrt 路由器上

在路由器上运行时，测量结果不受 Wi-Fi 影响。程序约 14 MB，超过小型路由器闪存的剩余空间，
因此应放在位于内存中的 `/tmp` 下运行，用完后删除；检测运行时另需约 30 MB 内存。128 MB 内存的路由器
可同时容纳两者，64 MB 的不一定。根据 `/etc/openwrt_release` 中的 `DISTRIB_ARCH` 选择压缩包：

| `DISTRIB_ARCH` | 压缩包 |
|---|---|
| `x86_64` | `linux_amd64` |
| `aarch64_…` | `linux_arm64` |
| 含 `vfpv3`、`vfpv4` 或 `neon` 的 `arm_…` | `linux_armv7` |
| 其他 `arm_…` | `linux_armv5` |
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

### 复现 release

release 的压缩包仅取决于提交：从标签重新构建，得到的文件逐字节相同。`go run ./scripts/release`
使用其固定的 Go 版本构建（本机没有该版本时 `go` 命令会自动下载），工作区存在改动或未跟踪的文件时拒绝运行。

```bash
git clone https://github.com/Lynthar/ConnVerifier.git
cd ConnVerifier
git checkout <版本>
go run ./scripts/release
diff dist/SHA256SUMS /path/to/the/release/SHA256SUMS
```

### 从源码构建

需要 Go 1.26 或更高版本：

```bash
go install github.com/Lynthar/ConnVerifier/cmd/connverifier@latest
```

或克隆仓库后自行构建：

```bash
git clone https://github.com/Lynthar/ConnVerifier.git
cd ConnVerifier
go build -o bin/connverifier ./cmd/connverifier
```

## 用法

在服务器上启动节点，并为每位测量者各创建一个邀请码。节点只开放一个 TCP 端口（默认 7443），
所有 TCP 流量都经由该端口；UDP 探测在相同端口号上应答，QUIC 使用下一个 UDP 端口（7444），UDP 速率测试再使用下一个（7445）。防火墙须放行以上四项：

```bash
ulimit -n 20480
./bin/connverifier serve -max-conns 20000
./bin/connverifier invite create -label alice -addr <服务器IP>:7443 > alice.invite
```

首次运行 `serve` 或 `invite` 时，会在用户配置目录下生成节点密钥（可用 `-state-dir` 更改位置）。
`invite list` 列出邀请码，`invite revoke -label alice` 撤销指定的邀请码。

在待测网络中的机器上，将邀请码提供给 `capacity`：从文件读取或通过 `CONNVERIFIER_NODE`
环境变量传入，邀请码便不会留在 shell 历史中。对邀请码中的每个地址族（IPv4 在先），它依次测定 TCP 连接数和 UDP 映射数的上限（每项至多 2 万），
两项之间等待 4 分钟，以便路由器清除上一项的表项；两个地址族共约 20 分钟。开始前会先说明将执行的操作并请求确认，
因为占满连接表可能导致同一网络中的其他设备断网，测量结束后的几分钟内也可能如此；`-yes` 跳过确认，标准输入不是终端时必须指定：

```bash
ulimit -n 20480
./bin/connverifier capacity -node @alice.invite
./bin/connverifier capacity -node @alice.invite -only tcp-capacity -family 4 -max 5000 -yes
./bin/connverifier capacity -node @alice.invite -hold 10000 -rate 500 -heartbeat 30s
./bin/connverifier capacity -node @alice.invite -hold 1000 -duration 1h -yes
```

`check` 首先在 5 秒内向每个地址族的默认网关发送 100 个探测（ICMP 回显；网关不应答 ICMP 时改用 TCP 53、80 或 443
端口的握手），在 2 秒内向每个解析器发送 20 个查询；然后在 UDP 和 TCP 上各以每秒 50 个小包的速率发送 20 秒（`-rate`、`-duration`）；
再用 TCP 分三个阶段使路径满载，每个阶段至多 20 秒（`-load-time`），之后用 QUIC 执行同样的三个阶段；最后单独发送 UDP，每个方向 10 秒，
由节点搜索该路径可传送的最大速率。各阶段在数值稳定后即结束，因此流量随线路速率增长。
需要节点的检测项在 100 Mbit/s 线路上约消耗 1–2 GB 流量，在 1 Gbit/s 线路上约 10–20 GB，每个阶段每个方向至多
25000 MB（`-load-mb`）；其中 UDP 负载在 1 Gbit/s 下每个地址族约 2 GB。与 `capacity` 相同，开始前会说明至多消耗的流量并请求确认。
在支持 UDP 探测之前创建的邀请码不含 UDP 端口，此时基线中的 UDP 检测项报告 `UNSUPPORTED`；节点或邀请码版本较旧、不支持负载检测时，
各负载检测项均报告 `UNSUPPORTED`；节点不提供 QUIC 时 QUIC 检测项报告 `UNSUPPORTED`；节点未开放 UDP 速率测试端口时 `udp-load` 报告 `UNSUPPORTED`。
`-only` 只运行列出的检测项（例如 `-only udp-baseline` 即只运行 20 秒的空闲测量部分），其余报告 `SKIP`；两项基线检测是同一次并行测量，选择其中任一项都会同时运行两项。
没有邀请码时，`check` 只运行网关和 DNS 两项，需要节点的检测项报告 `SKIP`。公共测速与外部工具须显式指定才会运行（见[下文](#公共测速与外部工具)），
摘要中不列出未指定的项目，只用一行列出它们的参数。

在基线检测与负载检测之间，每个地址族的 NAT 测试耗时数秒、发送数十个小包：`pmtu` 搜索两个方向可通过的最大包长；`nat` 从新开的端口向节点的多个 UDP 端口发送数据包，
再等待节点发回的探测包。要判断 NAT 是否区别对待另一个目的地址，节点须有第二个地址（`serve -listen-alt`）；没有时，这部分结果报告为「未知」。
另有两项须显式指定才会运行，并在确认时说明：`-inbound` 在一个端口上监听至多 10 秒，由节点回连，以检验来自外部的连接能否进入（`-inbound-port N` 用于检验某条端口转发）；
`-lan` 查询路由器是否支持 UPnP、NAT-PMP、PCP 及其外部地址，据此判断路由器之外是否还有一层 NAT（例如运营商的 CGN）。它只做查询，从不创建或删除端口映射。

邀请码同时含 IPv4 和 IPv6 地址时，每个检测项在两个地址族上各运行一次，一个地址族完成后再运行另一个，IPv4 在先；每个地址族的结果各占一行，不合并。
因此整次检测的时长和流量均加倍，确认时提示的流量为两个地址族的合计。`-family 4` 或 `-family 6` 只运行一个地址族。本机没有到节点的某一地址族路由时，
该地址族报告 `SKIP`；所有地址族都没有路由时，需要节点的检测项报告 `ERROR`。有路由但无法连接节点时，该地址族报告 `ERROR`，另一地址族照常运行。

```bash
./bin/connverifier check -node @alice.invite
./bin/connverifier                 # 在终端中：执行相同的检测
```

在终端中不带命令运行时，`connverifier` 执行 `check`（在 Windows 上双击则打开[浏览器界面](#在浏览器中使用)）。没有可用的邀请码时（未设置 `CONNVERIFIER_NODE`，也没有已保存的邀请码），
程序会提示粘贴邀请码，并询问是否保存；邀请码保存在仅当前用户可读的文件中，`connverifier forget` 可将其删除。所有命令的优先顺序相同：
`-node` 与环境变量优先于已保存的邀请码。

`check -detail` 输出节选：

```
UDP 往返时延与丢包：警告（WARN）
节点：192.0.2.10:7443 · IPv4 · UDP
观测
  发出的探测：1000
  丢失（未按时收到回包）：21
  丢包率：2.1%（95% 区间 1.38–3.19%，1000 个样本）
  去程丢失：10
  回程丢失：11
  往返时延 p50：34 ms（979 个样本）
推断
  - 未按时收到回包的探测：21 个，其中回包迟到的：1 个。
```

`ports` 向节点的每个 TCP 端口和每个 UDP 端口（或 `-ports` 列出的端口）发送探测，报告哪些端口的探测能够到达并收到应答，
以及其余端口不通的方式：被拒绝、被过滤、被路径上的设备代为应答；UDP 还区分去程丢失与回程丢失。各地址族依次运行，先 TCP 后 UDP；
只判断端口是否可达，不衡量其传输质量。每个探测都会在路由器中占用一条连接状态，因此这是一项压力检测：它自行控制速率（`-rate`，每秒 400 个；
`-states`，同时至多 4000 条状态），节点上的对照端口停止应答时暂停，开始前与 `capacity` 一样请求确认。多数端口可达时，探测全部端口
每个地址族约需二十分钟；多数端口被丢弃时耗时更长。部分运营商的服务条款限制端口扫描；`ports` 只探测邀请码对应的节点。

节点须为此专门配置，且须运行在 Linux 上：主机的其余端口由 `serve -print-ports-rules` 打印的 nftables 规则重定向到节点的端口检测套接字。
主机上的其他服务都须列入 `-ports-exclude`（默认 `22`），遗漏的服务在规则生效期间将无法接收连接；云服务商的防火墙须放行全部 TCP
与 UDP 端口，否则这些端口会被测为不通：

```bash
./bin/connverifier serve -listen-ports :7445 -ports-exclude 22 -print-ports-rules > ports.nft
sudo nft -f ports.nft        # 删除规则：sudo nft delete table inet connverifier_ports
./bin/connverifier serve -listen-ports :7445 -ports-exclude 22
./bin/connverifier ports -node @alice.invite
```

`connverifier stability` 在一段时间内持续监测到节点的路径：默认 32 分钟，`-duration` 最长 24 小时；流量为每个地址族每小时每方向约 4 MB，
因此无需确认。它测量两项内容。其一是空闲超时：建立若干连接和 UDP 映射后不再发送任何数据，节点在静默 15 秒至一小时不等的时间后分别向其发送一个包；
结果将超时时间限定在「存活的最长静默时间」与「未存活的最短静默时间」之间，并以前者的 0.8 倍作为建议的心跳间隔。其二是期间发生的事件：每秒发送 5 个 STAMP 包，
维持四条带心跳的长连接，每分钟查询一次节点观测到的本机地址，以 10 秒为一个窗口，列出节点不可达、丢包或时延升高、连接中断、公网地址或出口路由变化的时刻与持续时长。
它还根据空闲超时评估「长连接」用途，方式与 `check` 评估视频会议和联机游戏相同。结果在运行期间持续写入磁盘，中途崩溃后仍可读取：

```bash
./bin/connverifier stability -node @alice.invite -duration 2h
```

`check`、`capacity`、`ports` 和 `stability` 均在 stderr 显示进度：在终端中为一行原地刷新的状态，重定向时每个检测项开始和结束时各输出一行。
命令结束时结果输出到 stdout：默认为简明摘要，
加 `-detail` 输出全部指标，`-format json` 输出 JSON。`check` 的摘要示例：

```
ConnVerifier · 2026-01-02 03:04 · 用时 4 分 12 秒 · 节点 example

IPv4，到节点 example
  视频会议：基本满足（丢包率 2.1%）
    线路上同时有下载时：基本满足（往返时延 p95 190 ms，时延超出最小值 160 ms）
  联机游戏：不满足（丢包率 2.1%）
    线路上同时有下载时：不满足（往返时延 p95 190 ms，时延超出最小值 160 ms）
  大文件下载：基本满足（下行 93.5 Mbit/s）

检测项
  默认网关（IPv4）：警告，往返时延 1.61 ms，丢包率 4%
  UDP 往返时延与丢包（IPv4）：警告，往返时延 34 ms，丢包率 2.1%
  TCP 负载（IPv4）：警告，下行 93.5 Mbit/s，上行 ≥ 19.9 Mbit/s；上传时本机存在其他流量
  ……

注意事项
  - 流量经 Wi-Fi 发出：无线链路的时延与丢包均计入结果。
  - 基于节点检测项得出的评估仅适用于到该节点的路径。……
```

针对节点运行的 `check` 按地址族分别给出用途评估：在到该节点的路径上，视频会议、联机游戏和大文件下载能否满足，以及由哪些量决定；评估为「满足」时同样列出丢包率与往返时延。
前两项分别评估线路空闲时与满载时，满载时的评估以起决定作用的负载阶段表述为「线路上同时有下载时」这类场景。到节点的往返时延是其中一个量，节点距离较远时，仅此一项即无法达到阈值
（[各项阈值及其出处](docs/methods/uses.md)，英文）。

某个地址族没有可用的节点 TCP 下行值时，「大文件下载」按 ndt7、Cloudflare、LibreSpeed 的顺序取第一个确切的下行值。
若得到的均为下限，则取同一顺序中的第一个。下限达到 100 Mbit/s 即评估为「满足」，低于该值时只能评估为「无法判定」。
该评估仅适用于到相应测速服务器的路径。视频会议和联机游戏的评估仍需要节点。

`capacity -detail` 中一个检测项的输出节选：

```
TCP 连接上限：通过（PASS）
节点：192.0.2.10:7443 · IPv4 · TCP
节点报告
  名称：tokyo-test
  授予的额度：20000 条连接 · 每秒新建 200 条 · 时长 60 min · 空闲 1 min
观测
  最大并发数：640
  连接尝试：663
  已建立：640
  握手超时：16
  不可达：5
  被重置或拒绝：2
  加压用时：12 s
  回显往返时延 p95：36.3 ms（1920 个样本）
推断
  - 达到 640 条时，路径不再接纳新连接，已建立的连接均保持：这是该路径当前可供本机使用的连接数（家用路由器或运营商的连接表）。
```

结果中注明到节点的路由经由哪类接口：Wi-Fi、有线、隧道、PPP 或其他；经由 Wi-Fi、
隧道或 PPP 时附加一条说明（[判定方法](docs/methods/README.md#this-host)，英文）。

输出语言依据 `LC_ALL`、`LC_MESSAGES` 或 `LANG` 确定，三者均未设置时采用 macOS 或 Windows 设置中的首选语言，
支持中文和英文；`C` 与 `POSIX` 区域使用英文，
其他区域一律使用中文；可用 `-lang en` 或 `-lang zh-CN` 覆盖。各状态与数值的含义及其不可信的情形，见
[docs/methods](docs/methods/README.md)（英文）；节点协议见 [docs/protocol.md](docs/protocol.md)。

`check`、`capacity`、`ports`、`stability` 每次运行后，还会将完整结果（即同一份 JSON）保存为一个仅所有者可读的文件：Linux 上位于
`~/.local/state/connverifier/results`（设置了 `$XDG_STATE_HOME` 时位于其下），macOS 上位于
`~/Library/Application Support/connverifier/results`，Windows 上位于 `%LocalAppData%\connverifier\results`。
仅保留最近 200 份；加 `-no-save` 则不保存。例外情况是非交互运行且使用 M-Lab 或 LibreSpeed 公共服务器时，`-no-save`
会被拒绝（退出码 2），因为这两项服务的每日次数依据这些文件统计。结果中包含节点的地址和节点观测到的本机公网地址。
`connverifier report` 重新输出最近一份结果，`report 文件` 输出指定的另一份，格式可为摘要、`-detail` 或
`-format json`；`report -list` 列出已保存的结果。`stability` 另外保存一个同名目录，存放运行期间写入的窗口与事件；
未运行完成的记录在列表中标为「已中断」，`report` 可重放已写入磁盘的部分。

`connverifier share` 将一份已保存的结果（最近一份或指定的文件）输出为可提供给他人的副本：节点的地址和名称替换为
`node-1`，删除节点观测到的本机地址，并从错误信息中移除地址、网卡硬件地址和主目录路径中的用户名。
测速服务器的地点、ndt7 的测试 UUID、LibreSpeed 的服务器名称和赞助方、Ookla 的结果链接也会移除。默认输出摘要，
`-format json` 与 `-o 文件` 生成一份文件。时间与各项测量值均保留；每次运行开始时相对 UTC 的偏移不保留，因为时区可缩小本机所在位置的范围。

所有设置均通过命令行参数指定。`check`：`-node`、`-only`、`-family`（两个地址族）、`-rate`（50）、`-duration`（20s）、`-dial-timeout`（5s）、
`-load-interval`（1s）、`-load-time`（20s）、`-load-mb`（25000）、`-mlab`、`-ndt7-server`、`-cloudflare`、`-librespeed`、`-librespeed-server`、
`-ookla`、`-iperf3`、`-inbound`、`-inbound-port`、`-lan`、`-format`、`-detail`、`-no-save`、`-fail-on`、`-lang`、`-yes`。`capacity`：`-node`、`-only`（两项）、`-family`（两个地址族）、`-max`（20000）、`-rate`（200）、`-local-addr`、`-dial-timeout`（5s）、
`-hold`（0＝测定上限），以及仅与 `-hold` 配合使用的 `-heartbeat`（30s）、`-io-timeout`（5s）、`-min-backoff`（500ms）、`-max-backoff`（1m）、
`-duration`（0＝直到中断）、`-log-drops`；`-format`（text）、`-detail`、`-no-save`、`-fail-on`、`-lang`、`-yes`。`ports`：`-node`、`-only`（两项）、
`-family`（两个地址族）、`-ports`（全部）、`-rate`（400）、`-states`（4000）、`-dial-timeout`（5s）、`-format`、`-detail`、`-no-save`、`-fail-on`、`-lang`、`-yes`。`stability`：`-node`、`-only`（三项）、
`-family`（两个地址族）、`-duration`（32m）、`-dial-timeout`（5s）、`-format`、`-detail`、`-no-save`、`-fail-on`、`-lang`。`report`：`-list`、`-detail`、`-format`、`-lang`。`share`：`-o`、`-detail`、`-format`、`-lang`。`compare`：`-node`、`-family`（两个地址族）、`-days`（0＝全部已保存结果）、`-format`、`-lang`。`serve`：
`-listen`（:7443）、`-listen-udp`（同 `-listen`）、`-listen-quic`（`-listen` 的端口 + 1；`off` 关闭）、
`-quic-port`（经端口映射时使用）、`-listen-udpstp`（`-listen` 的端口 + 2；`off` 关闭）、`-udpstp-port`（经端口映射时使用）、`-state-dir`、`-max-conns`（20000；macOS 上至多为系统对每个程序的网络流上限减 1664，默认 8336）、
`-max-sessions`（64）、`-max-load-sessions`（1）、`-log-connections`、`-listen-ports`（关闭）、`-ports-exclude`（22）、
`-print-ports-rules`、`-listen-alt`（无；本机每个地址族的另一个地址，供 NAT 测试使用，未指定端口时使用 `-listen` 的端口 + 3；添加 IPv6 地址时须带 `preferred_lft 0`，使本机仍从主地址发包）。`invite create`：`-label`、`-addr`（可重复）、
`-udp-port`（首个 `-addr` 的端口）、`-max-sessions`（2）、`-max-connections`（20000）、
`-max-dial-rate`（1000）、`-max-stamp-rate`（100）、`-max-duration`（24h）、`-max-idle`（1h）、
`-max-load-mb`（10000）、`-max-load-mb-per-day`（100000）、`-max-load-connections`（48）、`-max-port-rate`（500）。

两端均不启用 TCP keepalive：keepalive 会持续刷新 NAT 映射，使测量结果始终显示为「NAT 映射稳定」。

### 高峰时段对比其他时段

`connverifier compare` 将本机保存的结果并列对比：对每条到节点的路径，以周一至周五当地时间 19:00–23:00
开始的运行（美国、澳大利亚和中国的宽带测量项目均以此时段为高峰）对比其他所有时段的运行。对用途评估所依据的每个量
（丢包率、往返时延、超出最小值的时延、上下行带宽，空闲与满载时各一份），给出两组的中位数与范围、两者之差、
该差值是否超出每次测量本身固有的波动，以及该差异跨越了哪些用途的良好或不良阈值。每组至少需要 5 次运行，同时对比十余个量时
约需 6 次。经 Wi-Fi 与经有线连接的运行分开对比，仅知下限的带宽不计入。它不发送任何流量；方法见
[docs/methods/compare.md](docs/methods/compare.md)（英文）。

`compare` 不负责安排运行时间。请在每个时段内随机选取时刻重新运行检测，使一次结果代表整个时段，而非其中某一分钟。
仅运行基线检测（`-only udp-baseline`）只产生几百 KB 流量；完整的 `check` 需要数 GB，并计入邀请码的每日负载额度，每周运行几次即可。
非交互运行时，用 `-yes` 确认负载检测。下面的脚本（此处保存为 `~/bin/recheck`）先等待一段不超过给定秒数的随机时间，再运行检测：

```sh
#!/bin/sh
sleep $(( $(od -An -N2 -tu2 /dev/urandom) % ${1:-3300} ))
exec connverifier check -node @"$HOME/alice.invite" -only udp-baseline -yes >/dev/null
```

使用 cron 时，以下配置在周一至周五的晚间运行两次，在每天（含周末）的白天运行两次，每次均在所写时刻之后的一小时内开始：

```cron
0 19,21 * * 1-5  $HOME/bin/recheck 3300
0 10,15 * * *    $HOME/bin/recheck 3300
```

launchd 可通过 `StartCalendarInterval` 运行同一脚本。systemd 用户定时器无需脚本：`OnCalendar=Mon..Fri 19:00`
配合 `RandomizedDelaySec=3h50m`，检测将在 19:00 至 22:50 之间的任意时刻开始。在 Windows 任务计划程序中，为触发器设置
「随机延迟任务时间」，并运行 `connverifier.exe check -node @%USERPROFILE%\alice.invite -only udp-baseline -yes`。

### 在浏览器中使用

`connverifier ui` 在本机提供一个页面并用浏览器打开；在 Windows 上双击 `connverifier.exe` 效果相同。
页面上可以规划 `check`，其他页面分别提供 `capacity`、`ports` 与 `stability`，开始前的告知与确认与命令行相同。测量期间逐项显示进度和实时速率；
完成后打开结果：首先是视频会议、联机游戏、大文件下载各一句评估，然后每个检测项占一行，展开可查看全部指标，
最后可以复制或下载已脱敏的分享副本。结果与命令行保存在同一位置，两者均可查看对方保存的结果。

页面仅在 127.0.0.1 上提供，且仅在程序运行期间可用。页面地址包含一个每次启动都会更换的访问令牌，因此须使用程序打印的地址打开
（`-no-browser` 只打印地址，不打开浏览器）。关闭程序窗口或按 Ctrl+C 即退出；此时正在进行的测量可能无法保存。

### 公共测速与外部工具

在终端中运行 `check`，且没有邀请码、未指定 `-only`、也未指定 ndt7 时，程序会单独询问本次是否使用 M-Lab，并说明 M-Lab 将公开哪些信息。
不带命令启动时同样如此。输入 `y` 即进行测量，直接按回车则跳过，其他检测项照常运行。仅指定 `-yes` 不视为同意此项测试。
有邀请码时须主动指定 ndt7。Cloudflare、LibreSpeed 和两个外部工具均须显式指定才会运行。所有指定的测试合并在一次负载确认中。
标准输入不是终端时，既须指定测试，也须加 `-yes`。

M-Lab 会以 CC0 许可永久公开本机的公网 IP 地址、测试时间和测量值。Cloudflare 将测试记录在令牌所属的账号下，所连接的各台服务器均可看到本机的源地址。
各服务收到哪些数据、分享副本保留哪些内容，见[隐私说明](PRIVACY.md)。

表中的流量为单个地址族上下行的合计。两个地址族均可测量时先测 IPv4，可用 `-family 4` 或 `-family 6` 指定一个地址族。
Ookla 自行选择地址族，每次运行只执行一次。

| `check` 参数 | 测量目标与方法 | 1 Gbit/s 线路的流量 |
|---|---|---|
| `-mlab` | 通过 Locate 选择附近的 M-Lab 服务器，使用 ndt7，每个方向一条 TCP 连接，至多 13 秒。 | 至多约 3250 MB，每个地址族负载上限 6000 MB |
| `-ndt7-server URL` | 直接测量到指定 `ws://` 或 `wss://` 服务器的带宽，不经过 Locate，与 `-mlab` 互斥。 | 同 `-mlab` |
| `-cloudflare` | 使用四条并行连接测量到 Cloudflare 的带宽，Network Quality 账号令牌从 `CONNVERIFIER_CLOUDFLARE_TOKEN` 读取。 | 约 3125 MB |
| `-librespeed` | 从公共列表中选择往返时延最短的服务器，下行使用六条连接，上行三条。 | 约 3125 MB |
| `-librespeed-server URL` | 直接测量到指定 `http://` 或 `https://` 后端目录的带宽，不使用公共列表。 | 同 `-librespeed` |
| `-ookla` | 调用本机安装的 Ookla Speedtest CLI；首次使用前须自行运行 `speedtest` 并接受其条款。 | 由 Ookla 决定，每次通常 1–2 GB |
| `-iperf3 HOST[:PORT]` | 调用本机的 iperf3 测量到指定服务器的带宽（默认端口 5201），先上传 10 秒，再下载 10 秒。 | 约 2500 MB |

Cloudflare 和 LibreSpeed 每个方向运行 10 秒，尚在传输中的上传最多再延长 5 秒。这两项和外部工具均没有本工具设定的字节上限，
Cloudflare 令牌的额度用尽时测试会停止。LibreSpeed 在确认之后才从公共列表中选择服务器，所选服务器的名称和赞助方记录在本机结果中。

即使 `-only` 列出的是其他检测项，上表中的参数也会加入相应测试。也可以在 `-only` 中写入
`ndt7`、`cloudflare`、`librespeed`、`ookla`、`iperf3`。指定 Cloudflare 时仍须提供令牌，指定 iperf3 时仍须提供服务器。

非交互运行时，M-Lab 和 LibreSpeed 公共服务器各有独立的限额：任意连续 24 小时内各至多 4 次。
次数依据本机保存的结果统计，每测量一个地址族计为一次。交互运行的测试和失败的测试也计入，跳过的测试和自定服务器不计入。
只要这两项中有一项将会运行，就必须保存结果，加 `-no-save` 会以退出码 2 结束。交互运行时本机不限制次数，M-Lab 要求交互测试每天至多 40 次。

使用 cron 时须自行分散启动时间。下面的 crontab 每天在 03:00 至 04:00 之间测量一次，`connverifier` 须位于 cron 的 `PATH` 中。

```cron
SHELL=/bin/bash
0 3 * * * sleep $((RANDOM * 3600 / 32768)) && connverifier check -only ndt7 -yes
```

### 在中国大陆

从中国大陆测量这三项公共服务时，所测路径包含出境链路。截至 2026 年 12 月，M-Lab 在中国大陆没有站点，邻近站点位于香港、台北和东京。
Cloudflare 的测速域名在中国大陆访问不稳定，LibreSpeed 公共列表中最近的服务器位于东京。

如需测量境内宽带，可以在国内云主机或熟人的宽带线路上运行节点。若云主机先达到其带宽上限，测得的是云主机的限速，无法得知宽带线路能达到的速率。
本机已安装 Ookla CLI 时，`-ookla` 可自动选择国内运营商的服务器，但 speedtest.net 在中国大陆的访问同样不稳定。
如有允许程序访问的国内 LibreSpeed 服务器，可用 `-librespeed-server` 直接指定。

## 能力边界

- **公共测速只测量到所选服务器的路径。** 三项服务的连接数和测试时长不同，数值不能直接比较。ndt7 每个方向只有一条 TCP 连接，可能无法使线路满载。
- **外部工具的数值按原工具的结果转述。** 本工具不验证 Ookla 或 iperf3 的测量方法，也不将其数值用于三种用途的评估。Ookla 自行选择地址族，`-family` 对其无效。
- **NAT 行为是整条路径叠加的结果。** 本机防火墙、路由器、运营商的 CGN 均包含在内；RFC 5780 也指出，测试只反映 NAT 在当时对该服务器的行为。
  TCP 的映射可能与 UDP 不同，对 TCP 只记录是否保持端口号。
- **ICMP「包过大」消息仅在部分系统上可观测。** Linux 可以观测，macOS 与 Windows 目前不能。无法观测时，丢失的大包只记为「未能证明」，不判定为黑洞。
- **两个方向都静默丢弃大包的路径也会使 TCP 失效。** 除非路径上有设备调小 TCP 的 MSS，否则到节点的 TLS 连接无法建立，依赖节点的检测项报告 `ERROR`，而不给出包长。
- **UDP 容量为单条流、到单个节点的测量值。** `udp-load` 只发送一条流，IP 包至多 1250 字节；速率约 1 Gbit/s 以上时，本机或节点可能先达到自身上限，
  此时报告的是下限。其数值已在受控链路上验证至 1 Gbit/s，并在同一链路上与参考实现进行了对照；在真实线路上只验证过一条，速率低于 500 Mbit/s。
  `quic-load` 的有效吞吐量取决于 QUIC 自身的拥塞控制，低于 TCP 并不能证明网络限制了 UDP。
  不使用 STUN 服务器；时延只测往返，从不报告单向时延。容量与有效吞吐量均为到单个节点的测量值：瓶颈位于本机的宽带线路还是节点机房的上行链路，不作判定。
- **节点所在机房可能将 UDP 速率测试视为攻击。** 下行测试时，节点向客户端持续发送 10 秒 UDP 流量，速率最高可达线路速率；部分机房会过滤或标记
  服务器发出的此类突发流量。`serve -listen-udpstp off` 可关闭该测试，此时 `udp-load` 报告 `UNSUPPORTED`。
- **小规格节点本身可能就是 `udp-load` 测得的上限。** 虚拟服务器的网卡每秒可能只能发送数万个包（实测一台 2 vCPU 服务器约 4.8 万个，
  按测试所用的包长约合 460 Mbit/s），此时下行结果报告为下限。上行测试时节点需要 7 MiB 的接收缓冲区：以 root（或具备 `CAP_NET_ADMIN`）运行即可获得，
  否则 Linux 最多只分配到 `net.core.rmem_max`，常见值为 208 KiB，上行超过约 200 Mbit/s 时就可能报告为下限；`sysctl -w net.core.rmem_max=8388608` 可解除该限制。
- **在 macOS 上，QUIC 的速率会先受限于 Mac 本身。** macOS 将收到的 UDP 逐包交给套接字，
  每条 QUIC 连接使用一个套接字时，内核限制了 `quic-load` 的上限，超出部分在内核中排队：实测的一台 Mac 约为 1.4 Gbit/s，较旧的机型更低。
  路径速率更高时，QUIC 的有效吞吐量反映的是 Mac 的上限，满载时的往返时延中也包含这部分排队造成的数十毫秒；在同一次检测中
  对照 `tcp-load` 发现这种情况时，`quic-load` 会附加一条说明。`tcp-load` 不受影响。
- **端口检测只判断是否可达。** 端口只区分可达与不可达，不测量各端口的时延、丢包和限速。在节点一侧被拦截的端口（云防火墙未放行）
  与在路径上被拦截的端口表现相同；按内容过滤的设备对真实应用的处理方式也可能与对探测包不同。
- **JSON 的 schema 仍为 `v0`。** 不同构建之间仍可能变化；如需解析，请固定使用某一构建，并且不要解析文本输出。
- **退出码默认不评判网络质量。** 0 表示运行完成，与各检测项的状态无关；1 表示有检测项未取得有效
  测量值（状态为 `ERROR`，例如无法连接节点），或工具本身出错；2 表示未运行任何检测项：参数有误，或
  未经确认。指定 `-fail-on WARN,FAIL,INVALID`（三者可任选）时，运行完成后只要有一个检测项或一项用途评估
  处于所指定的状态，退出码即为 3。
- **静默中断须依靠心跳发现。** 关闭和重置在到达时即可观测，但被 NAT 静默遗忘的连接要等到心跳
  无应答时才能发现，因此这类中断的存活时长是上界。
- **本机的资源上限会限制结果。** 每条连接占用一个文件描述符；单个源地址对同一目标只有约 28000 个
  临时端口（macOS 与 Windows 约 16000 个）。macOS 还限制单个程序可同时持有的网络流数量（默认 10000，
  sysctl `net.necp.max_flows_per_client`），因此在 Mac 上连接数或 UDP 映射数最多只能测到约 9870。`capacity` 因这些上限停止时，结果为下限并标记
  `WARN`，注明受限于本机，不作为网络的上限报告；使用 `-hold` 时，客户端上限低于目标值或连接因此失败，结果标记为 `INVALID`。
- **本机的其他流量会被统计，其他设备的流量不会。** 在 Linux、macOS 和 Windows 上，检测会读取出口网卡的字节计数，
  报告除检测自身以外经过该网卡的流量；在某个负载方向上，该流量超过检测自身流量的十分之一时，该方向的有效吞吐量
  按下限报告。检测对自身流量按偏高的方式计数，因此多达约六分之一（Windows 上约五分之一）的其他流量可能未被报告，双向同时负载时最为明显。
  同一网络中其他设备的流量在本机上无法观测。

## 与上游的区别

本仓库 fork 自 [codeberg.org/woq/ConnVerifier](https://codeberg.org/woq/ConnVerifier)。
在其基础上新增了：单个 `connverifier` 程序及测试、带邀请码和逐个邀请码配额的鉴权节点协议、
RTT 百分位、连接中断归因、带抖动的指数退避重连，以及用于无人值守长时间运行的 `-duration`。

## 安全

- **邀请码等同于密码。** 任何持有者都可以在该邀请码的额度内使用节点。请通过私密渠道发送；
  可用 `invite revoke` 撤销。
- **节点只接受邀请码持有者。** 10 秒内未完成 TLS 握手或未提交有效票据的连接会被断开，每个地址同时
  只能保持少量此类连接。节点不转发任何流量，除每个会话回连一次该客户端自身的 IP 地址外，不代替客户端发起任何连接；
  对 UDP，只应答以活动会话密钥签名的数据报，且只发往建立该会话的 IP 地址，各类应答的大小见[威胁模型](docs/threat-model.md)（英文）。
- **端口检测会使节点主机的每个端口都处于开放状态。** 规则加载后，任何人都能在任一端口上完成握手；只有以活动会话密钥签名的探测才会得到应答。
  请仅在其他服务均已列入 `-ports-exclude` 的主机上加载这些规则。
- **客户端会核验节点的密钥。** 邀请码固定（pin）了节点公钥；节点出示其他密钥时，客户端在发送令牌
  之前即拒绝连接。
- **节点能看到本机的公网地址**，所连接的任何服务器都能看到。结果会在本地记录该地址，但结果中从不包含
  邀请码。

完整的威胁模型见 [docs/threat-model.md](docs/threat-model.md)。
各检测项的数据去向及分享副本保留的内容见[隐私说明](PRIVACY.md)。

## 许可证

MIT，见 [LICENSE](LICENSE)。版权声明为「2025 woq」，即上游作者。
