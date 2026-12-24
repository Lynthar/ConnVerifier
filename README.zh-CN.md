# ConnVerifier

[![license](https://img.shields.io/github/license/Lynthar/ConnVerifier)](LICENSE)

单文件的宽带质量检测工具：测量时延、丢包、满载表现、NAT 连接容量与端口可达性，并指出问题在本机、路径还是节点

[English](README.md) | 简体中文

ConnVerifier 测量从本机到一个**节点**的路径。节点是运行在服务器上的同一个程序；可以自行搭建，也可以凭他人发放的**邀请码**使用他人的节点。
它测量：

- **时延与丢包**：UDP 与 TCP 的往返时延及其变化；UDP 丢包无需两端时钟同步即可区分去程与回程。
- **满载表现**：TCP 与 QUIC 的有效吞吐量、UDP 的 IP 层容量（RFC 9097），以及路径满载时上述往返时延的增幅。
- **NAT 与包长**：路径上的 NAT 如何改写和过滤 UDP、能否建立 P2P 直连，以及两个方向可通过的最大包长。
- **连接容量**：路径能同时维持多少条 TCP 连接和多少个 UDP 映射。
- **端口可达性**：从本网络能到达节点的哪些 TCP 与 UDP 端口。
- **稳定性**：较长时间内的中断、丢包和时延变化，以及空闲的连接和映射多久后失效。

据此评估视频会议、联机游戏和大文件下载在该路径上能否满足。限制来自本机或节点而非路径时，结果会注明。
没有节点时，仍可测量默认网关和 DNS 解析器，并可运行[公共测速](docs/usage.zh-CN.md#公共测速与外部工具)。

摘要示例：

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

## 安装

从[最新的 release](https://github.com/Lynthar/ConnVerifier/releases/latest) 下载对应平台的压缩包，或[从源码构建](#从源码构建)。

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

[在 OpenWrt 路由器上运行](docs/usage.zh-CN.md#在-openwrt-路由器上)和[复现 release](docs/usage.zh-CN.md#复现-release) 见用法说明。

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

在待测网络中的机器上，用 `-node` 提供邀请码；从文件读取或通过 `CONNVERIFIER_NODE` 环境变量传入，
邀请码便不会留在 shell 历史中：

```bash
./bin/connverifier check -node @alice.invite
```

| 命令 | 作用 | 时长与流量 |
|---|---|---|
| `check` | 时延、丢包、NAT、包长，并分别用 TCP、QUIC、UDP 使路径满载 | 数分钟；100 Mbit/s 线路约 1–2 GB，1 Gbit/s 线路约 10–20 GB |
| `capacity` | 路径能同时维持的 TCP 连接数和 UDP 映射数；可能导致同一网络中的其他设备短时断网 | 两个地址族共约 20 分钟 |
| `ports` | 节点的哪些端口可达；节点须[为此配置](docs/usage.zh-CN.md#ports) | 每个地址族约 20 分钟 |
| `stability` | 一段时间内的中断、丢包，以及空闲超时 | 32 分钟；每个地址族每小时每方向约 4 MB |
| `compare` | 对比已保存结果中高峰时段与其他时段的差别 | 不发送流量 |
| `report`、`share` | 重新输出已保存的结果，或输出不含地址和名称的副本 | 不发送流量 |
| `ui` | 在本机浏览器中以页面形式提供相同的检测 | |

`check`、`capacity` 和 `ports` 开始前会说明将执行的操作并请求确认。在终端中不带命令运行 `connverifier` 即执行 `check`；
在 Windows 上双击则打开浏览器界面。

各命令的详细说明、输出格式、定时运行和公共测速见[用法说明](docs/usage.zh-CN.md)；各项数值如何测量、何时不可信，见
[docs/methods](docs/methods/README.md)（英文）；节点协议见 [docs/protocol.md](docs/protocol.md)（英文）。

## 能力边界

- **所有结果仅适用于到一个节点的路径。** 节点较远时，无论线路质量如何，往返时延都会较长；要评估宽带线路本身，请使用距离较近的节点。
  路径上的限制位于路由器、运营商还是节点机房的上行链路，不作判定。
- **时延只测往返**，从不报告单向时延。
- **本机的其他流量会被统计，其他设备的流量不会。** 在 Linux、macOS 和 Windows 上，检测会读取出口网卡的字节计数，
  报告除检测自身以外经过该网卡的流量；在某个负载方向上，该流量超过检测自身流量的十分之一时，该方向的有效吞吐量
  按下限报告。检测对自身流量按偏高的方式计数，因此多达约六分之一（Windows 上约五分之一）的其他流量可能未被报告，双向同时负载时最为明显。
  同一网络中其他设备的流量在本机上无法观测。

单项检测的局限见[用法说明](docs/usage.zh-CN.md#单项检测的局限)。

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
