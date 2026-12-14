# SslLink 命令行工具 `ssllink-probe`（使用说明）

SslLink（渔翁 / fisec）目前还没有接入程序的界面，使用它的入口是命令行工具 `cmd/ssllink-probe`。它用本仓库自己的实现完成登录、国密 TLCP 握手和虚拟网卡数据面：连上以后，本机的 `ping`、`ssh` 访问内网资源，走的就是这个进程建立的隧道。

| 平台 | 状态 |
|:--|:--|
| Windows | 已对真实网关打通（`-tun` 全流程） |
| Linux | 已对真实网关打通（Ubuntu 24.04，内核 7.0） |
| macOS | 虚拟网卡设备层尚未实现，`-tun` 不可用；不依赖虚拟网卡的几个模式可以构建，但没有在 macOS 上运行过 |

数据面的设计决策（帧格式、网卡形态、转发规则、各平台的差别）记录在 [`ssllink-dataplane.md`](ssllink-dataplane.md)，本文只讲怎么用。

---

## 1. 准备

### 1.1 构建

在仓库根目录执行：

```powershell
go build -o build\ssllink-probe.exe ./cmd/ssllink-probe     # Windows
```

```bash
go build -o ssllink-probe ./cmd/ssllink-probe               # Linux / macOS
```

在 Windows 上给 Linux 机器交叉编译（产物是静态链接的，拷过去就能运行）：

```powershell
$env:CGO_ENABLED = '0'; $env:GOOS = 'linux'; $env:GOARCH = 'amd64'   # arm64 机器把 GOARCH 改成 arm64
go build -o build\ssllink-probe-linux-amd64 ./cmd/ssllink-probe
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED                     # 记得清掉，否则之后的 go build 仍在交叉编译
```

`build\` 目录已被 `.gitignore` 排除。

### 1.2 证书目录（`-certdir`）

握手要用的国密双证书放在 `-certdir` 指向的目录里，共五个文件：

| 文件 | 内容 |
|:--|:--|
| `ca` | 根证书，用来验证网关的服务端证书 |
| `SignCert`、`SignCertKey` | 签名证书及其私钥 |
| `EncCert`、`EncCertKey` | 加密证书及其私钥 |

这些文件是官方客户端登录成功时从网关取得、保存在它自己的安装目录里的（Windows 上默认是 `C:\Program Files\SslLink\pem`）。本项目尚未实现证书下载流程，所以要先让官方客户端成功登录过一次，再把这个目录交给 `-certdir`。

- 这五个文件包含私钥，等同于客户端的身份凭据：只放在自己可读的目录里，不要提交进仓库，也不要外传。
- 握手时如果提示证书过期，先用官方客户端登录一次，再重试。
- 在 Linux 上使用时，把整个目录拷贝到目标机器，例如程序所在目录下的 `pem/`。

### 1.3 权限

只有 `-tun`（创建虚拟网卡、修改路由）需要特权：Windows 上要以管理员身份运行，Linux 上需要 root 或 `CAP_NET_ADMIN`。只做登录、握手、`-ping` 或 `-tcp` 的模式不需要。

### 1.4 密码与敏感信息

密码不要写在命令行里，那会留在 shell 的历史记录中。`-pass` 留空时，工具读取环境变量 `SSLLINK_PASS`；下文的命令都带一段不回显的输入。

同样按 AGENTS.md 的约定：真实的网关地址、账号、密码和内网地址不要写进提交、Issue、PR 或文档。本文一律用占位符。

---

## 2. 建立隧道（`-tun`）

### 2.1 Windows

1. 关闭官方客户端（`SslLink.exe`、`vpn_service.exe`）。它开着的时候，即使 ping 通了也说明不了问题（见 §2.4），而且它占用的那块虚拟网卡无法打开。
2. 以管理员身份打开 PowerShell，进入仓库根目录，列出本机的虚拟网卡：

   ```powershell
   cd <仓库根目录>
   .\build\ssllink-probe.exe -taplist
   ```

   每行是一块 tap0901 适配器，形如 `#0 {xxxxxxxx-xxxx-…}  "以太网 5"`。把花括号里的 GUID 交给 `-tapguid`（留空则取注册表里的第一块）。

3. 输入密码，建立隧道：

   ```powershell
   $env:SSLLINK_PASS = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR((Read-Host '网关密码' -AsSecureString)))
   .\build\ssllink-probe.exe -addr <网关地址>:<端口> -user <用户名> -certdir 'C:\Program Files\SslLink\pem' -tun -tapguid '{<GUID>}' -for 120s
   ```

   第一行提示输入网关密码，输入时不回显，也不进入命令历史。第二行登录、握手、配置虚拟网卡，`-for 120s` 表示运行 120 秒后自动断开；去掉它就一直运行，直到按 Ctrl+C。

Windows 的虚拟网卡驱动（tap0901）随官方客户端安装。机器上没有适配器时，`-taplist` 会提示「未找到 tap0901 适配器」，`-tun` 用不了。

在 cmd.exe 里直接运行也可以，输出同样正常。只是 cmd 没有不回显的输入方式，所以输入密码这一步建议用上面的 PowerShell 命令。

### 2.2 Linux

把交叉编译好的程序和证书目录拷贝到目标机器（下例中是同一个目录下的 `ssllink-probe` 和 `pem/`），给程序加上执行权限，然后：

```bash
sudo bash -c 'read -rs -p "网关密码: " SSLLINK_PASS; echo; export SSLLINK_PASS; exec ./ssllink-probe -addr <网关地址>:<端口> -user <用户名> -certdir ./pem -tun -for 120s'
```

这条命令先提示 sudo 密码，再提示网关密码（不回显）。密码只以环境变量的形式存在于 root 的 shell 里，不出现在命令行上。

Linux 的网卡由内核在运行时创建（名字自动分配，通常是 `tap0`），程序退出时随之销毁，不需要预装驱动。`-tapguid` 在 Linux 上是网卡名，一般留空即可。前提是系统有 `/dev/net/tun`，物理机和虚拟机上通常默认可用；容器里需要挂入这个设备并授予 `CAP_NET_ADMIN`。

### 2.3 输出怎么看

```text
M1 登录成功: VIP=192.0.2.10/24 路由 2 条
  资源路由 #0 198.51.100.0/24
  资源路由 #1 203.0.113.9/32
M2 TLCP 握手成功
TAP 已开: …（网卡信息，随平台而异）
VIP 192.0.2.10/24 与 2 条资源路由已配置。现在可测试: ping <资源IP> / ssh <资源>
数据面将运行 2m0s 后自动断开。
数据面: 上行 0  下行 0  ARP代答 0  丢弃 0
…
数据面结束: <nil>（累计 上行 4  下行 4  ARP代答 1  丢弃 12）
已断开：路由与地址已撤销。
```

（示例里的地址是文档专用的占位地址，实际输出中是网关下发的地址。）

- **`M1 登录成功`**：网关分配的隧道地址（VIP）和资源路由。只有目的地址落在这些前缀里的流量才会进入隧道。
- **`M2 TLCP 握手成功`**：加密通道已建立。
- **`TAP 已开`、`VIP … 已配置`**：虚拟网卡、地址和路由都已就绪，从这一刻起可以 ping、ssh。
- **`数据面: 上行 n  下行 n  ARP代答 n  丢弃 n`**：每 2 秒打印一次。上行、下行是经过本进程进出隧道的包数。
- **`已断开：路由与地址已撤销。`**：正常收尾。

### 2.4 确认流量确实走的是本进程

下面三条同时成立，才算打通：

1. 官方客户端没有运行；
2. 隧道运行期间，`数据面` 一行里的上行、下行都大于 0；
3. 工具退出以后，同一个目标 ping 不通。

操作方法：隧道运行期间，另开一个终端执行 `ping -n 4 <资源IP>`（Linux 是 `ping -c 4 <资源IP>`），回到工具的窗口看「上行」「下行」有没有跟着增加；等工具退出（或按 Ctrl+C）以后再 ping 一次，应当全部超时。

这条规矩来自一次误判，来龙去脉见 [`ssllink-dataplane.md`](ssllink-dataplane.md) §5。

---

## 3. 其它模式

`-tun` 之外还有几个不需要特权的模式，用来把问题定位到具体的某一层。下表「追加参数」一列里的参数，都加在 `-addr … -user …` 之后：

| 模式 | 追加参数 | 做什么 | 结果看哪里 |
|:--|:--|:--|:--|
| 仅登录 | （无） | 只做一次登录往返，打印请求和响应的原始字节，以及解析出的隧道地址与资源路由 | 结尾的「登录成功」；登录被拒或解析失败时，原始字节就是第一手样本 |
| 握手 | `-certdir <目录> -tls` | 登录后在同一条连接上完成 TLCP 握手 | 「M2 完成：加密通道已建立」，以及协商出的套件和对端证书 |
| 隧道内 ping | `-certdir <目录> -ping <IP>` | 握手后直接经隧道发 4 个 ICMP 回显请求，不经过虚拟网卡 | 「ICMP 结果: n/4 收到回复」 |
| 隧道内 TCP | `-certdir <目录> -tcp <IP>:<端口>` | 握手后经隧道发一个 TCP SYN，打印收到的任何回包 | 回包的来源、协议和 TCP 标志 |

- `-ping`、`-tcp` 自带握手，不必再加 `-tls`。
- `-ping` 没有收到回复时，退出码仍然是 0，结果以输出为准。
- `-tcp` 打印完回包后还会继续等到超时，所以末尾多出一行「无回包: … i/o timeout」是正常的。
- `-ping` 通、`-tun` 不通：隧道本身没问题，出在本机的网卡或路由上。

仅登录模式会把登录请求的原始字节打印出来，其中包括账号和密码的编码结果。把这些输出贴进 Issue 之前，先删掉敏感内容。

### 没有真实网关时：用 mock 网关试运行

仓库里带一个 SslLink 网关模拟器 `cmd/mock-ssllink`，只监听本机，不使用任何真实凭据。它只支持登录这一步，不支持握手和数据面，所以只能配合「仅登录」模式，用来确认构建出来的程序能运行：

```bash
go run ./cmd/mock-ssllink                                   # 默认按「认证失败」应答
ssllink-probe -addr 127.0.0.1:8446 -user demo -pass demo   # 退出码 1，结尾是「认证失败」

go run ./cmd/mock-ssllink -success                          # 改为按登录成功应答
ssllink-probe -addr 127.0.0.1:8446 -user demo -pass demo   # 退出码 0，结尾是「登录成功」
```

---

## 4. 参数速查

| 参数 | 说明 |
|:--|:--|
| `-addr host:port` | 网关地址，必填 |
| `-user` | 用户名，必填 |
| `-pass` | 密码。留空时读取环境变量 `SSLLINK_PASS` |
| `-certdir` | 证书目录（§1.2）。`-tls`、`-ping`、`-tcp`、`-tun` 必填 |
| `-tun` | 创建虚拟网卡并运行数据面（§2） |
| `-tapguid` | 选择网卡。Windows 上是 tap0901 适配器的 GUID，Linux 上是网卡名 |
| `-for 时长` | `-tun` 的运行时长，例如 `120s`、`10m`，到时自动断开。默认一直运行到按 Ctrl+C |
| `-taplist` | 列出 tap0901 适配器后退出（仅 Windows） |
| `-logintype n` | 登录时密码的编码方式：`1`、`2`、`3` 为哈希，`5`、`6` 为 SM4，`10` 为 SM3。默认是 `1`；除默认值外，其余取值都没有在真实网关上验证过 |
| `-timeout 时长` | 读取响应的超时，默认 `30s` |
| `-insecure` | 跳过对网关服务端证书的验证，仅限调试。证书目录里有 `ca` 时验证能够通过，正常使用不要加 |
| `-o 文件` | 仅登录模式：把响应的原始字节另存到文件 |
| `-mac` | 登录请求中的网卡 MAC 列表，可以留空 |
| `-hello`、`-ether`、`-hb` | 分析协议时留下的实验开关，日常使用不需要 |

在 `-tun` 模式下排查时延问题时，可以设置环境变量 `SSLLINK_TRACE=1`，工具会给「网卡读 → 隧道写 → 隧道读 → 网卡写」四步打上时间戳，输出到标准错误。Linux 上要写在 `sudo bash -c '…'` 的引号里面（`export SSLLINK_TRACE=1`），因为 sudo 不会把外面的环境变量带进去。

---

## 5. 退出码

| 退出码 | 含义 |
|:--|:--|
| 0 | 运行完成。`-ping` 没有收到回复时也是 0 |
| 1 | 登录被网关拒绝、握手失败，或者虚拟网卡、地址、路由的配置与撤销失败 |
| 2 | 用法或环境问题：缺少必填参数或密码、证书目录缺失或读不了文件、平台不支持。仅登录模式下，连接网关失败和响应解析失败也按 2 返回 |

---

## 6. 常见问题

| 现象 | 原因与处理 |
|:--|:--|
| `ssllink: 给 TAP 添加地址 … 失败: Access is denied.`（或 `打开 TAP … 被拒绝`） | Windows 上没有以管理员身份运行 |
| `ssllink: 创建虚拟网卡被拒绝（需要 root 或 CAP_NET_ADMIN）` | Linux 上没有提权 |
| `ssllink: TAP {…} 已被其它进程打开（官方客户端在运行？）` | 这块适配器正被别的进程占用。关闭官方客户端，或者用 `-taplist` 另选一块 |
| `ssllink: 未找到 tap0901 适配器（需安装 SslLink 客户端或 TAP-Windows 驱动）` | 这台 Windows 机器没有安装官方客户端，虚拟网卡驱动不存在 |
| `登录失败: ssllink: 登录被网关拒绝，errcode=1` | 认证失败：用户名或密码不对，或者网关不接受当前的登录方式或 MAC。确认之后再来，不要反复重试 |
| `ssllink: 当前平台暂不支持 SslLink 数据面（…）` | 这个平台还没有虚拟网卡设备层，目前是 macOS |
| `ssllink: 系统没有 /dev/net/tun（…）` | 容器里需要挂入 `/dev/net/tun` 并授予 `CAP_NET_ADMIN` |
| 输出被重定向或接进管道以后，中文变成乱码 | PowerShell 按系统的 GBK 编码解码了工具的 UTF-8 输出。先执行 `[Console]::OutputEncoding = [Text.Encoding]::UTF8`；直接在窗口中运行不受影响 |
| ping 通了，但「上行」「下行」一直是 0 | 流量没有经过本进程，多半是官方客户端的隧道还开着。按 §2.4 逐条确认 |
| 「上行」一直是 0 | 包没有进入虚拟网卡：目标地址不在资源路由覆盖的范围内，或者隧道还没配置好 |
| 「上行」在增加，「下行」一直是 0 | 包已经送进隧道，但没有回包。目标可能禁用了 ping 或者不在线，改用 ssh 等 TCP 方式再试 |
| 工具退出后，适配器上还有一个 `169.254.x.x` 的地址 | 这是 Windows 自己分配的链路本地地址，不是残留。详见 [`ssllink-dataplane.md`](ssllink-dataplane.md) §2 |
| Windows 上直接关掉了窗口，隧道地址和路由还在 | 只有正常退出（到时或按 Ctrl+C）才会撤销它们。下次用 `-tun` 配置这块网卡之前，工具会先清掉这些遗留项 |

---

## 7. 已知限制

- 尚未接入 `internal/service` 与界面，目前只能通过这个命令行工具使用。
- 心跳与重协商没有实现，长时间保持连接的稳定性没有验证过。
- 退出时只是断开连接，没有向网关发送登出命令（官方协议里对应的命令尚未分析）。
- 只支持 IPv4 资源。
- 证书目录依赖官方客户端（§1.2）。

其余限制见 [`ssllink-dataplane.md`](ssllink-dataplane.md) §7。
