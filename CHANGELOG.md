# 更新日志

## Unreleased

- 重新设计应用图标：青蓝渐变圆角方形 + 白色盾牌与镂空钥匙孔，盾内标注「V5」，安全语义明确且 16px 托盘尺寸仍可辨认；以 `assets/icon.svg` 为唯一源图，栅格化生成全部 PNG/ICO（[#14](https://github.com/hygkui/v5vpn-rea-client/issues/14)）。
- 新增浅色主题：登录卡片右上角（连接后为表头）可切换深/浅色，偏好写入 `setting.xml` 的 `COMMON theme` 属性并在重启后保留；V5VPN、aTrust 与 UniVPN 三套界面同步支持。

## 0.7.0

Linux 原生 IPsec 数据面、Cookie 线上格式修复与验证码链路修正由 **@BaekElk19** 贡献
（[PR #20](https://github.com/hygkui/v5vpn-rea-client/pull/20)）；NC 跨平台数据面的
演进主线见 [#17](https://github.com/hygkui/v5vpn-rea-client/issues/17)。

### Linux 原生 IPsec 数据面（方案 A' 落地）

- 新增 Linux 原生后端：宿主机直接编排 strongSwan（swanctl IKEv1 主模式 + PSK），不再依赖 WSL2；与 Windows 共用 `TunnelBackend` 抽象，服务层零平台分支。
- 新增提权 helper（`cmd/ipsec-helper`）：每次连接经 polkit `auth_admin` 按需授权；固定 PATH、单会话、操作白名单，客户端侧逐级校验 helper 安装路径信任链（root 属主、无组/他者写位、全路径无符号链接）。
- 拒绝而非接管：启动预检外来 XFRM 对象、charon 进程、UDP 1194/4500 占用、路由表 186、iptables 链与 VIP 冲突，任何冲突直接拒绝，绝不影响系统既有 IPsec。
- 异常残留可恢复：每步网络变更加 undo 账本（`session.json`），崩溃/强杀后凭账本 + PID 启动时间对账清理；清理失败保留现场并拒绝下一次启动。
- 新增环境自检 `cmd/ipsec-native-check` 与一键配置 `scripts/setup-ipsec-linux.sh`；Linux 界面状态条按平台展示内网连接文案。
- 设计决策沉淀至 `docs/ipsec.md`（§3.5 与 §5 方案 A' 行）。

### Cookie 线上格式修复（含逗号 VSG_SESSIONID）

- 修复部分网关下发的 `VSG_SESSIONID` 含逗号时，Go 标准库按 RFC 6265 给值加引号发送、网关（Java 门户）不解析引号导致登录后资源拉取与心跳全部超时：新增 `cookieFixTransport` 在传输层还原裸值，覆盖登录/取资源/心跳/登出全链路（`docs/protocol.md` §3）。
- mock 网关用 Go 解析 Cookie 属宽松裁判，暴露不了该差异；线上格式由传输层守卫测试 `TestLoginSendsUnquotedCommaSessionCookie` 断言。

### 验证码链路与认证分类修复

- 图形验证码改走门户驱动的真实图片路由 `/vpn/user/common/verifycode.gif`（原 `/vpn/user/auth/verifycode` 是校验端点，实网 GET 会返回 XML 拒绝码并被渲染成裂图）；非图片响应显式报错并展示网关文案。
- 收录实网抓取的「验证码不能为空」结果码 `0x80000050`；未收录结果码时按响应文案兜底分类（短信/令牌文案除外），保证验证码挑战能正常弹出模态。

## 0.6.0

新增 V5VPN 的 NC/IPsec（Network Connect）数据面支持：当网关下发 `<NC_RESOURCE>`
而非常规端口资源时，通过 WSL2 内置 strongSwan 承载 IKEv1 + ESP 隧道，实现对内网
受保护子网的透明 IP 级路由访问。

本版 NC/IPsec 数据面编排与 WSL 方案由 **@Fujin0528** 贡献（[PR #13](https://github.com/hygkui/v5vpn-rea-client/pull/13)）。

### NC/IPsec 数据面（WSL2 + strongSwan）

- **strongSwan 编排（internal/ipsec）**：解析网关下发的 NC 资源，按会话动态渲染 `swanctl` IKEv1 主模式 + PSK 配置；使用网关指定端口协商，在 WSL2 内拉起隧道并配置虚拟 IP 与 SNAT。
- **Windows 路由透明穿透**：以管理员身份运行客户端时，自动将受保护网段路由指向 WSL2 适配器，Windows 原生应用与浏览器可无缝访问内网目标；非管理员模式下隧道仅在 WSL 内部可用并在界面明确提示。
- **一键配置脚本**：新增 `scripts/setup-ipsec-wsl.ps1`，自动化导入 WSL2 Ubuntu 发行版、安装 strongSwan 并开启内核转发。
- **界面状态展示**：已连接视图新增 IPsec 状态条与受保护网段列表，隧道建立、运行与异常原因实时可见。

### 数据面与生命周期稳定性修复

- **WSL 路由网关精确解析**：修复 WSLIP 在 VirtualIP 添加到 `eth0` 后误取虚拟 IP 导致 Windows `route.exe` 添加失败的问题，精确提取 WSL 宿主通信地址。
- **并发登出竞态防护**：为 `startIPsec` 引入可取消上下文与退出状态拦截，避免用户在协商中途断开时残留孤儿隧道与失效路由。
- **重连会话彻底清理**：修复 `cleanupStaleSessionLocked` 未停止既有 IPsec 隧道的问题，避免 WSL `iptables` 遗留旧 SNAT 规则导致新会话流量被 XFRM 丢弃。

## 0.5.0

新增网页类资源（端口区间，如堡垒机）经本地 CONNECT 代理访问并自动接管
Windows 系统 PAC；修复双因子账号改密。随本版一并发布：短信 / 动态令牌 /
全链挑战等多因素认证与「固定表单 + 挑战模态」界面重构（issue #9）。
本版网页资源代理与双因子改密修复由 **@zzzerol** 贡献
（[PR #12](https://github.com/hygkui/v5vpn-rea-client/pull/12)）。

### 多因素认证与挑战模态化（issue #9）

- 新增短信验证码因子（结果码 `0x8`）：口令校验通过后弹出短信模态，「发送短信」（`GET /vpn/user/auth/send_smc`，60 秒重发倒计时）→ 输入验证码提交（`POST /vpn/user/auth/smc`）；错码（`0x10A`）不失效挑战，原地重试。手机号是网关侧预设属性，客户端不填不上送。
- 新增动态令牌因子（结果码 `0x4`）：弹出令牌模态输入硬件/软件令牌当前口令（`POST /vpn/user/auth/token`）；令牌码由用户令牌生成、无发送步骤，错码（`0x109`）原地重试。
- 登录界面改为「固定表单 + 挑战模态」：删除三个登录页签，所有网关挑战（验证码 / 证书 / 短信 / 令牌 / 改密）在同一个模态窗口弹出，多跳因子链（口令 → 证书 → 短信等）表现为模态的连续替换，登录框高度恒定。
- 认证改为网关驱动的状态机：客户端不写死因子顺序，每个因子提交后按网关结果码的位掩码取下一步（`0x2` 证书、`0x4` 令牌、`0x8` 短信、`0x180` 改密），与原厂 `SecUI.exe` 的跳转一致；新增因子只需在协议层分发点登记。
- mock 网关新增 `full-chain` 全链模式（验证码 → 证书 → 短信 → 令牌四跳）与相应集成 / UI E2E 场景，作为状态机的极端验收。

### 网页类资源：本地 CONNECT 代理 + 系统 PAC

- 网关把堡垒机这类资源下发为 `port="1-65535"`、目标地址写在资源节点 `addr` 属性上；旧解析只读 `TCPUDP_IP` 子节点并按单端口处理，导致「登录成功但资源列表为空」。现在端口区间资源改走本地 CONNECT 代理：每条资源一个仅监听 `127.0.0.1` 的代理，每条连接以 `Cookie: MapID=...; VSG_SESSIONID=...` 与网关建隧道。
- Windows 登录后把系统 `AutoConfigURL` 指向本地 `/proxy.pac`：只把资源地址与用户补充地址（`webproxy-config.json`，支持通配与 /8 /16 /24 网段）交给本地代理，NAS、本网段、外网一律 `DIRECT`；写入前备份原始代理设置，断开 / 登出 / 关开关即还原，强杀后由备份文件下次启动恢复。`/api/web-proxy/config`（GET/POST）读写设置。
- PAC 生成加字符白名单（`pacSafeToken`：仅字母数字与 `. * -`）：网关下发地址与用户输入都过白名单，引号 / 括号等字符整条丢弃——PAC 是每次浏览器请求都会执行的 JS，这是防注入的硬边界；设置端点仅接受 `Content-Type: application/json`，拒绝跨站网页伪造的 text/plain POST。
- 设计取舍（虚拟网卡 / 全局代理 / 本地代理 + PAC 三方案对比）、行为与已知限制沉淀到 `docs/web-proxy.md`。

### 双因子改密修复

- 口令步不再预装证书：收到 `0x2` 证书挑战后用已选证书 `AuthCertOnly` 补完因子再提交 `pwdchange`（顺序对齐原厂）；找不到证书时返回明确提示。
- `pwdchange` 被判「原密码错误」时自动改用 Base64 + `encode=1` 重试一次（部分网关的改密与登录同编码），有且仅有一次。
- `Handshake` 失败自动重试一次（500ms，主动取消不重试）；认证成功响应的 `msg`（口令到期提示）与 `pwd_overtime` 经 `GetStatus` 暴露给界面。

### 其他改进（PR #12）

- 登录 / 已连接 / 设置三个视图分别记忆窗口尺寸（`window-sizes.json`），重启与切换时恢复。
- 安全加固：PAC 生成与 CONNECT 隧道目标加字符白名单（防注入与本机借道）；`internal/proxy` 等新代码补齐单元测试（含 `-race`）。
- UI E2E 两个割裂入口合并为 `test/e2e_run.js` 统一入口（`run.sh all` 不再漏跑深度场景），并修复 E2E 隔离的跨平台缺陷与界面重构后的过时选择器；新机制的设计文档沉淀到 `docs/web-proxy.md`。

## 0.4.0

支持深信服 aTrust 零信任网关，与 V5VPN 网关双协议并存；新增「口令 + 证书」双因子登录。

### aTrust 零信任网关

- 新增 `internal/atrust` 模块：实现 aTrust 登录链（authConfig → psw → authCheck → onlineInfo）、TCP 流式隧道（固定帧序、大于 64KB 自动分片）、内网资源拉取与路由管理。
- 客户端同时支持两套协议，网关列表按协议各自过滤；aTrust 会话不再露出它不支持的能力（加密模式、图形验证码、证书登录、修改密码）。

### 口令 + 证书双因子登录

- 新增第三种登录方式「口令 + 证书」：按原厂客户端实装流程两步串行——先以标准 Base64（`encode=1`）提交账号口令，网关要求证书因子后，再于同一会话上经 TLS 握手呈递客户端证书。
- 界面新增「🔐 口令+证书」标签页，复用账号口令输入与证书列表；网关配置记住所选证书，切换网关时自动恢复。
- 命令行新增 `-pwd-cert`：`-connect <gw> -pwd-cert -cert <id|path> -user <u> -pwd <p>`。
- 双因子证书选择持久化为 `certwithpwd="1"`（`authtype` 仍为 0，原厂客户端可正常读取）；仅在登录成功后写入，认证失败不覆盖已有设置。
- 口令过期改密后自动重新走密码 + 证书两步流程登录；纯口令登录遇到网关要求证书时，错误提示改为明确的双因子指引，而不是含糊的 TLS 握手失败。

### 界面按协议彻底分家

- V5VPN 与 aTrust 各自独立一份页面（`/v5vpn/` 与 `/atrust/`），不再共用一套界面做运行时隐藏。
- 启动与根路径（含旧书签 `/index.html`）按 setting.xml 里 `lastUseGateway` 的协议进入对应界面，无记录或网关已删除时兜底 V5VPN；界面顶部提供「切换到另一协议」整页跳转，连接状态由后端保持。
- aTrust 登录现在会把最近使用的网关写回 `lastUseGateway`（此前只有 V5VPN 会写，aTrust 用户重启后总是落回 V5VPN 界面）。

### 协议与证书调整

- 口令登录字段编码对齐原厂：用户名与口令改为标准 Base64 + `encode=1`（原厂 5.3.3.x 客户口令路径无 AES）；改密字段 `old_pwd`/`new_pwd` 改为 UTF-8 明文，不再 Base64、不再携带 `encode` 参数。
- 移除 Windows 系统证书库（CryptoAPI/CNG）登录与枚举，证书登录仅支持本地 `.p12/.pfx` 文件导入，不再访问需要系统授权的证书库；`-cert-type 1` 不再可用，历史保存为系统证书的网关配置会在下次证书登录时自动回落到文件证书。

### 测试体系

- 测试与 mock 网关一并收进仓库：`test/mock/atrust`（零信任网关，协议字节不变）、`test/mock/v5vpn`（库形态，可进程内起停）。
- 新增协议级集成测试：自行构建并拉起 mock 子进程、随机端口，覆盖登录全链路与资源解析，CI 无需手工起服务。
- 新增 UI 端到端测试（`test/e2e_ui_test.js`，puppeteer-core）：自动构建客户端与 mock、隔离 `APPDATA` 避免污染真实配置，逐步截图并输出 HTML 报告；新增统一入口 `test/run.sh`。

## 0.3.0

- 支持证书登录（mTLS）：新增本地 `.p12/.pfx` 文件证书导入、解析与管理，支持 Windows 系统个人证书库（CryptoAPI/CNG）；可在界面 Tab 一键切换口令与证书登录模式。
- 证书文件按原厂安全规范持久化存储于用户数据目录 `certs/`，私钥口令经 DES-CBC 加密后写入文件名，应用自更新不丢失凭证。
- 命令行全面支持证书操作：`-list-certs` 列出可用证书、`-import-cert` 导入证书、`-connect <gw> -cert <id|path>` 直连网关。
- 修复老旧网关 TLS CBC 密码套件兼容性问题（`tls: handshake failure`）：显式补充 AES-CBC 套件支持，HTTP 与隧道客户端统一复用。
- 优化系统托盘与连接状态联动：未连接显示灰度盾牌图标，点击托盘直接激活并聚焦登录窗口；已连接显示彩色盾牌图标，点击「断开 VPN」同步注销并让界面平滑退回登录窗口。
- 网关配置管理界面重构与美化：窗口拉大至 `920×660`、固定列宽分配彻底避免水平滚动条、优化操作按钮（二字“切换”/“删除”绝不折行）、限制网关名称输入长度并支持超长截断省略、引入全局暗色半透明极细滚动条。
- 修复增删网关时误重置窗口大小的 Bug；优化客户端界面文案为「现代跨平台 SSL-VPN 客户端」。
- 登录后资源异步拉取与超时重试解耦，登录成功后立即进资源页，不再因资源加载慢造成界面卡顿。

## 0.2.1

- 修复配置读取路径、网关账号丢失与若干稳定性问题。

## 0.2.0

- 口令过期识别改为仅依据网关结果码 `0x100`；`0x101` 与 `0x8000001A` 按账号密码错误处理，不再根据提示文案误开改密界面。
- 支持在线修改密码：可在界面或命令行（`-new-pwd`）直接更新过期密码并自动完成登录。改密复用 `0x100` 登录挑战的 HTTP 会话并携带 `VSG_SESSIONID`，且只有网关明确返回成功结果码 `0` 才算成功。
- 命令行 `-new-pwd` 改为先用旧密码登录：网关提示过期自动改密；密码未过期时提示二次确认，并支持 `-force` 参数跳过确认直接修改。

## 0.1.1

- 登录与连接界面底部新增「检查更新」按钮。
- 优化自动化构建与发布流程。

## 0.1.0

首次公开发布：
- 支持 SSL VPN 账号口令登录与内网资源隧道透传。
- 现代化桌面客户端界面，支持系统托盘。
- 支持记住密码、自动登录及本地历史配置恢复（`-dump-passwords`）。
- 提供命令行（CLI）静默连接模式。
- 支持应用检查更新与版本升级。
