// Package univpn implements the Leagsoft UniVPN control-plane protocol as a
// client.
//
// This package is deliberately self-contained, mirroring the atrust package:
// it must not import internal/protocol, internal/proxy or internal/atrust.
// The three backends share nothing at the code level — they only share the
// product surface above them (service + UI). See .backup/univpn/spec/08 for
// the branch-vs-independent decision that created this package.
//
// The protocol was derived from static analysis of the official UniVPN client
// (10781.19.0.1009, Huawei VRP/DOPRA lineage, gateway family SVN). Phases
// covered by this package (the HTTP leg of CAUTH, see spec/03):
//
//	GET  /login.html                    gateway probe (provisional, see below)
//	POST /login.html                    password auth (form + SVN_SessionID cookie)
//	GET  /checkrdsverificationcode.html SMS second factor
//	POST /modifypw.html                 password change
//	GET  /logout.html                   logout
//
// Not implemented, by design (see .backup/univpn/spec/08 分期):
//
//   - the binary V1 auth path over the cswm channel (帧格式未还原, Q2);
//   - the FirstConn binary probe (Q1) — Detect uses GET /login.html instead;
//   - the L3 data plane (NEM over SSL/UDPS + TAP + DHCP VIP, Q1) — the data
//     plane needs a per-OS carrier decision and is out of scope for P1.
//
// ⚠ 契约状态：本轮规范只有静态字符串级证据，登录应答的具体形态
// （302 Location 的参数布局、失败应答的键名）由配套 mock 网关
// （test/mock/univpn）定义并双向对齐，**尚未与真实网关对撞**。真实
// 网关校准前，这里所有解析都刻意写成"宽容 + 明确报错"的形态：
// 解不出来时报带原文的错误，而不是静默成功。
package univpn
