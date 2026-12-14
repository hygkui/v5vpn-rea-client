// Package ssllink implements the 渔翁/fisec SslLink SSL VPN control-plane
// protocol as a client.
//
// This package is deliberately self-contained: it must not import
// internal/protocol or internal/atrust, which belong to the other gateway
// backends. The backends share nothing at the code level — they only share
// the product surface above them (service + UI). Same boundary rule as
// internal/atrust (ATRUST_PROTOCOL_ANALYSIS.md §14.5.2).
//
// The protocol was derived from the official SslLink client v1.3.3
// (fm_winsdk.dll userlogin.c, disassembly evidence in
// .backup/ssl-link/notes/fm_winsdk-login-protocol.md, referenced below as
// "登录协议笔记 §N") and the wire format of the login request was validated
// against a real gateway with an empty-credential probe (笔记 §1.5: the
// gateway answered errcode=1 instead of closing, proving the framing).
//
// 与 v5vpn/aTrust 最大的形态差异：登录不走 HTTPS，而是先在**明文 TCP** 上
// 交换二进制命令帧；认证成功后才在同一 socket 上升级 GMSSL（TLCP 形态）
// 承载数据面。本包第一阶段只实现登录往返（M1）：
//
//	C→S  [u32 cmd=5][u32 body_len][logintype][timesFlage]
//	     [user_len user][密码编码(按 logintype)]["@F12" 02 01][mac_len mac]
//	S→C  [u32 LE len][errcode][成功时: masklen vip[16] route_count routes…]
//
// Not implemented yet, by design (see SSLLINK_PROTOCOL_ANALYSIS.md §7):
// the GMSSL handshake upgrade (M2), the TAP data plane (M3), the cert-pull
// flow (timesFlage 1/2), and the side-band control protocols
// (QR=0x0D / fmauthplat=0x0F / radius=0x14).
//
// 全部字段小端。成功响应布局已用一手真实样本校准（2026-12-14 实测：
// 首 u32=3 而非 0、路由 ip[16] 无 unknown u32、尾部 u32+32B SM9 random）；
// 反汇编笔记 §4 的 ip[0x20]/unknown 是内存结构宽度/误读，以真实字节为准。
package ssllink
