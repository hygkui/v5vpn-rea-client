package main

// main.go — mock SslLink（渔翁）网关。
//
// 用途：让**官方 SslLink 客户端**连上来，用我们依据
// .backup/ssl-link/notes/fm_winsdk-login-protocol.md 实现的接口去验证
// 协议理解是否正确（与 test/mock/atrust 同款裁判用法：官方客户端跑得通
// 说明规范读对了，跑不通说明规范有错——两个方向都是有价值的信息）。
//
// 当前能力（M1 范围）：
//   - 登录帧往返：读取 cmd=5 登录帧，解码并按剧本回复
//     [u32 len][errcode=1][extra=2]（-errcode 1，对齐真实网关空凭据行为）
//     或合成成功体（-success，布局已用 2026-12-14 真实网关样本校准）
//   - 成功后按官方流程应继续 GMSSL 握手——mock 暂不支持，连着不发
//     数据（官方客户端会握手失败，这本身就是有效的 M2 验证信号）
//
// 安全边界：
//   - 只监听 127.0.0.1，不对外暴露。
//   - 不使用任何真实凭证；客户端随便填什么口令都按剧本回。
//   - 不接触真实网关，不消耗任何账号配额。
//
// 用法：
//
//	go run ./test/mock/ssllink -addr 127.0.0.1:8446 [-errcode 1] [-success]
//
// 也可经 cmd/mock-ssllink 入口运行。

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8446", "监听地址（仅本机）")
	errcode := flag.Int("errcode", 1, "登录响应 errcode（默认 1=认证失败）")
	extra := flag.Uint("extra", 2, "错误响应附加 u32（对齐实测样本）")
	success := flag.Bool("success", false, "回合成成功体（首 u32=3，布局已用真实样本校准）")
	vip := flag.String("vip", "10.0.0.58", "成功响应的虚拟 IP")
	masklen := flag.Int("masklen", 24, "成功响应的掩码长度")
	flag.Parse()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("监听失败: %v", err)
	}
	log.Printf("mock SslLink 网关就绪: %s（errcode=%d success=%v）", *addr, *errcode, *success)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatalf("accept: %v", err)
		}
		go handle(conn, *errcode, uint32(*extra), *success, *vip, *masklen)
	}
}

// handle 处理一条连接：读登录帧 → 记录 → 回剧本响应 → 保持连接
// （真实网关在登录后会等待 GMSSL ClientHello，mock 同样不发数据）。
func handle(conn net.Conn, errcode int, extra uint32, success bool, vip string, masklen int) {
	defer func() {
		_ = conn.Close()
		log.Printf("连接结束: %s", conn.RemoteAddr())
	}()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

	frame, err := readFrame(conn)
	if err != nil {
		log.Printf("读帧失败（这是有价值的裁判信号）: %v", err)
		return
	}
	logFrame(frame)

	var reply []byte
	if success {
		reply = successBody(vip, masklen)
		log.Printf("回合成成功体 %d 字节（后续等 GMSSL 握手——mock 暂不支持）", len(reply))
	} else {
		reply = errorBody(uint32(errcode), extra)
		log.Printf("回错误体 errcode=%d extra=%d", errcode, extra)
	}
	if _, err := conn.Write(reply); err != nil {
		log.Printf("回包失败: %v", err)
		return
	}

	// 保持连接 60 秒观察官方客户端下一步（GMSSL ClientHello 到了会体现在
	// 超时读错误里；真实字节待 M2 记录）。
	buf := make([]byte, 512)
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			log.Printf("登录后收到 %d 字节（疑 GMSSL 握手）: % x", n, buf[:n])
			continue
		}
		if err != nil {
			return
		}
	}
}

// readFrame 读一帧：头 8 字节（cmd + body_len）+ body。
func readFrame(conn net.Conn) ([]byte, error) {
	var head [8]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, fmt.Errorf("读帧头: %w", err)
	}
	bodyLen := binary.LittleEndian.Uint32(head[4:8])
	if bodyLen > 1<<20 {
		return nil, fmt.Errorf("非法 body_len=%d", bodyLen)
	}
	frame := make([]byte, 8+bodyLen)
	copy(frame, head[:])
	if _, err := io.ReadFull(conn, frame[8:]); err != nil {
		return nil, fmt.Errorf("读帧体: %w", err)
	}
	return frame, nil
}

// logFrame 把登录帧按笔记 §2 的布局拆开打印（协议裁判的核心输出）。
func logFrame(frame []byte) {
	if len(frame) < 0x23 {
		log.Printf("帧过短 %d 字节: % x", len(frame), frame)
		return
	}
	cmd := binary.LittleEndian.Uint32(frame[0:4])
	bodyLen := binary.LittleEndian.Uint32(frame[4:8])
	loginType := binary.LittleEndian.Uint32(frame[8:12])
	timesFlage := binary.LittleEndian.Uint32(frame[12:16])
	userLen := binary.LittleEndian.Uint32(frame[16:20])
	user := ""
	if int(20+userLen) <= len(frame) {
		user = string(frame[20 : 20+userLen])
	}
	log.Printf("登录帧: cmd=%d body_len=%d logintype=%d timesFlage=%d user=%q", cmd, bodyLen, loginType, timesFlage, user)
	// 魔数位置：user + 密码编码之后。只做存在性提示，不猜密码字段边界。
	if idx := bytesIndex(frame, []byte("@F12")); idx >= 0 {
		log.Printf("魔数 @F12 @ %d ✓（其后 2 字节: % x）", idx, frame[idx+4:idx+6])
	} else {
		log.Printf("⚠ 魔数 @F12 缺失——帧结构与规范不符！")
	}
}

// errorBody 构造 [len][errcode][extra]（对齐真实网关实测样本）。
func errorBody(errcode, extra uint32) []byte {
	var b []byte
	b = leAppend(b, errcode)
	b = leAppend(b, extra)
	out := leAppend(nil, uint32(len(b)))
	return append(out, b...)
}

// successBody 构造合成成功体（布局已用 2026-12-14 真实网关样本校准：
// 首 u32=3、尾部 u32+32B SM9 random）。route_count=0——路由线上布局由
// internal/ssllink 单测覆盖；mock 主用途是观察官方客户端后续 GMSSL 握手。
func successBody(vip string, masklen int) []byte {
	var b []byte
	b = leAppend(b, 3) // 实测成功码（非 0；官方客户端只把 1/100/101 当错误）
	b = leAppend(b, uint32(masklen))
	b = appendFixed(b, vip, 16)
	b = leAppend(b, 0)                 // route_count = 0
	b = leAppend(b, 230)               // 笔记 §4 未知 u32（[0x10035300]），实测样本值
	b = append(b, make([]byte, 32)...) // SM9 random，SM9 关闭故全零
	out := leAppend(nil, uint32(len(b)))
	return append(out, b...)
}

func leAppend(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func appendFixed(b []byte, s string, width int) []byte {
	f := make([]byte, width)
	copy(f, s)
	return append(b, f...)
}

func bytesIndex(hay, needle []byte) int {
	return strings.Index(string(hay), string(needle))
}
