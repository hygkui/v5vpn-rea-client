package main

// cmd/ssllink-probe — SslLink（渔翁）M1 登录探测工具。
//
// 对网关发一帧登录请求，打印原始响应字节（hex dump）与解析结果，用于
// 取得一手成功样本、校准 DecodeLoginResponse 的成功布局
// （SSLLINK_PROTOCOL_ANALYSIS.md §7 待办）。只做登录往返：不建隧道、
// 不改路由，读完响应即断开。
//
//	go run ./cmd/ssllink-probe -addr HOST:PORT -user USER -pass PASS
//
// 与 Client.Login 的区别：这里自行完成 TCP 往返，无论解码成败都先保留
// 原始字节——成功布局尚无一手样本对照，解码失败时样本恰恰最有价值。
//
// 凭据只经命令行/环境变量传入，不落盘；按 AGENTS.md 约定，不要把真实
// 网关地址、账号或密码粘贴进 issue / PR / commit。

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/hygkui/v5vpn-rea-client/internal/ssllink"
)

func main() {
	addr := flag.String("addr", "", "网关地址 host:port（必填）")
	user := flag.String("user", "", "用户名（必填）")
	pass := flag.String("pass", "", "密码（明文；留空则读环境变量 SSLLINK_PASS）")
	loginType := flag.Uint("logintype", 1, "内部 logintype：1/2/3=哈希 5/6=SM4 10=SM3")
	mac := flag.String("mac", "", "网卡 MAC 列表（可空，实测网关接受空表）")
	timeout := flag.Duration("timeout", 30*time.Second, "读响应超时")
	out := flag.String("o", "", "把原始响应体另存到该文件（不含凭据，可作样本归档）")
	flag.Parse()

	if *addr == "" || *user == "" {
		fmt.Fprintln(os.Stderr, "用法: ssllink-probe -addr HOST:PORT -user USER [-pass PASS | 环境变量 SSLLINK_PASS]")
		flag.PrintDefaults()
		os.Exit(2)
	}
	password := *pass
	if password == "" {
		password = os.Getenv("SSLLINK_PASS")
	}
	if password == "" {
		fmt.Fprintln(os.Stderr, "缺少密码：-pass 或环境变量 SSLLINK_PASS")
		os.Exit(2)
	}

	req := &ssllink.LoginRequest{
		Cmd:       ssllink.CmdLogin,
		LoginType: uint32(*loginType),
		Username:  *user,
		Password:  password,
		MACList:   *mac,
	}
	pkt, err := req.Encode()
	if err != nil {
		fmt.Fprintf(os.Stderr, "编码登录帧失败: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("== 请求 ==\n网关 %s  用户 %q  logintype=%d  帧长 %d 字节\n", *addr, *user, *loginType, len(pkt))
	dump(pkt)

	body, rtt, err := roundTrip(*addr, pkt, *timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n往返失败: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("\n== 响应 ==（RTT %v，body %d 字节）\n", rtt.Round(time.Millisecond), len(body))
	dump(body)

	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "保存样本失败: %v\n", err)
		} else {
			fmt.Printf("原始响应体已存 %s\n", *out)
		}
	}

	resp, err := ssllink.DecodeLoginResponse(body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n解析失败（原始样本见上方 dump）: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("\n== 解析 ==\n首 u32(status)=%d extra=%d\n", resp.Errcode, resp.ErrExtra)
	if ssllink.IsLoginErrorCode(resp.Errcode) {
		switch resp.Errcode {
		case 1:
			fmt.Println("含义: 认证失败（用户名或密码错误，或 MAC/logintype 不被接受）")
		case 100, 101:
			fmt.Println("含义: 疑似强制改密/二次交互（errors.go，语义待验证）")
		default:
			fmt.Println("含义: 未知 errcode，请对照登录协议笔记 §11")
		}
		os.Exit(1)
	}
	fmt.Printf("masklen=%d  VIP=%s\n", resp.MaskLen, resp.VIP)
	fmt.Printf("路由 %d 条:\n", len(resp.Routes))
	for i, rt := range resp.Routes {
		fmt.Printf("  #%d id=%s ip=%s/%d nexthop=%q\n", i, hex.EncodeToString(rt.ID[:]), rt.IP, rt.PrefixLen, rt.NextHop)
	}
	if len(resp.Trailing) > 0 {
		fmt.Printf("Trailing（iplayer/Web资源/random，M2 解析）%d 字节:\n", len(resp.Trailing))
		dump(resp.Trailing)
	}
	fmt.Println("\n登录成功（M1 往返完成，连接已关闭，未建隧道）")
}

// roundTrip 发整帧并读回 [u32 LE len][body]，返回 body 与往返耗时。
func roundTrip(addr string, pkt []byte, timeout time.Duration) ([]byte, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+6*time.Second)
	defer cancel()
	d := &net.Dialer{Timeout: 6 * time.Second}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, fmt.Errorf("连接失败（官方码 0x1002）: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(pkt); err != nil {
		return nil, 0, fmt.Errorf("发送失败（官方码 0x1003）: %w", err)
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, fmt.Errorf("读长度失败（官方码 0x1004）: %w", err)
	}
	bodyLen := binary.LittleEndian.Uint32(lenBuf[:])
	if bodyLen == 0 || bodyLen > 1<<20 {
		return nil, 0, fmt.Errorf("非法响应长度 %d（官方码 0x1004）", bodyLen)
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, 0, fmt.Errorf("读响应体失败（官方码 0x1005）: %w", err)
	}
	return body, time.Since(start), nil
}

// dump 按 16 字节/行输出偏移 + hex + ASCII。
func dump(b []byte) {
	for off := 0; off < len(b); off += 16 {
		end := off + 16
		if end > len(b) {
			end = len(b)
		}
		line := b[off:end]
		ascii := make([]byte, len(line))
		for i, c := range line {
			if c >= 0x20 && c < 0x7F {
				ascii[i] = c
			} else {
				ascii[i] = '.'
			}
		}
		fmt.Printf("%04x  %-47s  %s\n", off, hex.EncodeToString(line), ascii)
	}
}
