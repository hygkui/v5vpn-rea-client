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
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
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
	hello := flag.Bool("hello", false, "登录成功后在同一 socket 发标准 TLCP ClientHello，dump 网关握手响应（M2 门槛实验）")
	tlsMode := flag.Bool("tls", false, "登录后用 gotlcp 完成完整 TLCP 握手（M2），需 -certdir 指向渔翁 pem 目录")
	certDir := flag.String("certdir", "", "渔翁证书目录（含 ca/SignCert/SignCertKey/EncCert/EncCertKey）")
	insecure := flag.Bool("insecure", false, "TLCP 跳过服务端证书验证（仅调试）")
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

	if *tlsMode {
		runTLSFlow(*addr, *user, password, *certDir, *insecure, *timeout, uint32(*loginType), *mac)
		return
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

	body, conn, rtt, err := roundTrip(*addr, pkt, *timeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n往返失败: %v\n", err)
		os.Exit(2)
	}
	defer conn.Close()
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
	fmt.Println("\n登录成功（M1 往返完成）")
	if *hello {
		helloExchange(conn, *timeout)
	}
}

// runTLSFlow 走库路径完成 M1 登录 + M2 完整 TLCP 握手（gotlcp），报告握手
// 结果与协商参数。不接 TAP 数据面（M3），仅验证加密通道能否建立。
func runTLSFlow(addr, user, pass, certDir string, insecure bool, timeout time.Duration, loginType uint32, mac string) {
	if certDir == "" {
		fmt.Fprintln(os.Stderr, "-tls 需要 -certdir 指向渔翁 pem 目录")
		os.Exit(2)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "非法地址 %q: %v\n", addr, err)
		os.Exit(2)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "非法端口 %q: %v\n", portStr, err)
		os.Exit(2)
	}
	c := ssllink.NewClient(ssllink.Config{Host: host, Port: port, LoginType: loginType, MACList: mac, ReadTimeout: timeout})
	ctx, cancel := context.WithTimeout(context.Background(), timeout+15*time.Second)
	defer cancel()

	resp, conn, err := c.LoginWithConn(ctx, user, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "登录失败: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()
	fmt.Printf("M1 登录成功: VIP=%s/%d 路由 %d 条\n", resp.VIP, resp.MaskLen, len(resp.Routes))

	sign, err := ssllink.LoadCertificate(filepath.Join(certDir, "SignCert"), filepath.Join(certDir, "SignCertKey"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	enc, err := ssllink.LoadCertificate(filepath.Join(certDir, "EncCert"), filepath.Join(certDir, "EncCertKey"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	roots, err := ssllink.LoadCAPool(filepath.Join(certDir, "ca"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	fmt.Println("开始 TLCP 握手（ECC_SM4_CBC_SM3，同一 socket）...")
	tc, err := ssllink.UpgradeTLS(ctx, conn, sign, enc, roots, insecure)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	defer tc.Close()
	st := tc.ConnectionState()
	fmt.Printf("\n✓ TLCP 握手成功! 套件=0x%04x 版本=0x%04x 对端证书 %d 张\n", st.CipherSuite, st.Version, len(st.PeerCertificates))
	for i, pc := range st.PeerCertificates {
		fmt.Printf("  对端证书 #%d: subject=%q issuer=%q\n", i, pc.Subject.CommonName, pc.Issuer.CommonName)
	}
	fmt.Println("M2 完成：加密通道已建立（尚未接 TAP 数据面 M3）")
}

// buildClientHello 按 fmssl-transport 笔记 §4 逐字节构造标准 TLCP ClientHello：
// 记录层 16|01|01|len，握手 01|len3，body = ver(0101)+random32+sid_len0+
// suites_len2+E013+comp_len1+00，无扩展。random = time(4)+RNG(28)。
func buildClientHello() []byte {
	var body []byte
	body = append(body, 0x01, 0x01) // client_version = TLCP 1.1
	var rnd [32]byte
	binary.BigEndian.PutUint32(rnd[0:4], uint32(time.Now().Unix()))
	_, _ = rand.Read(rnd[4:])
	body = append(body, rnd[:]...)
	body = append(body, 0x00)       // session_id_len = 0
	body = append(body, 0x00, 0x02) // cipher_suites_len = 2
	body = append(body, 0xE0, 0x13) // ECC_SM4_SM3
	body = append(body, 0x01, 0x00) // compression_methods_len=1, method=0

	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{0x16, 0x01, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	return rec
}

// helloExchange 在登录用过的同一连接上发 ClientHello，按记录层读回网关
// 响应并 dump（M2 门槛实验：判定网关是否接受标准 TLCP + 抓握手飞行字节）。
func helloExchange(conn net.Conn, timeout time.Duration) {
	ch := buildClientHello()
	fmt.Printf("\n== TLCP ClientHello ==（%d 字节，登录后同一 socket）\n", len(ch))
	dump(ch)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(ch); err != nil {
		fmt.Fprintf(os.Stderr, "发 ClientHello 失败: %v\n", err)
		return
	}
	fmt.Println("\n== 网关握手响应 ==")
	total := 0
	for i := 0; i < 16; i++ {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			fmt.Printf("[读记录头结束: %v]\n", err)
			break
		}
		rLen := int(hdr[3])<<8 | int(hdr[4])
		recType := hdr[0]
		fmt.Printf("\n记录 #%d: type=0x%02x ver=%02x%02x len=%d\n", i, recType, hdr[1], hdr[2], rLen)
		if rLen < 0 || rLen > 1<<16 {
			fmt.Println("[非法记录长度，停止]")
			break
		}
		payload := make([]byte, rLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			fmt.Printf("[读记录体结束: %v]\n", err)
			break
		}
		dump(payload)
		total += 5 + rLen
		if recType == 0x15 { // alert
			fmt.Println("[收到 alert——网关拒绝握手，上方为拒绝原因字节]")
			break
		}
	}
	fmt.Printf("\n共收到 %d 字节握手响应。type 0x16=握手 0x15=告警 0x14=CCS 0x17=应用数据。\n", total)
}

// roundTrip 发整帧并读回 [u32 LE len][body]，返回 body、保持打开的连接与
// 往返耗时。调用方负责关闭 conn（-hello 模式要在同一连接上继续握手）。
func roundTrip(addr string, pkt []byte, timeout time.Duration) ([]byte, net.Conn, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+6*time.Second)
	defer cancel()
	d := &net.Dialer{Timeout: 6 * time.Second}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("连接失败（官方码 0x1002）: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(pkt); err != nil {
		conn.Close()
		return nil, nil, 0, fmt.Errorf("发送失败（官方码 0x1003）: %w", err)
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		conn.Close()
		return nil, nil, 0, fmt.Errorf("读长度失败（官方码 0x1004）: %w", err)
	}
	bodyLen := binary.LittleEndian.Uint32(lenBuf[:])
	if bodyLen == 0 || bodyLen > 1<<20 {
		conn.Close()
		return nil, nil, 0, fmt.Errorf("非法响应长度 %d（官方码 0x1004）", bodyLen)
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		conn.Close()
		return nil, nil, 0, fmt.Errorf("读响应体失败（官方码 0x1005）: %w", err)
	}
	return body, conn, time.Since(start), nil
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
