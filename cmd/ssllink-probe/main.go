package main

// cmd/ssllink-probe — SslLink（渔翁）的命令行工具，目前使用 SslLink 的唯一入口。
//
// 它由登录探测工具发展而来，现在按参数分成几种模式：
//
//	ssllink-probe -addr HOST:PORT -user USER                      只做登录往返，打印原始响应与解析结果
//	ssllink-probe … -certdir DIR -tls                             登录 + TLCP 握手
//	ssllink-probe … -certdir DIR -ping IP [-tcp HOST:PORT]        握手后经隧道发 ICMP / TCP，不需要虚拟网卡
//	ssllink-probe … -certdir DIR -tun [-for 120s]                 建虚拟网卡、配地址与路由、跑数据面
//
// 最后一种让系统的 ping / ssh 经本进程的隧道访问内网资源，需要管理员 / root。
// 仅登录模式自己完成 TCP 往返，无论解析成败都先保留原始字节——解析失败时，
// 原始样本正是最需要的证据。
// 完整用法见 docs/ssllink-probe.md，数据面的设计决策见 docs/ssllink-dataplane.md。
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
	pingTarget := flag.String("ping", "", "M2 握手后经隧道发 ICMP echo request 到该 IP，验证数据面转发（M3 去风险，无需 TAP/管理员）")
	tcpTarget := flag.String("tcp", "", "M2 握手后经隧道发 TCP SYN 到 host:port，dump 任何回包（判断网关是否转发 TCP）")
	ether := flag.Bool("ether", false, "ping/tcp 载荷前加 14 字节以太网头（测试线载荷是否为以太网帧而非裸 IP）")
	hb := flag.Bool("hb", false, "握手后先裸发 6 字节心跳探针 15 01 01 00 01 5A（测试是否需心跳激活数据面）")
	tunMode := flag.Bool("tun", false, "M3：开虚拟网卡（以太网模式）+配 VIP/资源路由+跑数据面（Windows、Linux；需管理员/root 或 CAP_NET_ADMIN）")
	tapGUID := flag.String("tapguid", "", "网卡选择器：Windows 为 tap0901 适配器 NetCfgInstanceId（留空取注册表里第一个）；Linux 为网卡名（留空自动分配）")
	tapList := flag.Bool("taplist", false, "列出本机 tap0901 适配器后退出（仅 Windows 有预装适配器）")
	runFor := flag.Duration("for", 0, "-tun 模式的运行时长，到时自动断开并撤销路由（默认 0=直到 Ctrl+C）")
	flag.Parse()

	if *tapList {
		listTAPs()
		return
	}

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

	if *tunMode {
		runTAPFlow(*addr, *user, password, *certDir, *insecure, *timeout, uint32(*loginType), *mac, *tapGUID, *runFor)
		return
	}
	if *tlsMode || *pingTarget != "" || *tcpTarget != "" {
		runTLSFlow(*addr, *user, password, *certDir, *insecure, *timeout, uint32(*loginType), *mac, *pingTarget, *tcpTarget, *ether, *hb)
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
// 结果与协商参数。pingTarget/tcpTarget 非空时再经隧道发包验证数据面（M3 去风险）。
func runTLSFlow(addr, user, pass, certDir string, insecure bool, timeout time.Duration, loginType uint32, mac, pingTarget, tcpTarget string, ether, hb bool) {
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
	fmt.Println("M2 完成：加密通道已建立")

	if hb {
		// 裸发心跳探针（绕过 TLCP 记录加密，与官方 TUN 写线程一致）。
		probe := []byte{0x15, 0x01, 0x01, 0x00, 0x01, 0x5A}
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(probe); err != nil {
			fmt.Fprintf(os.Stderr, "心跳探针发送失败: %v\n", err)
		} else {
			fmt.Println("已裸发心跳探针 15 01 01 00 01 5A")
		}
	}

	if pingTarget != "" {
		src := resp.VIP
		dst := net.ParseIP(pingTarget)
		if src == nil || dst == nil {
			fmt.Fprintf(os.Stderr, "非法 ping 地址: VIP=%s target=%q\n", src, pingTarget)
			os.Exit(2)
		}
		pingOverTLCP(tc, src, dst, 4, timeout, ether)
	}
	if tcpTarget != "" {
		tcpProbeOverTLCP(tc, resp.VIP, tcpTarget, timeout, ether)
	}
}

// wrapEther 给裸 IP 包前置 14 字节以太网头（dst/src MAC + ethertype 0x0800），
// 用于测试线载荷是否为以太网帧（tap0901 dev tap 模式）。
func wrapEther(ip []byte) []byte {
	eth := make([]byte, 14+len(ip))
	copy(eth[0:6], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})  // dst MAC 广播
	copy(eth[6:12], []byte{0x00, 0xFF, 0x5E, 0x4A, 0x05, 0x6C}) // src MAC = 以太网5 TAP
	eth[12], eth[13] = 0x08, 0x00                               // IPv4
	copy(eth[14:], ip)
	return eth
}

// tcpProbeOverTLCP 经 TLCP 发 TCP SYN 到 host:port，dump 任何回包（SYN-ACK/RST
// 或 ICMP 不可达）。用于判断网关数据面是否转发 TCP（ICMP 可能被目标防火墙丢弃）。
func tcpProbeOverTLCP(tc net.Conn, src net.IP, target string, timeout time.Duration, ether bool) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "非法 -tcp 目标 %q: %v\n", target, err)
		return
	}
	dst := net.ParseIP(host)
	if dst == nil {
		fmt.Fprintf(os.Stderr, "-tcp 主机须为 IP 字面量: %q\n", host)
		return
	}
	port, _ := strconv.Atoi(portStr)
	fmt.Printf("\n== M3 数据面验证：TCP SYN %s → %s:%d（经 TLCP）==\n", src, dst, port)
	pkt := buildTCPSyn(src, dst, uint16(port), 40000+uint16(os.Getpid()%10000))
	if ether {
		pkt = wrapEther(pkt)
	}
	_ = tc.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := tc.Write(pkt); err != nil {
		fmt.Fprintf(os.Stderr, "发送失败: %v\n", err)
		return
	}
	_ = tc.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65536)
	for {
		n, err := tc.Read(buf)
		if err != nil {
			fmt.Printf("无回包: %v\n", err)
			return
		}
		off := 0
		for off+20 <= n {
			b := buf[off:n]
			if b[0]>>4 != 4 {
				break
			}
			ihl := int(b[0]&0x0F) * 4
			total := int(binary.BigEndian.Uint16(b[2:4]))
			if ihl < 20 || total < ihl || off+total > n {
				break
			}
			p := b[:total]
			fmt.Printf("  [回包 %s → %s proto=%d len=%d]\n", net.IP(p[12:16]), net.IP(p[16:20]), p[9], total)
			if p[9] == 6 && total >= ihl+20 { // TCP
				t := p[ihl:]
				flags := t[13]
				fmt.Printf("  [TCP sport=%d dport=%d flags=0x%02x (SYN=%v ACK=%v RST=%v)]\n",
					binary.BigEndian.Uint16(t[0:2]), binary.BigEndian.Uint16(t[2:4]), flags,
					flags&0x02 != 0, flags&0x10 != 0, flags&0x04 != 0)
			}
			off += total
		}
	}
}

// buildTCPSyn 构造 IPv4+TCP SYN 裸包（无选项，20B TCP 头）。
func buildTCPSyn(src, dst net.IP, dport, sport uint16) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], 1000) // seq
	tcp[12] = 0x50                             // data offset=5
	tcp[13] = 0x02                             // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	// TCP 校验和（含伪首部）
	pseudo := make([]byte, 12+len(tcp))
	copy(pseudo[0:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	copy(pseudo[12:], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], inetChecksum(pseudo))

	total := 20 + len(tcp)
	ip := make([]byte, total)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	binary.BigEndian.PutUint16(ip[4:6], sport)
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], src.To4())
	copy(ip[16:20], dst.To4())
	binary.BigEndian.PutUint16(ip[10:12], inetChecksum(ip[:20]))
	copy(ip[20:], tcp)
	return ip
}

// pingOverTLCP 经 TLCP 应用数据通道发 ICMP echo request（裸 IP 包），读回
// echo reply 验证网关数据面转发。这是 M3 的去风险实验：不接 TAP、不改路由、
// 不需管理员——只证明"裸 IP 包经 tlcp.Conn 往返网关"成立（fm_winsdk §6：
// TUN 读→ssl_encrypt→上线；读线程→ssl_decrypt→裸 IP 写 TUN）。
func pingOverTLCP(tc net.Conn, src, dst net.IP, count int, timeout time.Duration, ether bool) {
	fmt.Printf("\n== M3 数据面验证：ICMP %s → %s（经 TLCP，%d 次，ether=%v）==\n", src, dst, count, ether)
	id := uint16(os.Getpid() & 0xFFFF)
	payload := []byte("ssllink-probe-m3-icmp-0123456789")
	received := 0
	for seq := 1; seq <= count; seq++ {
		pkt := buildICMPEcho(src, dst, id, uint16(seq), payload)
		if ether {
			pkt = wrapEther(pkt)
		}
		_ = tc.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := tc.Write(pkt); err != nil {
			fmt.Fprintf(os.Stderr, "  #%d 发送失败: %v\n", seq, err)
			return
		}
		_ = tc.SetReadDeadline(time.Now().Add(timeout))
		reply, rtt, err := readICMPReply(tc, id, uint16(seq), dst)
		if err != nil {
			fmt.Printf("  #%d 无回复: %v\n", seq, err)
			continue
		}
		received++
		fmt.Printf("  #%d 回复来自 %s rtt=%v\n", seq, reply, rtt.Round(time.Millisecond))
	}
	fmt.Printf("\nICMP 结果: %d/%d 收到回复\n", received, count)
	if received > 0 {
		fmt.Println("✓ M3 数据面成立：网关经 TLCP 转发裸 IP 包，目标可达！")
	} else {
		fmt.Println("✗ 未收到回复：检查目标是否在线、路由是否覆盖、VIP 是否被网关接受")
	}
}

// readICMPReply 从 TLCP 连接读裸 IP 包，寻找匹配 id/seq 的 ICMP echo reply
// （type=0）。可能收到其它包（网关流量），逐个跳过直到匹配或超时。
func readICMPReply(tc net.Conn, id, seq uint16, wantSrc net.IP) (net.IP, time.Duration, error) {
	start := time.Now()
	buf := make([]byte, 65536)
	for {
		n, err := tc.Read(buf)
		if err != nil {
			return nil, 0, err
		}
		// 若回包带 14 字节以太网头（ethertype 0x0800），先剥离。
		data := buf[:n]
		if n >= 14 && data[0]>>4 != 4 && data[12] == 0x08 && data[13] == 0x00 {
			fmt.Printf("    [回包带以太网头，剥离 14B]\n")
			data = data[14:]
		}
		// 一次 Read 可能含多个 IP 包（TLS 流），按 IP 总长逐个切分。
		off := 0
		for off+20 <= len(data) {
			b := data[off:]
			if b[0]>>4 != 4 {
				break
			}
			ihl := int(b[0]&0x0F) * 4
			total := int(binary.BigEndian.Uint16(b[2:4]))
			if ihl < 20 || total < ihl || off+total > len(data) {
				break
			}
			ipPkt := b[:total]
			srcIP := net.IP(ipPkt[12:16])
			dstIP := net.IP(ipPkt[16:20])
			fmt.Printf("    [收到 IP 包 %s → %s proto=%d len=%d]\n", srcIP, dstIP, ipPkt[9], total)
			if ipPkt[9] == 1 && total >= ihl+8 { // ICMP
				icmp := ipPkt[ihl:]
				fmt.Printf("    [ICMP type=%d code=%d id=%d seq=%d]\n", icmp[0], icmp[1],
					binary.BigEndian.Uint16(icmp[4:6]), binary.BigEndian.Uint16(icmp[6:8]))
				if icmp[0] == 0 && icmp[1] == 0 &&
					binary.BigEndian.Uint16(icmp[4:6]) == id &&
					binary.BigEndian.Uint16(icmp[6:8]) == seq {
					return srcIP, time.Since(start), nil
				}
			}
			off += total
		}
	}
}

// buildICMPEcho 构造 IPv4+ICMP echo request 裸包（src→dst）。
func buildICMPEcho(src, dst net.IP, id, seq uint16, payload []byte) []byte {
	icmp := make([]byte, 8+len(payload))
	icmp[0], icmp[1] = 8, 0 // echo request
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], inetChecksum(icmp))

	total := 20 + len(icmp)
	ip := make([]byte, total)
	ip[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	binary.BigEndian.PutUint16(ip[4:6], id)
	ip[8] = 64 // TTL
	ip[9] = 1  // ICMP
	copy(ip[12:16], src.To4())
	copy(ip[16:20], dst.To4())
	binary.BigEndian.PutUint16(ip[10:12], inetChecksum(ip[:20]))
	copy(ip[20:], icmp)
	return ip
}

// inetChecksum 标准 Internet 校验和（RFC 1071）。
func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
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
