package main

// tun.go — probe -tun：数据面端到端落地。
//
// Windows 与 Linux 共用这一份流程：平台差异（用哪种网卡、怎么配地址和路由、
// 需要什么权限）都在 ssllink.OpenTap 后面。流程本身只做三件事——拿到一块网卡、
// 配好地址与路由、跑数据面。
//
// 登录 + TLCP 握手后创建虚拟网卡（以太网模式）、配置 VIP 与资源路由，然后跑
// 数据面；之后系统的 ping/ssh 经资源路由走**本进程**的隧道。退出（到时或隧道
// 断开）时撤销路由与地址。周期性打印数据面计数，用来确认流量确实经过本进程
// （对照实验：官方客户端开着时通不算数）。
//
// 权限：Windows 需要管理员；Linux 需要 root 或 CAP_NET_ADMIN。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/hygkui/v5vpn-rea-client/internal/ssllink"
)

func runTAPFlow(addr, user, pass, certDir string, insecure bool, timeout time.Duration, loginType uint32, mac, adapter string, runFor time.Duration) {
	if certDir == "" {
		fmt.Fprintln(os.Stderr, "-tun 需要 -certdir")
		os.Exit(2)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "非法地址: %v\n", err)
		os.Exit(2)
	}
	port := 0
	fmt.Sscanf(portStr, "%d", &port)
	c := ssllink.NewClient(ssllink.Config{Host: host, Port: port, LoginType: loginType, MACList: mac, ReadTimeout: timeout})

	resp, conn, err := c.LoginWithConn(context.Background(), user, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "登录失败: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()
	vip, _ := netip.AddrFromSlice(resp.VIP)
	fmt.Printf("M1 登录成功: VIP=%s/%d 路由 %d 条\n", resp.VIP, resp.MaskLen, len(resp.Routes))
	for i, rt := range resp.Routes {
		fmt.Printf("  资源路由 #%d %s/%d\n", i, rt.IP, rt.PrefixLen)
	}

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
	handshakeCtx, cancelHandshake := context.WithTimeout(context.Background(), timeout+15*time.Second)
	tc, err := ssllink.UpgradeTLS(handshakeCtx, conn, sign, enc, roots, insecure)
	cancelHandshake()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	defer tc.Close()
	fmt.Println("M2 TLCP 握手成功")

	// 数据面设备层：拿到一块以太网模式的网卡，配上 VIP 与 on-link 资源路由。
	tap, err := ssllink.OpenTap(adapter)
	if err != nil {
		if errors.Is(err, ssllink.ErrUnsupportedPlatform) {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	defer tap.Close()
	mtu, _ := tap.MTU()
	prefixes := ssllink.ResourcePrefixes(resp.Routes)
	netcfg, err := tap.Configure(vip, resp.MaskLen, prefixes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	ifc, err := tap.Interface()
	if err != nil {
		_ = netcfg.Close()
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("TAP 已开: %s 网卡名=%s MTU=%d MAC=%s ifIndex=%d（以太网模式，Up）\n",
		tap.Describe(), tap.Name(), mtu, ifc.HardwareAddr, ifc.Index)
	fmt.Printf("VIP %s/%d 与 %d 条资源路由已配置。现在可测试: ping <资源IP> / ssh <资源>\n", vip, resp.MaskLen, len(prefixes))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if runFor > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), runFor)
		defer cancel()
		fmt.Printf("数据面将运行 %v 后自动断开。\n", runFor)
	} else {
		// Ctrl+C 正常断开（撤销路由与地址）。
		go func() {
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, os.Interrupt)
			<-sig
			cancel()
		}()
	}

	dp := ssllink.NewDataPlane(ssllink.DataPlaneConfig{Routes: prefixes, TAPMAC: ifc.HardwareAddr})
	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				s := dp.Stats()
				fmt.Printf("数据面: 上行 %d  下行 %d  ARP代答 %d  丢弃 %d\n", s.Uplink, s.Downlink, s.ARPReplies, s.Dropped)
			}
		}
	}()

	// 分段计时：网卡读 → 隧道写 → 隧道读 → 网卡写，用来定位时延。
	var tapIO io.ReadWriter = tap
	var tunnel net.Conn = tc
	if traceEnabled() {
		start := time.Now()
		tapIO = &tapSide{ReadWriter: tap, start: start}
		tunnel = &tunnelSide{Conn: tc, start: start}
	}
	err = dp.Run(ctx, tapIO, tunnel)
	s := dp.Stats()
	fmt.Printf("数据面结束: %v（累计 上行 %d  下行 %d  ARP代答 %d  丢弃 %d）\n", err, s.Uplink, s.Downlink, s.ARPReplies, s.Dropped)
	if cerr := netcfg.Close(); cerr != nil && err == nil {
		err = cerr
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "断开清理: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("已断开：路由与地址已撤销。")
}
