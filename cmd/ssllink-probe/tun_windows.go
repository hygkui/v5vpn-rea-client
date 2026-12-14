//go:build windows

package main

// tun_windows.go — probe -tun：M3 数据面落地（需管理员）。
// 登录+TLCP 握手后开 tap0901、配置 TUN(裸IP)+媒体Up、netsh 设 VIP/路由，
// 然后双向泵 TAP↔TLCP。之后 OS 的 ssh/ping 经路由走隧道。

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/hygkui/v5vpn-rea-client/internal/ssllink"
)

func runTAPFlow(addr, user, pass, certDir string, insecure bool, timeout time.Duration, loginType uint32, mac, guid, tapName string) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resp, conn, err := c.LoginWithConn(ctx, user, pass)
	if err != nil {
		fmt.Fprintf(os.Stderr, "登录失败: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()
	fmt.Printf("M1 登录成功: VIP=%s/%d 路由 %d 条\n", resp.VIP, resp.MaskLen, len(resp.Routes))

	sign, err := ssllink.LoadCertificate(certDir+"/SignCert", certDir+"/SignCertKey")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	enc, err := ssllink.LoadCertificate(certDir+"/EncCert", certDir+"/EncCertKey")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	roots, err := ssllink.LoadCAPool(certDir + "/ca")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}
	tc, err := ssllink.UpgradeTLS(ctx, conn, sign, enc, roots, insecure)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	defer tc.Close()
	fmt.Println("M2 TLCP 握手成功")

	tap, err := ssllink.OpenTAP(guid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	defer tap.Close()
	mask := net.CIDRMask(resp.MaskLen, 32)
	network := resp.VIP.Mask(mask)
	if err := tap.ConfigTun(resp.VIP, network, mask); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	if err := tap.SetMediaStatus(true); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	macAddr, _ := tap.MAC()
	mtu, _ := tap.MTU()
	fmt.Printf("TAP 已开: MAC=%s MTU=%d TUN(裸IP)模式 Up\n", macAddr, mtu)

	iface, err := net.InterfaceByName(tapName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "找不到网卡 %s: %v\n", tapName, err)
		os.Exit(1)
	}
	idx := iface.Index
	// 设 VIP（管理员）。netsh/route 掩码须点分十进制（net.IP(mask).String()）。
	runCmd("netsh", "interface", "ipv4", "set", "address", fmt.Sprintf("%d", idx), "static", resp.VIP.String(), net.IP(mask).String())
	// 加资源路由（管理员），nexthop 用登录下发值（与官方 ADD %s/%d %s IF %d 一致）。
	for _, rt := range resp.Routes {
		m := net.CIDRMask(rt.PrefixLen, 32)
		runCmd("route", "add", rt.IP.String(), "mask", net.IP(m).String(), rt.NextHop, "if", fmt.Sprintf("%d", idx))
	}
	fmt.Printf("VIP/路由已设 (ifIndex=%d)。现在可测试: ssh boat / ping 172.21.135.9\n", idx)
	fmt.Println("开始双向泵 TAP↔TLCP（Ctrl+C 退出）...")

	if err := ssllink.PumpDataPlane(ctx, tap, tc); err != nil {
		fmt.Fprintf(os.Stderr, "数据面结束: %v\n", err)
	}
}

func runCmd(name string, args ...string) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  [cmd %s %v 失败: %v] %s\n", name, args, err, out)
	} else {
		fmt.Printf("  [cmd ok] %s %v\n", name, args)
	}
}
