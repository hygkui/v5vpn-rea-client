//go:build linux

package ssllink

// tap_linux_test.go — Linux 设备层的真实设备集成测试，默认跳过。
//
// 它要创建网卡、配地址和路由，需要 root 或 CAP_NET_ADMIN，CI 的沙盒里没有。
// 在有权限的 Linux 上这样启用：
//
//	sudo SSLLINK_TAP_TEST=1 go test -run 'Test(Tap|Tun)Linux' -v ./internal/ssllink/
//
// 不连网关，只验证设备层本身：创建网卡、配地址与路由、双向收发帧、撤销。
// 网卡在测试结束时随设备关闭而销毁，不在系统里留下任何东西。
//
// 两个测试分别覆盖两种设备形态：
//
//	TestTapLinuxDevice   二层 TAP（OpenTap 实际使用的形态）：数据面直接接网卡
//	TestTunLinuxDeviceL3 三层 TUN + packetdevice.go 的适配：内核没有二层设备的
//	                     平台（macOS utun）走的路径

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

func requireNetAdmin(t *testing.T) {
	t.Helper()
	if os.Getenv("SSLLINK_TAP_TEST") == "" {
		t.Skip("需要 root 或 CAP_NET_ADMIN 与 /dev/net/tun；设置 SSLLINK_TAP_TEST=1 启用")
	}
}

// 测试地址一律用文档保留地址段（RFC 5737），不与真实环境的地址混淆。
var (
	tapTestVIP      = netip.MustParseAddr("192.0.2.1")
	tapTestResource = netip.MustParsePrefix("198.51.100.0/24")
)

func TestTapLinuxDevice(t *testing.T) {
	requireNetAdmin(t)

	dev, err := OpenTap("")
	if err != nil {
		t.Fatalf("OpenTap: %v", err)
	}
	defer dev.Close()
	name := dev.Name()
	ifi, err := dev.Interface()
	if err != nil {
		t.Fatalf("读取网卡 %s: %v", name, err)
	}
	if len(ifi.HardwareAddr) != 6 {
		t.Fatalf("网卡 %s 的 MAC = %v，want 6 字节", name, ifi.HardwareAddr)
	}
	mtu, err := dev.MTU()
	if err != nil || mtu < 576 {
		t.Fatalf("网卡 %s 的 MTU = %d, %v，want 至少 576", name, mtu, err)
	}

	netw, err := dev.Configure(tapTestVIP, 24, []netip.Prefix{tapTestResource})
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if !hasAddress(t, name, netip.MustParsePrefix("192.0.2.1/24")) {
		t.Fatalf("网卡 %s 上没有隧道地址 192.0.2.1/24", name)
	}

	// 读方向 + 路由是否生效：向资源地址发包，内核应当在网卡上发出 ARP 请求。
	probe, err := net.Dial("udp", "198.51.100.9:9")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer probe.Close()
	if _, err := probe.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	frame := readFrame(t, dev)
	if got := binary.BigEndian.Uint16(frame[12:14]); got != ethTypeARP {
		t.Fatalf("期望 ARP 请求（说明路由指向了网卡），读到的以太类型是 %#x：% x", got, frame)
	}
	if !bytes.Equal(frame[ethHeaderLen+24:ethHeaderLen+28], []byte{198, 51, 100, 9}) {
		t.Fatalf("ARP 请求的目标不是资源地址: % x", frame[ethHeaderLen:])
	}

	// 写方向：代答 ARP 后，邻居变为可达，刚才排队的 UDP 包应从网卡发出。
	dp := NewDataPlane(DataPlaneConfig{Routes: []netip.Prefix{tapTestResource}})
	_, reply := dp.uplink(frame)
	if reply == nil {
		t.Fatal("数据面没有代答这条 ARP 请求")
	}
	if _, err := dev.Write(reply); err != nil {
		t.Fatalf("写入 ARP 应答: %v", err)
	}
	packet := readFrame(t, dev)
	if got := binary.BigEndian.Uint16(packet[12:14]); got != ethTypeIPv4 {
		t.Fatalf("代答后期望读出 IPv4 包，读到的以太类型是 %#x：% x", got, packet)
	}
	if !bytes.Equal(packet[ethHeaderLen+16:ethHeaderLen+20], []byte{198, 51, 100, 9}) {
		t.Fatalf("发出的包目的地址不是资源地址: % x", packet[ethHeaderLen:])
	}

	// 撤销：隧道地址从网卡上消失。
	if err := netw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if hasAddress(t, name, netip.MustParsePrefix("192.0.2.1/24")) {
		t.Fatal("Close 之后隧道地址仍在网卡上")
	}
}

func TestTunLinuxDeviceL3(t *testing.T) {
	requireNetAdmin(t)

	raw, err := openLinuxDev("", syscall.IFF_TUN|syscall.IFF_NO_PI)
	if err != nil {
		t.Fatalf("打开三层设备: %v", err)
	}
	defer raw.Close()
	dev := newL3Device(raw)

	netw, err := dev.Configure(tapTestVIP, 24, []netip.Prefix{tapTestResource})
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if !hasAddress(t, raw.name, netip.MustParsePrefix("192.0.2.1/24")) {
		t.Fatalf("网卡 %s 上没有隧道地址 192.0.2.1/24", raw.name)
	}

	// 上行：三层设备没有 ARP，内核直接把 IP 包交给网卡；适配后数据面原样接受。
	probe, err := net.Dial("udp", "198.51.100.9:9")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer probe.Close()
	if _, err := probe.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	frame := readFrame(t, dev)
	if got := binary.BigEndian.Uint16(frame[12:14]); got != ethTypeIPv4 {
		t.Fatalf("三层设备上不应出现 ARP，读到的以太类型是 %#x：% x", got, frame)
	}
	dp := NewDataPlane(DataPlaneConfig{Routes: []netip.Prefix{tapTestResource}})
	payload, reply := dp.uplink(frame)
	if payload == nil || reply != nil {
		t.Fatalf("数据面没有接受这个包（上线 % x，代答 % x）", payload, reply)
	}
	if got := payload[16:20]; !bytes.Equal(got, []byte{198, 51, 100, 9}) {
		t.Fatalf("上线的包目的地址 = %v，want 资源地址", got)
	}
	if got := binary.BigEndian.Uint16(payload[2:4]); int(got) != len(payload) {
		t.Fatalf("上线的包长度 %d 与 IP 总长 %d 不一致", len(payload), got)
	}

	// 下行：数据面组出的帧经适配去掉以太网头，三层设备上读出的是裸 IP 包。
	pkt := ipv4Packet(testRes, tapTestVIP, 17, []byte("world"))
	if _, err := dev.Write(dp.downlinkFrame(pkt)); err != nil {
		t.Fatalf("写入下行帧: %v", err)
	}
	if got := readFrame(t, raw); !bytes.Equal(got, pkt) {
		t.Fatalf("三层设备读出 % x，want 裸 IP 包 % x", got, pkt)
	}

	// 撤销：隧道地址从网卡上消失。
	if err := netw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if hasAddress(t, raw.name, netip.MustParsePrefix("192.0.2.1/24")) {
		t.Fatal("Close 之后隧道地址仍在网卡上")
	}

	// 与数据面的收尾顺序相同：先关设备（网卡随之销毁），再撤销配置。此时已经
	// 没有可撤销的东西，Close 必须按成功返回，不能报成清理失败。
	raw2, err := openLinuxDev("", syscall.IFF_TUN|syscall.IFF_NO_PI)
	if err != nil {
		t.Fatalf("再次打开三层设备: %v", err)
	}
	defer raw2.Close()
	netw2, err := newL3Device(raw2).Configure(tapTestVIP, 24, []netip.Prefix{tapTestResource})
	if err != nil {
		t.Fatalf("再次 Configure: %v", err)
	}
	if err := raw2.Close(); err != nil {
		t.Fatalf("关闭设备: %v", err)
	}
	if err := netw2.Close(); err != nil {
		t.Fatalf("网卡销毁后撤销配置应直接成功，却返回: %v", err)
	}
	if _, err := net.InterfaceByName(raw2.name); err == nil {
		t.Fatalf("设备关闭后网卡 %s 仍然存在", raw2.name)
	}
}

// hasAddress 报告网卡上是否有某个地址。
func hasAddress(t *testing.T, name string, want netip.Prefix) bool {
	t.Helper()
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("读取网卡 %s: %v", name, err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		t.Fatalf("读取网卡 %s 的地址: %v", name, err)
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p == want {
			return true
		}
	}
	return false
}

// readFrame 从网卡读一个帧，最多等 5 秒（内核发出第一次 ARP 请求前有延迟）。
func readFrame(t *testing.T, r io.Reader) []byte {
	t.Helper()
	type result struct {
		n   int
		err error
	}
	buf := make([]byte, tapFrameBuf)
	ch := make(chan result, 1)
	go func() {
		n, err := r.Read(buf)
		ch <- result{n, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("读网卡: %v", res.err)
		}
		return append([]byte{}, buf[:res.n]...)
	case <-time.After(5 * time.Second):
		t.Fatal("5 秒内没有从网卡读到帧")
		return nil
	}
}
