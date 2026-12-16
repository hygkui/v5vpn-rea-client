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
// 这个测试补的是单元测试覆盖不到的三类问题，三类都真实出现过：
//   - 与内核的接口约定：网卡 ioctl 必须经套接字下发、路由类型常量的取值、
//     描述符什么时候才能交给运行时轮询器；
//   - 内核的自发行为：网卡一启用，内核就在上面发组播报告、邻居发现之类的
//     维护帧，测试不能假定"下一个帧就是自己触发的那个"；
//   - 收发方向：写进虚拟网卡的包是交给协议栈的，不会回读出来。
//
// 两个测试分别覆盖两种设备形态：
//
//	TestTapLinuxDevice    二层 TAP（OpenTap 实际使用的形态）：数据面直接接网卡
//	TestTunLinuxDeviceL3  三层 TUN + packetdevice.go 的适配：内核没有二层设备的
//	                      平台（macOS utun）走的路径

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
	tapTestTargetIP = netip.MustParseAddr("198.51.100.9") // 资源网段里的一个地址

	protoICMP = byte(1) // IP 头里的协议号：ICMP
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
	// 读取先在空闲状态阻塞一会儿再发包：隧道空闲时读网卡必须安静地等待。
	probe, err := net.Dial("udp", "198.51.100.9:9")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer probe.Close()
	go func() {
		time.Sleep(time.Second)
		_, _ = probe.Write([]byte("hello"))
	}()
	isARPForTarget := func(f []byte) bool {
		return len(f) >= ethHeaderLen+arpPacketLen &&
			binary.BigEndian.Uint16(f[12:14]) == ethTypeARP &&
			bytes.Equal(f[ethHeaderLen+24:ethHeaderLen+28], v4(tapTestTargetIP))
	}
	frame := nextFrame(t, dev, "对资源地址的 ARP 请求（说明路由指向了网卡）", isARPForTarget)

	// 写方向：代答 ARP 后，邻居变为可达，刚才排队的 UDP 包应从网卡发出。
	dp := NewDataPlane(DataPlaneConfig{Routes: []netip.Prefix{tapTestResource}})
	payload, reply := dp.uplink(frame)
	if payload != nil || reply == nil {
		t.Fatalf("数据面应当代答这条 ARP 请求（上线 % x，代答 % x）", payload, reply)
	}
	if _, err := dev.Write(reply); err != nil {
		t.Fatalf("写入 ARP 应答: %v", err)
	}
	isIPv4ToTarget := func(f []byte) bool {
		return len(f) >= ethHeaderLen+ipv4HeaderLen &&
			binary.BigEndian.Uint16(f[12:14]) == ethTypeIPv4 &&
			bytes.Equal(f[ethHeaderLen+16:ethHeaderLen+20], v4(tapTestTargetIP))
	}
	packet := nextFrame(t, dev, "发往资源地址的 IPv4 包", isIPv4ToTarget)
	if got := packet[ethHeaderLen+12 : ethHeaderLen+16]; !bytes.Equal(got, v4(tapTestVIP)) {
		t.Fatalf("发出的包源地址 = %v，want 隧道地址 %s", got, tapTestVIP)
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
	if name := raw.Name(); len(name) < 4 || name[:3] != "tun" {
		t.Fatalf("三层设备的网卡名 = %q，want 以 tun 开头（与二层网卡区分）", name)
	}

	netw, err := dev.Configure(tapTestVIP, 24, []netip.Prefix{tapTestResource})
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if !hasAddress(t, raw.name, netip.MustParsePrefix("192.0.2.1/24")) {
		t.Fatalf("网卡 %s 上没有隧道地址 192.0.2.1/24", raw.name)
	}

	// 上行：三层设备没有 ARP，内核直接把 IP 包交给网卡；适配后数据面原样接受。
	// 发包之前先让读阻塞一会儿，覆盖"隧道空闲"时读网卡的情况：读必须安静地
	// 等到有包，不能报错返回。
	probe, err := net.Dial("udp", "198.51.100.9:9")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer probe.Close()
	go func() {
		time.Sleep(time.Second)
		_, _ = probe.Write([]byte("hello"))
	}()
	frame := nextFrame(t, dev, "三层设备上发出的 IPv4 包", func(f []byte) bool {
		return len(f) >= ethHeaderLen+ipv4HeaderLen &&
			binary.BigEndian.Uint16(f[12:14]) == ethTypeIPv4 &&
			bytes.Equal(f[ethHeaderLen+16:ethHeaderLen+20], v4(tapTestTargetIP))
	})
	dp := NewDataPlane(DataPlaneConfig{Routes: []netip.Prefix{tapTestResource}})
	payload, reply := dp.uplink(frame)
	if payload == nil || reply != nil {
		t.Fatalf("数据面没有接受这个包（上线 % x，代答 % x）", payload, reply)
	}
	if got := binary.BigEndian.Uint16(payload[2:4]); int(got) != len(payload) {
		t.Fatalf("上线的包长度 %d 与 IP 总长 %d 不一致", len(payload), got)
	}

	// 下行：写进三层设备的包是交给协议栈的。给隧道地址发一个 ICMP 回显请求，
	// 协议栈会回复；回复经资源路由从网卡发出，由适配读出。这一来一回走的是
	// 真实的内核协议栈。
	echo := ipv4Packet(tapTestTargetIP, tapTestVIP, protoICMP, icmpMessage(8))
	if _, err := dev.Write(dp.downlinkFrame(echo)); err != nil {
		t.Fatalf("写入下行帧: %v", err)
	}
	replyFrame := nextFrame(t, dev, "内核发出的 ICMP 回显应答", func(f []byte) bool {
		return len(f) >= ethHeaderLen+ipv4HeaderLen+8 &&
			binary.BigEndian.Uint16(f[12:14]) == ethTypeIPv4 &&
			f[ethHeaderLen+9] == protoICMP && f[ethHeaderLen+ipv4HeaderLen] == 0
	})
	if got := replyFrame[ethHeaderLen+12 : ethHeaderLen+16]; !bytes.Equal(got, v4(tapTestVIP)) {
		t.Fatalf("应答的源地址 = %v，want 隧道地址 %s", got, tapTestVIP)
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

// icmpMessage 组一个没有载荷的 ICMP 报文（8 字节：类型、代码、校验和、标识、序号）。
func icmpMessage(typ byte) []byte {
	m := []byte{typ, 0, 0, 0, 0x12, 0x34, 0, 1}
	binary.BigEndian.PutUint16(m[2:4], inetChecksum(m))
	return m
}

// nextFrame 反复读网卡，直到 pred 认可的那一帧。
//
// 内核在网卡启用后会在上面发组播报告、邻居发现之类的维护帧，所以不能假定
// "下一个读到的帧就是测试触发的那个"。数据面会丢弃这些帧。
func nextFrame(t *testing.T, r io.Reader, what string, pred func(frame []byte) bool) []byte {
	t.Helper()
	for i := 0; i < 64; i++ {
		frame := readFrame(t, r)
		if pred(frame) {
			return frame
		}
	}
	t.Fatalf("读了 64 帧也没有找到%s", what)
	return nil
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
