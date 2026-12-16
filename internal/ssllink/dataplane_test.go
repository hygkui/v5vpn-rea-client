package ssllink

// dataplane_test.go — 数据面守卫测试。用包边界的 fakeTAP 模拟以太网模式的
// tap0901、framedConn(net.Pipe) 模拟握手后的隧道，不依赖真实驱动/管理员。
//
// 断言的是对照 fm_winsdk 反汇编得到的转发规则（dataplane.go 头注释）：
//   - 只有目的地址落在资源前缀内的帧才上线，上线时去掉 14 字节以太网头；
//   - 命中资源前缀的 ARP 请求由本机代答，不上线；
//   - 下行按 IP 总长切包，每包补 14 字节以太网头；
//   - ctx 取消 / 隧道断开都会关闭两侧。

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// 夹具一律用文档保留地址段（RFC 5737/4291）与本地管理 MAC，不写真实环境的地址。
var (
	testTAPMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	testHost   = netip.MustParseAddr("192.0.2.6")
	testRes    = netip.MustParseAddr("198.51.100.9")
	testOther  = netip.MustParseAddr("192.0.2.1")
)

// fakeTAP 是一个包边界的 io.ReadWriter+Closer：reads 供给 Read，writes 记录 Write。
type fakeTAP struct {
	reads     chan []byte
	writes    chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newFakeTAP() *fakeTAP {
	return &fakeTAP{
		reads:  make(chan []byte, 8),
		writes: make(chan []byte, 8),
		closed: make(chan struct{}),
	}
}

func (f *fakeTAP) Read(p []byte) (int, error) {
	select {
	case pkt, ok := <-f.reads:
		if !ok {
			return 0, io.EOF
		}
		return copy(p, pkt), nil
	case <-f.closed:
		return 0, io.EOF
	}
}

func (f *fakeTAP) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case f.writes <- cp:
	default:
	}
	return len(p), nil
}

func (f *fakeTAP) Close() error {
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

// nextWrite 取下一帧写往网卡的数据。
func (f *fakeTAP) nextWrite(t *testing.T) []byte {
	t.Helper()
	select {
	case w := <-f.writes:
		return w
	case <-time.After(2 * time.Second):
		t.Fatal("网卡未收到帧")
		return nil
	}
}

// v4 返回 IPv4 地址的 4 字节表示（可切片）。
func v4(addr netip.Addr) []byte {
	a := addr.As4()
	return a[:]
}

// ethFrame 组一个带 14 字节以太网头的帧。
func ethFrame(dst, src net.HardwareAddr, etherType uint16, payload []byte) []byte {
	f := make([]byte, ethHeaderLen+len(payload))
	copy(f[0:6], dst)
	copy(f[6:12], src)
	binary.BigEndian.PutUint16(f[12:14], etherType)
	copy(f[ethHeaderLen:], payload)
	return f
}

// ipv4Packet 组一个 IPv4 包（无选项），总长度与头部校验和正确。
func ipv4Packet(src, dst netip.Addr, proto byte, payload []byte) []byte {
	p := make([]byte, ipv4HeaderLen+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:6], 7)
	p[8] = 64
	p[9] = proto
	copy(p[12:16], v4(src))
	copy(p[16:20], v4(dst))
	copy(p[ipv4HeaderLen:], payload)
	binary.BigEndian.PutUint16(p[10:12], inetChecksum(p[:ipv4HeaderLen]))
	return p
}

// ipv6Packet 组一个 IPv6 包（无扩展头）。
func ipv6Packet(payload []byte) []byte {
	p := make([]byte, 40+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(len(payload)))
	p[6] = 6 // TCP
	p[7] = 64
	copy(p[40:], payload)
	return p
}

// arpFrame 组一个以太网/IPv4 ARP 帧。
func arpFrame(op uint16, sha net.HardwareAddr, spa, tpa netip.Addr) []byte {
	arp := make([]byte, arpPacketLen)
	binary.BigEndian.PutUint16(arp[0:2], arpHtypeEth)
	binary.BigEndian.PutUint16(arp[2:4], ethTypeIPv4)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], op)
	copy(arp[8:14], sha)
	copy(arp[14:18], v4(spa))
	copy(arp[24:28], v4(tpa))
	return ethFrame(net.HardwareAddr{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, sha, ethTypeARP, arp)
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func newTestDataPlane() *DataPlane {
	return NewDataPlane(DataPlaneConfig{
		Routes: ResourcePrefixes([]Route{{IP: net.IP(v4(testRes)), PrefixLen: 32}}),
		TAPMAC: testTAPMAC,
	})
}

// 地址用 net.ParseIP 的原始 16 字节形式，与 DecodeLoginResponse 的产出一致
// （IPv4 也是 ::ffff:a.b.c.d）。
//
// 回归守卫：早先这里写成 .To4()，掩盖了一个缺陷——真实登录响应的路由全部被
// 当成"非 IPv4"跳过，网卡上 0 条资源路由、数据面把所有帧丢弃。
func TestRoutePrefixes(t *testing.T) {
	got := ResourcePrefixes([]Route{
		{IP: net.ParseIP("203.0.113.0"), PrefixLen: 24},
		{IP: net.ParseIP("192.0.2.130"), PrefixLen: 25},        // 主机位应被清掉
		{IP: net.ParseIP("198.51.100.1"), PrefixLen: 33},       // 非法前缀长度
		{IP: net.ParseIP("2001:db8::1"), PrefixLen: 64},        // 非 IPv4
		{IP: net.IPv4(203, 0, 113, 77), PrefixLen: 28},         // 4 字节形式同样接受
		{IP: net.ParseIP("::ffff:192.0.2.200"), PrefixLen: 24}, // 显式 4-in-6
		{IP: nil, PrefixLen: 24},                               // 非法地址
	})
	want := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("192.0.2.128/25"),
		netip.MustParsePrefix("203.0.113.64/28"),
		netip.MustParsePrefix("192.0.2.0/24"),
	}
	if len(got) != len(want) {
		t.Fatalf("前缀个数 = %d，want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("前缀 #%d = %v，want %v", i, got[i], want[i])
		}
	}
}

// 上行：帧被网卡补齐到以太网最小帧长时，只取 IP 总长度以内的字节；帧里装不下
// 整个 IP 包（被截断）时丢弃，不把残包发给网关。
func TestUplinkTrimsEthernetPaddingAndDropsTruncated(t *testing.T) {
	d := newTestDataPlane()
	gw := net.HardwareAddr{0x00, 0x22, 0x33, 0x44, 0x0A, 0x0B}
	ack := ipv4Packet(testHost, testRes, 6, nil) // 40 字节，加以太网头只有 54
	if len(ack)+ethHeaderLen >= 60 {
		t.Fatalf("夹具太长，测不到补齐: %d", len(ack))
	}
	padded := ethFrame(gw, testTAPMAC, ethTypeIPv4, append(append([]byte{}, ack...), make([]byte, 60)...))
	payload, _ := d.uplink(padded)
	if !bytes.Equal(payload, ack) {
		t.Fatalf("上线的包 = % x（%d 字节），want 恰好一个 IP 包（%d 字节）", payload, len(payload), len(ack))
	}
	truncated := ethFrame(gw, testTAPMAC, ethTypeIPv4, ack[:len(ack)-4])
	if payload, _ := d.uplink(truncated); payload != nil {
		t.Fatalf("截断的包不应上线，得到 % x", payload)
	}
}

// 上行：目的地址命中资源前缀的 IPv4 帧，去掉以太网头后上线。
func TestUplinkStripsEthernetHeaderForMatchingIPv4(t *testing.T) {
	d := newTestDataPlane()
	pkt := ipv4Packet(testHost, testRes, 1, []byte("echo"))
	gw := net.HardwareAddr{0x00, 0x22, 0x33, 0x44, 0x0A, 0x0B}

	payload, reply := d.uplink(ethFrame(gw, testTAPMAC, ethTypeIPv4, pkt))
	if reply != nil {
		t.Fatalf("IPv4 帧不应产生本机回帧: %x", reply)
	}
	if !bytes.Equal(payload, pkt) {
		t.Fatalf("上线载荷应为裸 IP 包:\n got %x\nwant %x", payload, pkt)
	}
	if s := d.Stats(); s.Uplink != 1 || s.Dropped != 0 {
		t.Fatalf("统计 = %+v，want Uplink=1 Dropped=0", s)
	}
	// 首个上线帧的以太网头被记下，供下行交换方向复用。
	dst, src := d.downlinkMACs()
	if !bytes.Equal(dst, testTAPMAC) || !bytes.Equal(src, gw) {
		t.Fatalf("学到的下行 MAC = (%s, %s)，want (%s, %s)", dst, src, testTAPMAC, gw)
	}
}

// 上行：目的地址不在资源前缀内的帧一律丢弃，不上线也不回帧。
func TestUplinkDropsUnmatchedDestinations(t *testing.T) {
	d := newTestDataPlane()
	gw := net.HardwareAddr{0x00, 0x22, 0x33, 0x44, 0x0A, 0x0B}

	for name, frame := range map[string][]byte{
		"IPv4 目的不在资源内": ethFrame(gw, testTAPMAC, ethTypeIPv4, ipv4Packet(testHost, testOther, 6, nil)),
		"IPv6":         ethFrame(gw, testTAPMAC, ethTypeIPv6, ipv6Packet(nil)),
		"未知以太类型":       ethFrame(gw, testTAPMAC, 0x8899, []byte{1, 2, 3}),
		"不足一个以太网头":     []byte{1, 2, 3},
		"IPv4 头不完整":    ethFrame(gw, testTAPMAC, ethTypeIPv4, []byte{0x45, 0}),
	} {
		payload, reply := d.uplink(frame)
		if payload != nil || reply != nil {
			t.Errorf("%s: 应丢弃，got payload=%x reply=%x", name, payload, reply)
		}
	}
	if s := d.Stats(); s.Uplink != 0 || s.Dropped != 5 {
		t.Errorf("统计 = %+v，want Uplink=0 Dropped=5", s)
	}
}

// 上行：命中资源前缀的 ARP 请求由本机代答，不上线。代答布局对照 sub_10004a50。
func TestUplinkAnswersARPForResource(t *testing.T) {
	d := newTestDataPlane()
	reqMAC := net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	req := arpFrame(arpOpRequest, reqMAC, testHost, testRes)

	payload, reply := d.uplink(req)
	if payload != nil {
		t.Fatalf("ARP 请求不应上线: %x", payload)
	}
	if reply == nil {
		t.Fatal("资源地址的 ARP 请求应被代答")
	}
	if len(reply) != arpReplyLen {
		t.Fatalf("代答帧长 = %d，want %d", len(reply), arpReplyLen)
	}
	arp := reply[ethHeaderLen:]
	checks := []struct {
		what string
		got  []byte
		want []byte
	}{
		{"以太网目的 MAC", reply[0:6], reqMAC},
		{"以太网源 MAC（官方为全零）", reply[6:12], make([]byte, 6)},
		{"以太类型", reply[12:14], []byte{0x08, 0x06}},
		{"op", arp[6:8], []byte{0x00, 0x02}},
		{"SPA = 请求的 TPA", arp[14:18], v4(testRes)},
		{"THA = 请求的 SHA", arp[18:24], reqMAC},
		{"TPA = 请求的 SPA", arp[24:28], v4(testHost)},
	}
	for _, c := range checks {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s = %x，want %x", c.what, c.got, c.want)
		}
	}
	if !bytes.HasPrefix(arp[8:14], fakeGatewayMACPrefix) || len(arp[8:14]) != 6 {
		t.Errorf("SHA = %x，应以 %x 开头（假网关 MAC）", arp[8:14], fakeGatewayMACPrefix)
	}
	if s := d.Stats(); s.ARPReplies != 1 || s.Uplink != 0 {
		t.Errorf("统计 = %+v，want ARPReplies=1 Uplink=0", s)
	}
}

// 上行：不该代答的 ARP 一律丢弃——目标不在资源内、或是 ARP 应答。
func TestUplinkIgnoresOtherARP(t *testing.T) {
	d := newTestDataPlane()
	reqMAC := net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}

	for name, frame := range map[string][]byte{
		"目标不在资源内":      arpFrame(arpOpRequest, reqMAC, testHost, testOther),
		"ARP 应答":       arpFrame(arpOpReply, reqMAC, testHost, testRes),
		"ARP 包不完整":     ethFrame(reqMAC, testTAPMAC, ethTypeARP, []byte{0, 1}),
		"非 IPv4 的 ARP": ethFrame(reqMAC, testTAPMAC, ethTypeARP, []byte{0, 1, 8, 0, 6, 4, 0, 1}),
	} {
		payload, reply := d.uplink(frame)
		if payload != nil || reply != nil {
			t.Errorf("%s: 应丢弃，got payload=%x reply=%x", name, payload, reply)
		}
	}
	if s := d.Stats(); s.ARPReplies != 0 {
		t.Errorf("统计 = %+v，want ARPReplies=0", s)
	}
}

// 下行：按 IP 总长切包，每包补以太网头；学到了上行帧头后交换方向复用。
func TestDownlinkFrames(t *testing.T) {
	d := newTestDataPlane()
	p4 := ipv4Packet(testRes, testHost, 1, []byte("reply"))
	p6 := ipv6Packet([]byte{1, 2, 3})

	// 尚未学到上行帧头：目的 MAC 用配置的网卡 MAC，源 MAC 用假网关 MAC。
	frame := d.downlinkFrame(p4)
	if !bytes.Equal(frame, ethFrame(testTAPMAC, d.fakeMAC, ethTypeIPv4, p4)) {
		t.Fatalf("未学到上行头时的下行帧 = %x", frame)
	}

	// 一个上行帧之后：目的 = 上行帧的源 MAC（网卡），源 = 上行帧的目的 MAC（假网关）。
	gw := net.HardwareAddr{0x00, 0x22, 0x33, 0x44, 0x0C, 0x0D}
	d.uplink(ethFrame(gw, testTAPMAC, ethTypeIPv4, ipv4Packet(testHost, testRes, 1, []byte("echo"))))
	if frame = d.downlinkFrame(p4); !bytes.Equal(frame, ethFrame(testTAPMAC, gw, ethTypeIPv4, p4)) {
		t.Fatalf("学到上行头后的下行帧 = %x", frame)
	}
	if frame = d.downlinkFrame(p6); !bytes.Equal(frame, ethFrame(testTAPMAC, gw, ethTypeIPv6, p6)) {
		t.Fatalf("IPv6 下行帧 = %x", frame)
	}
}

func TestSplitIP(t *testing.T) {
	p4 := ipv4Packet(testRes, testHost, 1, []byte{1, 2, 3})
	p6 := ipv6Packet([]byte{4, 5, 6, 7, 8})
	tests := []struct {
		name string
		in   []byte
		want [][]byte
	}{
		{"单个 IPv4", p4, [][]byte{p4}},
		{"单个 IPv6", p6, [][]byte{p6}},
		{"IPv4 + IPv6 批量", append(append([]byte{}, p4...), p6...), [][]byte{p4, p6}},
		{"两个 IPv4 批量", append(append([]byte{}, p4...), p4...), [][]byte{p4, p4}},
		{"尾随垃圾被丢弃", append(append([]byte{}, p4...), 0x99, 0x98), [][]byte{p4}},
		{"非 IP 开头", []byte{0x99, 0x98, 0x97}, nil},
		{"IPv4 总长字段为 0", []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0}, nil},
		{"IPv4 被截断", p4[:len(p4)-1], nil},
		{"IPv6 被截断", p6[:len(p6)-1], nil},
		{"IPv6 头不完整", p6[:30], nil},
		{"空", nil, nil},
	}
	for _, tt := range tests {
		got := splitIP(tt.in)
		if len(got) != len(tt.want) {
			t.Errorf("%s: 切出 %d 个包，want %d", tt.name, len(got), len(tt.want))
			continue
		}
		for i := range got {
			if !bytes.Equal(got[i], tt.want[i]) {
				t.Errorf("%s: 包 #%d = %x，want %x", tt.name, i, got[i], tt.want[i])
			}
		}
	}
}

// 端到端（fakeTAP + framedConn）：上行去头上一个记录；下行一个记录里两个包
// 拆成两帧。线缆上每个记录带 u32 LE 长度前缀。
func TestDataPlaneRunForwardsBothWays(t *testing.T) {
	tap := newFakeTAP()
	tunnelEnd, peer := net.Pipe()
	defer peer.Close()
	tunnel := newFramedConn(tunnelEnd)
	tunnel.enableFraming()

	d := newTestDataPlane()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx, tap, tunnel) }()

	// 上行：命中的 IPv4 帧 → 隧道对端读到 [len][裸 IP 包]。
	echo := ipv4Packet(testHost, testRes, 1, []byte("echo"))
	gw := net.HardwareAddr{0x00, 0x22, 0x33, 0x44, 0x0A, 0x0B}
	tap.reads <- ethFrame(gw, testTAPMAC, ethTypeIPv4, echo)
	if got := readFramed(t, peer); !bytes.Equal(got, echo) {
		t.Fatalf("隧道侧读到的上线载荷 = %x，want %x（去掉以太网头）", got, echo)
	}

	// 上行：不命中的帧与 ARP 请求都不应出现在隧道上（ARP 只在本机代答）。
	tap.reads <- ethFrame(gw, testTAPMAC, ethTypeIPv4, ipv4Packet(testHost, testOther, 6, nil))
	tap.reads <- arpFrame(arpOpRequest, testTAPMAC, testHost, testRes)
	if w := tap.nextWrite(t); w[12] != 0x08 || w[13] != 0x06 || !bytes.Equal(w[ethHeaderLen+14:ethHeaderLen+18], v4(testRes)) {
		t.Fatalf("ARP 请求应被本机代答，实际写入网卡的帧 = %x", w)
	}

	// 下行：一个记录里两个包 → 网卡收到两帧，各带以太网头。
	reply4 := ipv4Packet(testRes, testHost, 1, []byte("reply"))
	reply6 := ipv6Packet([]byte{1, 2})
	wire := binary.LittleEndian.AppendUint32(nil, uint32(len(reply4)+len(reply6)))
	wire = append(wire, reply4...)
	wire = append(wire, reply6...)
	go func() { _, _ = peer.Write(wire) }()
	if w := tap.nextWrite(t); !bytes.Equal(w, ethFrame(testTAPMAC, gw, ethTypeIPv4, reply4)) {
		t.Fatalf("下行 IPv4 帧 = %x", w)
	}
	if w := tap.nextWrite(t); !bytes.Equal(w, ethFrame(testTAPMAC, gw, ethTypeIPv6, reply6)) {
		t.Fatalf("下行 IPv6 帧 = %x", w)
	}

	// ctx 取消：返回 nil 并关闭两侧。
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ctx 取消应返回 nil，got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ctx 取消后数据面未退出")
	}
	select {
	case <-tap.closed:
	default:
		t.Fatal("ctx 取消后网卡未被关闭")
	}
}

func TestDataPlaneRunClosesBothWhenTunnelEnds(t *testing.T) {
	tap := newFakeTAP()
	tunnelEnd, peer := net.Pipe()
	tunnel := newFramedConn(tunnelEnd)
	tunnel.enableFraming()

	done := make(chan error, 1)
	go func() { done <- newTestDataPlane().Run(context.Background(), tap, tunnel) }()

	// 对端关闭 → 隧道 Read 得 EOF → 数据面返回错误并关闭网卡。
	peer.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("隧道关闭后应返回非 nil 错误")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("隧道关闭后数据面未退出")
	}
	select {
	case <-tap.closed:
	default:
		t.Fatal("隧道关闭后网卡未被关闭")
	}
}
