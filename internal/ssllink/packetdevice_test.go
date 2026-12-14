package ssllink

// packetdevice_test.go — 三层设备适配（packetdevice.go）的守卫测试。
//
// 用内存里的假三层设备（读写单位是裸 IP 包）验证适配不改变数据面的行为：
//   - 上行：IP 包补上以太网头后，数据面原样接受，上线内容仍是那个 IP 包；
//   - 下行：数据面给出的帧去掉以太网头后原样写入三层设备；
//   - 非 IP 的帧（ARP 代答）不写入三层设备；
//   - 除读写外的方法都转给底层设备。
//
// 各平台都会跑：适配逻辑与平台无关，而提供三层设备的平台（macOS）目前
// 还没有设备层实现。

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

// fakeL3 复用 fakeTAP 的读写队列模拟三层设备，并补齐 TapDevice 的其余方法。
type fakeL3 struct {
	*fakeTAP
	netw *fakeNetwork
}

func newFakeL3() *fakeL3 { return &fakeL3{fakeTAP: newFakeTAP(), netw: &fakeNetwork{}} }

// fakeNetwork 记录 Configure 是否被调用、返回的网络是否被撤销。
type fakeNetwork struct {
	configureCalls int
	closed         bool
}

func (n *fakeNetwork) Close() error { n.closed = true; return nil }

func (f *fakeL3) Name() string      { return "tun0" }
func (f *fakeL3) Describe() string  { return "fake 三层设备" }
func (f *fakeL3) MTU() (int, error) { return 1500, nil }
func (f *fakeL3) Interface() (*net.Interface, error) {
	return &net.Interface{Name: "tun0", Index: 7}, nil
}

func (f *fakeL3) Configure(netip.Addr, int, []netip.Prefix) (TapNetwork, error) {
	f.netw.configureCalls++
	return f.netw, nil
}

func TestL3DeviceReadsPacketsAsFrames(t *testing.T) {
	raw := newFakeL3()
	dev := newL3Device(raw)
	dp := newTestDataPlane()

	// 上行 IPv4 包：补上以太网头，数据面接受后上线的内容就是原来的包。
	pkt := ipv4Packet(testHost, testRes, 17, []byte("hello"))
	raw.reads <- pkt
	buf := make([]byte, tapFrameBuf)
	n, err := dev.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	frame := buf[:n]
	if got := binary.BigEndian.Uint16(frame[12:14]); got != ethTypeIPv4 {
		t.Fatalf("以太类型 = %#x，want %#x", got, ethTypeIPv4)
	}
	if !bytes.Equal(frame[0:6], l3HostMAC) || !bytes.Equal(frame[6:12], l3GatewayMAC) {
		t.Fatalf("帧头 MAC = % x / % x，want % x / % x", frame[0:6], frame[6:12], l3HostMAC, l3GatewayMAC)
	}
	payload, reply := dp.uplink(frame)
	if reply != nil || !bytes.Equal(payload, pkt) {
		t.Fatalf("上线内容 = % x（代答 % x），want 原始 IP 包 % x", payload, reply, pkt)
	}

	// IPv6 包按 0x86dd 封装。
	raw.reads <- ipv6Packet([]byte{1, 2, 3})
	n, err = dev.Read(buf)
	if err != nil {
		t.Fatalf("Read IPv6: %v", err)
	}
	if got := binary.BigEndian.Uint16(buf[12:14]); got != ethTypeIPv6 {
		t.Fatalf("IPv6 包的以太类型 = %#x，want %#x", got, ethTypeIPv6)
	}

	// 既不是 IPv4 也不是 IPv6：以太类型为 0，由数据面丢弃，不恐慌。
	raw.reads <- []byte{0x70, 1, 2, 3}
	n, err = dev.Read(buf)
	if err != nil {
		t.Fatalf("Read 非 IP: %v", err)
	}
	if got := binary.BigEndian.Uint16(buf[12:14]); got != 0 {
		t.Fatalf("非 IP 包的以太类型 = %#x，want 0", got)
	}
	if payload, reply := dp.uplink(buf[:n]); payload != nil || reply != nil {
		t.Fatalf("非 IP 包不应上线或代答：% x / % x", payload, reply)
	}
}

func TestL3DeviceWritesFramesAsPackets(t *testing.T) {
	raw := newFakeL3()
	dev := newL3Device(raw)
	dp := newTestDataPlane()

	// 下行：数据面组出的帧去掉以太网头后原样写入三层设备。
	pkt := ipv4Packet(testRes, testHost, 6, []byte("world"))
	if n, err := dev.Write(dp.downlinkFrame(pkt)); err != nil || n != ethHeaderLen+len(pkt) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if got := raw.nextWrite(t); !bytes.Equal(got, pkt) {
		t.Fatalf("写入三层设备 = % x，want 裸 IP 包 % x", got, pkt)
	}

	// ARP 代答帧不写入三层设备。
	arp := ethFrame(testTAPMAC, nil, ethTypeARP, make([]byte, arpPacketLen))
	if n, err := dev.Write(arp); err != nil || n != len(arp) {
		t.Fatalf("Write ARP = %d, %v，want 报告成功", n, err)
	}
	select {
	case got := <-raw.writes:
		t.Fatalf("ARP 帧不应写入三层设备：% x", got)
	default:
	}

	if _, err := dev.Write(make([]byte, ethHeaderLen-1)); err == nil {
		t.Fatal("不足一个以太网头的帧应报错")
	}
}

func TestL3DeviceDelegatesToUnderlyingDevice(t *testing.T) {
	raw := newFakeL3()
	dev := newL3Device(raw)

	if name := dev.Name(); name != "tun0" {
		t.Fatalf("Name = %q", name)
	}
	if mtu, err := dev.MTU(); err != nil || mtu != 1500 {
		t.Fatalf("MTU = %d, %v", mtu, err)
	}
	ifc, err := dev.Interface()
	if err != nil || ifc.Index != 7 {
		t.Fatalf("Interface = %v, %v", ifc, err)
	}
	vip := netip.MustParseAddr("192.0.2.1")
	netw, err := dev.Configure(vip, 24, nil)
	if err != nil || raw.netw.configureCalls != 1 || netw != TapNetwork(raw.netw) {
		t.Fatalf("Configure = %v（调用 %d 次），want 转给底层设备", err, raw.netw.configureCalls)
	}
	if err := netw.Close(); err != nil || !raw.netw.closed {
		t.Fatalf("TapNetwork.Close = %v（closed=%v）", err, raw.netw.closed)
	}

	// 关闭适配器即关闭底层设备。
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	buf := make([]byte, tapFrameBuf)
	if _, err := dev.Read(buf); err == nil {
		t.Fatal("关闭后 Read 应返回错误")
	}
}
