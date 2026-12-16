package ssllink

// packetdevice.go — 三层设备的以太网帧适配。
//
// 数据面按官方实现工作在以太网帧上（去头 / 加头 / ARP 代答），而线缆上只有裸
// IP 包：以太网头只存在于本进程与本机协议栈之间，从不发给网关。所以内核只
// 提供三层设备的平台（macOS 的 utun）不需要另一套数据面——在设备边界补上和
// 去掉这个本机封套，二层与三层设备共用同一个 DataPlane。
//
// 三层设备上没有 ARP：资源路由在协议栈看来是直连的点对点路由，包直接交给
// 网卡，不经过邻居解析。因此 ARP 代答计数在这类设备上恒为 0，属正常现象。
//
// 本文件没有构建标签：适配逻辑与平台无关，各平台的单元测试都会跑到。
// Windows、Linux 的设备层直接提供二层网卡；用到它的是内核没有二层设备的
// 平台（见 tap_other.go）。

import (
	"encoding/binary"
	"io"
	"net"
)

var (
	// l3HostMAC、l3GatewayMAC 是适配时写进帧头的两个 MAC。三层设备上协议栈
	// 不解析它们，取值只影响诊断输出的可读性：主机侧沿用守卫测试里的本地
	// 管理地址，网关侧沿用代答用的假网关前缀。
	l3HostMAC    = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	l3GatewayMAC = net.HardwareAddr{0x00, 0x22, 0x33, 0x44, 0x00, 0x00}
)

// l3Device 把一块三层设备适配成 TapDevice。
//
// 底层设备的 Read 一次返回一个裸 IP 包、Write 一次写入一个裸 IP 包；地址与
// 路由的配置方式与二层设备相同，原样转给底层设备。
type l3Device struct {
	TapDevice // 底层三层设备；除读写外的各个方法直接沿用
}

var _ TapDevice = (*l3Device)(nil)

func newL3Device(dev TapDevice) *l3Device { return &l3Device{TapDevice: dev} }

// Read 从三层设备读一个 IP 包，前置以太网头后放入 p。
func (d *l3Device) Read(p []byte) (int, error) {
	if len(p) <= ethHeaderLen {
		return 0, io.ErrShortBuffer
	}
	n, err := d.TapDevice.Read(p[ethHeaderLen:])
	if n == 0 {
		return 0, err
	}
	// 以太类型按 IP 版本取值；两者都不是时置 0，交给数据面按丢弃处理。
	pkt := p[ethHeaderLen : ethHeaderLen+n]
	etherType := uint16(0)
	switch pkt[0] >> 4 {
	case 4:
		etherType = ethTypeIPv4
	case 6:
		etherType = ethTypeIPv6
	}
	copy(p[0:6], l3HostMAC)
	copy(p[6:12], l3GatewayMAC)
	binary.BigEndian.PutUint16(p[12:14], etherType)
	return n + ethHeaderLen, err
}

// Write 去掉以太网头，把 IP 包写入三层设备。
//
// 不是 IP 的帧（数据面代答的 ARP）不写入：三层设备上本不该出现 ARP 请求。
// 仍报告整帧写入成功，避免数据面把一次正常丢弃当成网卡故障。
func (d *l3Device) Write(p []byte) (int, error) {
	if len(p) < ethHeaderLen {
		return 0, io.ErrShortBuffer
	}
	switch binary.BigEndian.Uint16(p[12:14]) {
	case ethTypeIPv4, ethTypeIPv6:
	default:
		return len(p), nil
	}
	if _, err := d.TapDevice.Write(p[ethHeaderLen:]); err != nil {
		return 0, err
	}
	return len(p), nil
}
