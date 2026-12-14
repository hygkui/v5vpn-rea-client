package ssllink

// tap.go — 数据面设备层的平台无关契约。
//
// 数据面（dataplane.go）只认"以太网帧"，不关心帧由哪块网卡、哪个操作系统
// 提供。各平台的差别全部收在设备层，按文件划分：
//
//	tap_windows.go      Windows：tap0901（随官方客户端安装的 TAP-Windows 驱动）
//	tap_linux.go        Linux：/dev/net/tun 的 TAP（内核自带）
//	tap_other.go        其余平台：未实现
//	packetdevice.go     三层设备的以太网帧适配（与平台无关）
//
// 用哪种网卡由协议决定，不由平台决定：网关在隧道里收发的是裸 IP 包，本机
// 协议栈则需要一块二层网卡来承载"资源地址是直连的"这一假象（ARP 代答）。
// 二层帧只存在于本进程与本机协议栈之间，所以只要操作系统提供二层 TAP，
// 同一套帧逻辑（去头 / 加头 / ARP 代答 / 前缀过滤）就原样适用；内核只有三层
// 设备的平台则由 packetdevice.go 在设备边界补上和去掉以太网头。
//
// 各平台的真实差异在"怎么拿到这块网卡、怎么配地址和路由、需要什么权限"：
//
//	平台     设备                                地址与路由                     权限
//	Windows  tap0901，驱动预装、网卡预先存在       AddIPAddress / IpForward API   管理员
//	Linux    /dev/net/tun，运行时创建、关闭即销毁   netlink                       root 或 CAP_NET_ADMIN
//
// macOS 的内核只有三层 utun，没有二层 TAP，设备层尚未实现；见
// docs/ssllink-dataplane.md 的跨平台一节。

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
)

// ErrUnsupportedPlatform 表示当前平台没有实现设备层。调用方应当把它当作
// "本平台暂不支持"提示给用户，而不是当作连接故障去重试。
var ErrUnsupportedPlatform = errors.New("ssllink: 当前平台暂不支持 SslLink 数据面（虚拟网卡设备层目前实现了 Windows 与 Linux）")

// TapDevice 是一块以太网模式的虚拟网卡：本机协议栈与数据面之间按帧交换。
// Read 返回一个完整的以太网帧，Write 写入一个完整的以太网帧。
//
// 设备层的全部平台差异都藏在这个接口后面；数据面与上层代码只依赖它。
type TapDevice interface {
	io.ReadWriteCloser

	// Name 返回系统里的网卡名。
	Name() string
	// Describe 返回一段供诊断输出使用的描述（设备类型、驱动版本等）。
	Describe() string
	// MTU 返回网卡 MTU。
	MTU() (int, error)
	// Interface 返回对应的网卡接口（含接口索引与 MAC）。
	Interface() (*net.Interface, error)
	// Configure 给网卡配置隧道地址与资源路由，需要管理员权限。资源路由是
	// on-link 的（只绑定网卡、不设下一跳），邻居解析由数据面的 ARP 代答完成。
	// 返回值的 Close 撤销全部已落地的地址与路由。
	Configure(vip netip.Addr, maskLen int, routes []netip.Prefix) (TapNetwork, error)
}

// TapNetwork 是 Configure 在系统里落地的地址与路由。Close 撤销全部，可重复调用。
type TapNetwork interface {
	Close() error
}

// validateIPv4Config 检查隧道地址是否合法。各平台的 Configure 共用同一条规则，
// 避免同一个配置在不同平台上一个接受、一个拒绝。
func validateIPv4Config(vip netip.Addr, maskLen int) error {
	if !vip.Is4() || vip.Zone() != "" || maskLen < 1 || maskLen > 32 {
		return fmt.Errorf("ssllink: 非法隧道地址 %s/%d", vip, maskLen)
	}
	return nil
}
