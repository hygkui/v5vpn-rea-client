//go:build windows

package ssllink

// tap_windows.go — M3 数据面：tap0901（TAP-Windows）虚拟网卡设备层。
//
// 官方 SslLink 客户端用 OpenVPN 移植的 tun.c/forward.c 驱动 tap0901 适配器
// （fm_winsdk 笔记 §6：open_tun by regedit / TAP-Windows Driver Version 9.21）。
// 本文件只做设备 I/O：打开适配器、置媒体状态、配置 TUN（裸 IP）模式、读写包。
// VIP/路由落地需管理员，由调用方（probe / service）用 netsh 完成。
//
// 线格式已由 ssl_encrypt.asm 确证：TAP 读出的裸 IP 包经 ssl_encrypt 封成标准
// TLCP 应用数据记录（0x17|ver|len）上线；故 TAP↔tlcp.Conn 直接双向泵即可。
//
// TAP IOCTL 编码：CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, n, METHOD_BUFFERED=0,
// FILE_ANY_ACCESS=0) = (0x22<<16) | (n<<2)。

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tapIoctlGetMac         = 0x220004 // 1
	tapIoctlGetVersion     = 0x220008 // 2
	tapIoctlGetMtu         = 0x22000C // 3
	tapIoctlConfigPtP      = 0x220014 // 5
	tapIoctlSetMediaStatus = 0x220018 // 6
	tapIoctlConfigTun      = 0x220028 // 10
)

// TAP 是一个打开的 tap0901 适配器句柄，提供裸 IP 包读写。
type TAP struct {
	handle windows.Handle
	guid   string
}

// OpenTAP 按 NetCfgInstanceId（GUID）打开 tap0901 适配器。
// 设备路径为 \\.\Global\{GUID}.tap。
func OpenTAP(guid string) (*TAP, error) {
	path, err := windows.UTF16PtrFromString(`\\.\Global\` + guid + `.tap`)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(path,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_SYSTEM, 0)
	if err != nil {
		return nil, fmt.Errorf("ssllink: 打开 TAP %s 失败（需管理员/适配器存在）: %w", guid, err)
	}
	return &TAP{handle: h, guid: guid}, nil
}

// Close 关闭适配器句柄。
func (t *TAP) Close() error { return windows.CloseHandle(t.handle) }

// ioctl 封装 DeviceIoControl（同步、METHOD_BUFFERED）。
func (t *TAP) ioctl(code uint32, in []byte, out []byte) (uint32, error) {
	var inPtr *byte
	if len(in) > 0 {
		inPtr = &in[0]
	}
	var outPtr *byte
	if len(out) > 0 {
		outPtr = &out[0]
	}
	var returned uint32
	err := windows.DeviceIoControl(t.handle, code, inPtr, uint32(len(in)), outPtr, uint32(len(out)), &returned, nil)
	if err != nil {
		return 0, err
	}
	return returned, nil
}

// SetMediaStatus 置适配器连接状态（true=Up）。对应 TAP_IOCTL_SET_MEDIA_STATUS。
// OpenVPN 同时传输入/输出缓冲（DWORD），输出不可为 nil。
func (t *TAP) SetMediaStatus(up bool) error {
	var v uint32
	if up {
		v = 1
	}
	in := (*[4]byte)(unsafe.Pointer(&v))[:]
	out := make([]byte, 4)
	_, err := t.ioctl(tapIoctlSetMediaStatus, in, out)
	if err != nil {
		return fmt.Errorf("ssllink: 置 TAP 媒体状态失败: %w", err)
	}
	return nil
}

// ConfigTun 配置 TUN（裸 IP，无以太网头）模式：本机 IP/网络/掩码。
// 对应 TAP_IOCTL_CONFIG_TUN，输入/输出均为 12 字节（3×IPv4）。配置后
// ReadFile/WriteFile 交换裸 IP 包（与官方 dev tun 一致）。
func (t *TAP) ConfigTun(ip, network net.IP, mask net.IPMask) error {
	in := make([]byte, 0, 12)
	in = append(in, ip.To4()...)
	in = append(in, network.To4()...)
	in = append(in, mask...)
	out := make([]byte, 12)
	_, err := t.ioctl(tapIoctlConfigTun, in, out)
	if err != nil {
		return fmt.Errorf("ssllink: 配置 TAP TUN 模式失败: %w", err)
	}
	return nil
}

// MAC 读取适配器 MAC（TAP_IOCTL_GET_MAC）。
func (t *TAP) MAC() (net.HardwareAddr, error) {
	out := make([]byte, 6)
	if _, err := t.ioctl(tapIoctlGetMac, nil, out); err != nil {
		return nil, err
	}
	return net.HardwareAddr(out), nil
}

// MTU 读取适配器 MTU（TAP_IOCTL_GET_MTU）。
func (t *TAP) MTU() (int, error) {
	out := make([]byte, 4)
	if _, err := t.ioctl(tapIoctlGetMtu, nil, out); err != nil {
		return 0, err
	}
	return int(*(*uint32)(unsafe.Pointer(&out[0]))), nil
}

// Read 读一个裸 IP 包（阻塞）。实现 io.Reader 语义但按包边界返回。
func (t *TAP) Read(p []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(t.handle, p, &n, nil)
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// Write 写一个裸 IP 包。
func (t *TAP) Write(p []byte) (int, error) {
	var n uint32
	err := windows.WriteFile(t.handle, p, &n, nil)
	if err != nil {
		return 0, err
	}
	return int(n), nil
}
