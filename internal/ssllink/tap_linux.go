//go:build linux

package ssllink

// tap_linux.go — 数据面的 Linux 设备层：/dev/net/tun 的 TAP（以太网模式）。
// 平台无关的契约见 tap.go。
//
// Linux 内核自带二层 TAP，不需要额外驱动，数据面的帧逻辑（去头 / 加头 /
// ARP 代答）原样适用。与 Windows 的差别都在"怎么拿到网卡、怎么配地址和路由"：
//
//	网卡      打开 /dev/net/tun，用 TUNSETIFF（IFF_TAP | IFF_NO_PI）创建一块
//	          非持久的 tapN。网卡随文件描述符存在：关闭即销毁，地址和路由随之
//	          消失，进程被强杀也不会留下残留，不需要像 Windows 那样清理。
//	地址/路由  走内核的路由 netlink 接口（RTM_NEWADDR / RTM_NEWROUTE），不依赖
//	          ip、ifconfig 这类外部命令——最小系统、受控环境里不一定有，从桌面
//	          启动的进程也未必找得到 /usr/sbin。
//	权限      创建网卡和改路由都需要 root 或 CAP_NET_ADMIN。
//	ioctl     TUNSETIFF 在设备文件上执行；读改网卡标志（IFF_UP）必须经 IP 套接字
//	          下发，设备文件不接受这类命令（实测返回 EINVAL）。
//	I/O       设备文件以非阻塞方式打开，挂上网卡之后才交给 os.NewFile，由运行时
//	          轮询器（epoll）接管：读阻塞时只挂起协程，关闭文件即可唤醒。
//
// netlink 报文的构造与应答解析在 netlinkmsg.go（纯函数，各平台都有单元测试）。

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const (
	tunDevice = "/dev/net/tun"

	// ifreqSize 是 struct ifreq 在 64 位 Linux 上的大小：16 字节网卡名 + 24 字节
	// 联合体。项目支持的 Linux 平台只有 amd64 / arm64，二者相同。
	ifreqSize = 40
)

// linuxTap 是 /dev/net/tun 上的一块 TAP 网卡。
type linuxTap struct {
	f    *os.File
	name string
}

var _ TapDevice = (*linuxTap)(nil)

// OpenTap 创建一块以太网模式的 TAP 网卡。
//
// selector 是网卡名（如 "tap0"）；留空时由内核分配一个空闲编号。网卡在本设备
// 关闭时销毁，不会与其它进程的网卡混淆。需要 root 或 CAP_NET_ADMIN。
func OpenTap(selector string) (TapDevice, error) {
	return openLinuxDev(selector, syscall.IFF_TAP|syscall.IFF_NO_PI)
}

// openLinuxDev 打开 /dev/net/tun 并按 flags 创建网卡（IFF_TAP 或 IFF_TUN，都不带
// 包信息头）。对外用 OpenTap；三层模式（IFF_TUN）目前只在设备层测试里使用，
// 用来在真实内核上验证 packetdevice.go 的三层适配。
func openLinuxDev(selector string, flags uint16) (*linuxTap, error) {
	// 以非阻塞方式打开，先挂上网卡，之后才交给 os.NewFile。
	//
	// 不能用 os.OpenFile：它在打开的那一刻就把描述符交给运行时的轮询器，而
	// 此时设备还没有执行 TUNSETIFF、没有挂上网卡，内核对它的 poll 返回
	// EPOLLERR。Go 1.27 起这个事件会被记在描述符上，之后第一次真正需要阻塞
	// 等待的读直接返回 "not pollable"，而不是等到有包为止（2026-12-14 在真实
	// 内核上踩到：隧道空闲时读网卡正是这种情况，之前"有包可读"的读都碰不到
	// 它）。挂上网卡之后再注册，轮询器看到的就一直是正常状态。
	fd, err := syscall.Open(tunDevice, syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ENODEV):
			return nil, fmt.Errorf("ssllink: 系统没有 %s（需要内核启用 TUN/TAP；容器里还要放开这个设备）", tunDevice)
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return nil, fmt.Errorf("ssllink: 打开 %s 被拒绝: %w", tunDevice, err)
		}
		return nil, fmt.Errorf("ssllink: 打开 %s 失败: %w", tunDevice, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = syscall.Close(fd)
		}
	}()
	name := strings.TrimSpace(selector)
	if name == "" {
		// 让内核挑一个空闲编号；名字按设备形态取，诊断输出里一眼能分辨二层 / 三层。
		if flags&syscall.IFF_TUN != 0 {
			name = "tun%d"
		} else {
			name = "tap%d"
		}
	}
	if len(name) >= 16 {
		// ifr_name 是 16 字节，必须留一个字节放结束符。
		return nil, fmt.Errorf("ssllink: 网卡名 %q 过长（最多 15 个字符）", name)
	}

	var ifr [ifreqSize]byte
	copy(ifr[:], name)
	binary.NativeEndian.PutUint16(ifr[16:18], flags)
	// TUNSETIFF 必须在设备文件本身上执行；执行后描述符保持非阻塞模式。
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TUNSETIFF), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		if errors.Is(errno, syscall.EPERM) {
			return nil, errors.New("ssllink: 创建虚拟网卡被拒绝（需要 root 或 CAP_NET_ADMIN）")
		}
		return nil, fmt.Errorf("ssllink: 创建虚拟网卡失败: %w", errno)
	}
	ok = true
	// os.NewFile 发现描述符是非阻塞模式，会把它交给运行时轮询器：读阻塞时只
	// 挂起协程，关闭文件即可唤醒。
	return &linuxTap{f: os.NewFile(uintptr(fd), tunDevice), name: cString(ifr[:16])}, nil
}

// ifIoctl 经一个 IP 套接字执行网卡 ioctl（SIOCGIFFLAGS / SIOCSIFFLAGS）。
func ifIoctl(req uint, ifr *[ifreqSize]byte) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_IP)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return errno
	}
	return nil
}

// Read 读一个以太网帧（阻塞，直到有帧、出错或设备被关闭）。
func (t *linuxTap) Read(p []byte) (int, error) { return t.f.Read(p) }

// Write 写一个以太网帧。
func (t *linuxTap) Write(p []byte) (int, error) { return t.f.Write(p) }

// Close 关闭设备。网卡随之销毁，挂在它上面的地址与路由一并消失。
func (t *linuxTap) Close() error { return t.f.Close() }

func (t *linuxTap) Name() string { return t.name }

func (t *linuxTap) Describe() string { return tunDevice + " " + t.name }

// MTU 返回网卡 MTU。TAP 设备默认 1500。
func (t *linuxTap) MTU() (int, error) {
	ifi, err := net.InterfaceByName(t.name)
	if err != nil {
		return 0, err
	}
	return ifi.MTU, nil
}

func (t *linuxTap) Interface() (*net.Interface, error) {
	return net.InterfaceByName(t.name)
}

// Configure 给网卡配置隧道地址与资源路由，需要 root 或 CAP_NET_ADMIN。
func (t *linuxTap) Configure(vip netip.Addr, maskLen int, routes []netip.Prefix) (TapNetwork, error) {
	if err := validateIPv4Config(vip, maskLen); err != nil {
		return nil, err
	}
	ifi, err := net.InterfaceByName(t.name)
	if err != nil {
		return nil, err
	}
	// 先启用网卡：地址要加在已启用的网卡上，内核才会为资源地址做邻居解析。
	var ifr [ifreqSize]byte
	copy(ifr[:], t.name)
	if err := ifIoctl(syscall.SIOCGIFFLAGS, &ifr); err != nil {
		return nil, fmt.Errorf("ssllink: 读取网卡 %s 标志失败: %w", t.name, err)
	}
	binary.NativeEndian.PutUint16(ifr[16:18], binary.NativeEndian.Uint16(ifr[16:18])|syscall.IFF_UP)
	if err := ifIoctl(syscall.SIOCSIFFLAGS, &ifr); err != nil {
		return nil, fmt.Errorf("ssllink: 启用网卡 %s 失败: %w", t.name, err)
	}
	index := uint32(ifi.Index)

	sock, err := openNetlink()
	if err != nil {
		return nil, err
	}
	n := &linuxNetwork{sock: sock, index: index, vip: vip, maskLen: maskLen}
	fail := func(err error) (TapNetwork, error) {
		_ = n.Close()
		return nil, err
	}

	if err := sock.request("添加隧道地址", func(seq uint32) []byte {
		return nlAddrMessage(rtmNewAddr, seq, index, vip, maskLen)
	}); err != nil {
		return fail(err)
	}
	n.hasAddr = true
	for _, p := range routes {
		if !p.Addr().Is4() {
			continue // 仅支持 IPv4 资源路由
		}
		if err := sock.request("添加资源路由 "+p.String(), func(seq uint32) []byte {
			return nlRouteMessage(rtmNewRoute, seq, index, p)
		}); err != nil {
			return fail(err)
		}
		n.routes = append(n.routes, p)
	}
	return n, nil
}

// linuxNetwork 是 Configure 在系统里落地的地址与路由。
type linuxNetwork struct {
	sock    *netlinkSock
	index   uint32
	vip     netip.Addr
	maskLen int

	closed  bool
	hasAddr bool
	routes  []netip.Prefix
}

var _ TapNetwork = (*linuxNetwork)(nil)

// Close 撤销资源路由与隧道地址。可重复调用。
//
// 网卡随设备关闭而销毁，地址和路由也会跟着消失，所以已经没有可撤销的东西时
// 按成功返回。这不是罕见情况：数据面结束时（DataPlane.Run 的收尾）会先关闭
// 网卡，之后调用方才来撤销配置。显式撤销是为了在设备还开着的时候就能收回，
// 并与 Windows 的行为保持一致——Windows 的网卡在句柄关闭后仍然存在，必须
// 由这一步来收拾。
func (n *linuxNetwork) Close() error {
	if n.closed {
		return nil
	}
	n.closed = true
	defer n.sock.Close()
	if _, err := net.InterfaceByIndex(int(n.index)); err != nil {
		return nil // 网卡已不存在
	}
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for i := len(n.routes) - 1; i >= 0; i-- {
		p := n.routes[i]
		note(n.sock.request("删除资源路由 "+p.String(), func(seq uint32) []byte {
			return nlRouteMessage(rtmDelRoute, seq, n.index, p)
		}))
	}
	if n.hasAddr {
		note(n.sock.request("删除隧道地址", func(seq uint32) []byte {
			return nlAddrMessage(rtmDelAddr, seq, n.index, n.vip, n.maskLen)
		}))
	}
	return firstErr
}

// netlinkSock 是到内核路由子系统的一个"请求—应答"通道。
type netlinkSock struct {
	fd   int
	next uint32 // 请求序号，用来核对应答
}

func openNetlink() (*netlinkSock, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("ssllink: 创建 netlink 套接字失败: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = syscall.Close(fd)
		}
	}()
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("ssllink: 绑定 netlink 套接字失败: %w", err)
	}
	// 内核不应答时不要无限期等下去。
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 5}); err != nil {
		return nil, fmt.Errorf("ssllink: 设置 netlink 接收超时失败: %w", err)
	}
	// 请求内核在拒绝请求时附带原因说明（NETLINK_EXT_ACK），nlAckError 会把它
	// 接在错误里。不支持时忽略：只是少了说明，不影响结果。
	_ = syscall.SetsockoptInt(fd, solNetlink, netlinkExtAck, 1)
	ok = true
	return &netlinkSock{fd: fd}, nil
}

func (s *netlinkSock) nextSeq() uint32 {
	s.next++
	return s.next
}

func (s *netlinkSock) Close() error { return syscall.Close(s.fd) }

// request 发出一条带 NLM_F_ACK 的请求，等内核的应答并核对序号。build 用给定
// 的序号组出请求报文。
func (s *netlinkSock) request(what string, build func(seq uint32) []byte) error {
	s.next++
	msg := build(s.next)
	if err := syscall.Sendto(s.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fmt.Errorf("ssllink: 发送 netlink 请求（%s）失败: %w", what, err)
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(s.fd, buf, 0)
	if err != nil {
		return fmt.Errorf("ssllink: 等待 netlink 应答（%s）失败: %w", what, err)
	}
	if err := nlAckError(buf[:n], s.next); err != nil {
		return fmt.Errorf("ssllink: %s失败: %w", what, err)
	}
	return nil
}
