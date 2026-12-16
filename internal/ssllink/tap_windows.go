//go:build windows

package ssllink

// tap_windows.go — 数据面的 Windows 设备层：tap0901（TAP-Windows 9.x）适配器。
// 平台无关的契约见 tap.go；本文件只做"拿到一块二层网卡并配好地址和路由"。
//
// 逐条对照 fm_winsdk.dll 的 open_tun（sub_10003660，VA 0x10003660–0x10003bd7）：
//
//	CreateFileA(\\.\Global\{GUID}.tap, GENERIC_READ|GENERIC_WRITE, 0, NULL,
//	           OPEN_EXISTING, FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED, NULL)
//	TAP_IOCTL_GET_VERSION (0x220008)  入/出各 12 字节
//	TAP_IOCTL_GET_MTU     (0x22000C)  入/出各 4 字节
//	TAP_IOCTL_SET_MEDIA_STATUS (0x220018) 入=出=DWORD 1
//	FlushIpNetTable(ifIndex)
//	清掉适配器上遗留的单播地址（sub_100094b0）
//	AddIPAddress(VIP, mask, ifIndex) → 0x1000a334
//	每条资源路由 CreateIpForwardEntry2：接口 = TAP，下一跳 0.0.0.0（on-link）
//	  → sub_10009980
//
// 不下发 TAP_IOCTL_CONFIG_TUN / CONFIG_POINT_TO_POINT：适配器保持**二层以太网
// 模式**，ReadFile/WriteFile 交换带 14 字节以太网头的帧（数据面见 dataplane.go）。
// 适配器列表取自注册表（ComponentId=tap0901），连接名取自 Network\{GUID}\Connection。
//
// I/O 模型与官方一致：句柄带 FILE_FLAG_OVERLAPPED，读和写各自用一个事件等待
// 完成，两个方向互不阻塞（原因见 overlap 的注释）。关闭时先 CancelIoEx 唤醒
// 阻塞中的读写，再关句柄。网线状态（媒体状态）由驱动在句柄关闭时自动回到断开。
//
// TAP IOCTL 编码：CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, n, METHOD_BUFFERED=0,
// FILE_ANY_ACCESS=0) = (0x22<<16) | (n<<2)。

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	tapIoctlGetVersion     = 0x220008 // TAP_IOCTL_GET_VERSION
	tapIoctlGetMtu         = 0x22000C // TAP_IOCTL_GET_MTU
	tapIoctlSetMediaStatus = 0x220018 // TAP_IOCTL_SET_MEDIA_STATUS

	// tapComponentID 是 tap0901 适配器在注册表里的 ComponentId。
	tapComponentID = "tap0901"
	// tapClassKey 是网卡类注册表项（官方 0x1002c1f0 一带的字符串）。
	tapClassKey = `SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}`
	// tapConnKey 下是每个适配器的连接配置，Connection\Name 即连接名。
	tapConnKey = `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}`
)

var (
	iphlpapi                        = windows.NewLazySystemDLL("iphlpapi.dll")
	procFlushIpNetTable             = iphlpapi.NewProc("FlushIpNetTable")
	procAddIPAddress                = iphlpapi.NewProc("AddIPAddress")
	procDeleteIPAddress             = iphlpapi.NewProc("DeleteIPAddress")
	procDeleteUnicastIpAddressEntry = iphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procInitializeIpForwardEntry    = iphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2       = iphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2       = iphlpapi.NewProc("DeleteIpForwardEntry2")
)

// TAPAdapter 是一个 tap0901 适配器。
type TAPAdapter struct {
	GUID string // NetCfgInstanceId，如 {713191A3-A848-4D4D-AD94-F9DC80A2230A}
	Name string // 连接名（如 "以太网 6"）；注册表里查不到时为空
}

// ListTAPAdapters 枚举本机的 tap0901 适配器（按注册表子键顺序）。
func ListTAPAdapters() ([]TAPAdapter, error) {
	class, err := registry.OpenKey(registry.LOCAL_MACHINE, tapClassKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, fmt.Errorf("ssllink: 打开网卡类注册表项失败: %w", err)
	}
	defer class.Close()
	subs, err := class.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("ssllink: 枚举网卡类子键失败: %w", err)
	}

	var adapters []TAPAdapter
	for _, sub := range subs {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, tapClassKey+`\`+sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		component, _, _ := k.GetStringValue("ComponentId")
		guid, _, _ := k.GetStringValue("NetCfgInstanceId")
		k.Close()
		if !strings.EqualFold(component, tapComponentID) || guid == "" {
			continue
		}
		adapters = append(adapters, TAPAdapter{GUID: guid, Name: tapConnectionName(guid)})
	}
	return adapters, nil
}

// tapConnectionName 读适配器的连接名；没有对应注册表项时返回空串。
func tapConnectionName(guid string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, tapConnKey+`\`+guid+`\Connection`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	name, _, _ := k.GetStringValue("Name")
	return name
}

// TAP 是一个打开的 tap0901 适配器句柄（以太网模式），按帧读写。
type TAP struct {
	handle  windows.Handle
	adapter TAPAdapter
	// 读、写各用一个事件完成重叠 I/O：同一方向内串行复用，读与写之间并发。
	readEvent  windows.Handle
	writeEvent windows.Handle

	mu      sync.Mutex
	closing bool           // Close 已开始：不再接受新的读写
	pending sync.WaitGroup // 进行中的读写；关句柄前必须等它们退出

	closeOnce sync.Once
	closeErr  error
}

// openTAP 按 NetCfgInstanceId（GUID，可带或不带花括号）打开 tap0901 适配器，
// guid 为空时取注册表里的第一个。只打开并确认是 TAP-Windows 驱动，不改媒体
// 状态——对外请用 OpenTap。
func openTAP(guid string) (*TAP, error) {
	g := strings.TrimSpace(guid)
	if g != "" && !strings.HasPrefix(g, "{") {
		g = "{" + g + "}"
	}
	var adapter TAPAdapter
	if g == "" {
		adapters, err := ListTAPAdapters()
		if err != nil {
			return nil, err
		}
		if len(adapters) == 0 {
			return nil, errors.New("ssllink: 未找到 tap0901 适配器（需安装 SslLink 客户端或 TAP-Windows 驱动）")
		}
		adapter, g = adapters[0], adapters[0].GUID
	} else {
		adapter = TAPAdapter{GUID: g, Name: tapConnectionName(g)}
	}

	path, err := windows.UTF16PtrFromString(`\\.\Global\` + g + `.tap`)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(path,
		windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_SYSTEM|windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		switch {
		case errors.Is(err, windows.ERROR_SHARING_VIOLATION):
			return nil, fmt.Errorf("ssllink: TAP %s 已被其它进程打开（官方客户端在运行？）", g)
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			return nil, fmt.Errorf("ssllink: 打开 TAP %s 被拒绝（需管理员权限）", g)
		}
		return nil, fmt.Errorf("ssllink: 打开 TAP %s 失败: %w", g, err)
	}
	t := &TAP{handle: h, adapter: adapter}
	// 用版本查询确认这确实是 TAP-Windows 驱动，而不是同名其它设备。
	if _, _, _, err := t.Version(); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("ssllink: %s 不响应 TAP_IOCTL_GET_VERSION，不是 TAP-Windows 适配器: %w", g, err)
	}
	// 手动复位、初始无信号的事件，各用于一个方向的完成通知。
	for _, e := range []*windows.Handle{&t.readEvent, &t.writeEvent} {
		evt, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			_ = windows.CloseHandle(h)
			if t.readEvent != 0 {
				_ = windows.CloseHandle(t.readEvent)
			}
			return nil, fmt.Errorf("ssllink: 创建 TAP 完成事件失败: %w", err)
		}
		*e = evt
	}
	return t, nil
}

// *TAP 是 Windows 上的 TapDevice 实现。
var _ TapDevice = (*TAP)(nil)

// OpenTap 打开 tap0901 适配器并置为"网线连接"，返回平台无关的设备视图。
//
// selector 是适配器的 NetCfgInstanceId（可带或不带花括号），留空取注册表里的
// 第一个 tap0901 适配器。适配器必须预先存在——它们随官方客户端的驱动一起
// 安装，本包不负责创建。需要管理员权限。
//
// 与 Linux 的差别：这里的网卡是预先装好的、关掉句柄后仍然存在，所以多个
// 适配器时需要选择，并且独占打开（官方客户端在运行时会被拒绝）。
func OpenTap(selector string) (TapDevice, error) {
	t, err := openTAP(selector)
	if err != nil {
		return nil, err
	}
	// 官方 open_tun 在配地址之前先置媒体状态（0x10003ac8）；网卡不"插网线"
	// 协议栈不会在上面做邻居解析。
	if err := t.SetMediaStatus(true); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

// Name 返回连接名（如 "以太网 6"）；注册表里查不到时退回 GUID。
func (t *TAP) Name() string {
	if t.adapter.Name != "" {
		return t.adapter.Name
	}
	return t.adapter.GUID
}

// Describe 返回适配器标识与驱动版本。
func (t *TAP) Describe() string {
	major, minor, patch, err := t.Version()
	if err != nil {
		return fmt.Sprintf("tap0901 %s", t.adapter.GUID)
	}
	return fmt.Sprintf("tap0901 %s 驱动 %d.%d.%d", t.adapter.GUID, major, minor, patch)
}

// Adapter 返回适配器的标识与连接名。
func (t *TAP) Adapter() TAPAdapter { return t.adapter }

// Interface 返回适配器对应的网卡接口（含接口索引与 MAC）。接口名在 Windows 上
// 是连接名（如 "以太网 6"）；个别情况下 Go 给出的是 GUID，两种都匹配。
func (t *TAP) Interface() (*net.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	guid := strings.ToLower(strings.Trim(t.adapter.GUID, "{}"))
	for i := range ifs {
		name := strings.ToLower(strings.Trim(ifs[i].Name, "{}"))
		if name == guid || (t.adapter.Name != "" && strings.EqualFold(ifs[i].Name, t.adapter.Name)) {
			return &ifs[i], nil
		}
	}
	return nil, fmt.Errorf("ssllink: 找不到 TAP %s 对应的网卡接口", t.adapter.GUID)
}

// Version 返回 TAP-Windows 驱动版本（TAP_IOCTL_GET_VERSION）。
func (t *TAP) Version() (major, minor, patch uint32, err error) {
	in, out := make([]byte, 12), make([]byte, 12)
	if _, err = t.ioctl(tapIoctlGetVersion, in, out); err != nil {
		return 0, 0, 0, err
	}
	return binary.LittleEndian.Uint32(out[0:4]), binary.LittleEndian.Uint32(out[4:8]), binary.LittleEndian.Uint32(out[8:12]), nil
}

// MTU 返回适配器 MTU（TAP_IOCTL_GET_MTU）。
func (t *TAP) MTU() (int, error) {
	// 驱动要求输入/输出缓冲都提供（官方入/出共用同一个 DWORD）。
	buf := make([]byte, 4)
	if _, err := t.ioctl(tapIoctlGetMtu, buf, buf); err != nil {
		return 0, err
	}
	return int(binary.LittleEndian.Uint32(buf)), nil
}

// SetMediaStatus 置适配器"网线连接"状态。关闭句柄后驱动自动回到断开。
func (t *TAP) SetMediaStatus(up bool) error {
	buf := make([]byte, 4)
	if up {
		buf[0] = 1
	}
	// 入/出缓冲都要提供，且入缓冲的值必须是 1（官方 0x10003ac8）。
	if _, err := t.ioctl(tapIoctlSetMediaStatus, buf, buf); err != nil {
		return fmt.Errorf("ssllink: 置 TAP 媒体状态失败: %w", err)
	}
	return nil
}

func (t *TAP) ioctl(code uint32, in, out []byte) (uint32, error) {
	var inPtr, outPtr *byte
	if len(in) > 0 {
		inPtr = &in[0]
	}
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

// Read 读一个以太网帧（阻塞，直到有帧、出错或适配器被关闭）。
func (t *TAP) Read(p []byte) (int, error) {
	return t.overlap(t.readEvent, p, func(ov *windows.Overlapped, n *uint32) error {
		return windows.ReadFile(t.handle, p, n, ov)
	})
}

// Write 写一个以太网帧。
func (t *TAP) Write(p []byte) (int, error) {
	return t.overlap(t.writeEvent, p, func(ov *windows.Overlapped, n *uint32) error {
		return windows.WriteFile(t.handle, p, n, ov)
	})
}

// overlap 提交一次重叠 I/O 并等它完成。
//
// 必须用重叠 I/O，不能图省事用同步句柄：同步文件对象上的读和写是互斥的，
// 每个操作从提交到完成一直持有文件对象锁。读协程几乎总是阻塞在 ReadFile 里，
// 写只能等它释放的间隙抢进去——实测一次 WriteFile 要 0.1~5 秒才返回，期间
// 下行协程卡住，后续的包全部排队，ping/ssh 因此大面积超时。
//
// buf 在驱动完成之前必须保持有效，所以最后用 runtime.KeepAlive 兜住。
func (t *TAP) overlap(event windows.Handle, buf []byte, submit func(ov *windows.Overlapped, n *uint32) error) (int, error) {
	if err := t.beginIO(); err != nil {
		return 0, err
	}
	defer t.pending.Done()
	defer runtime.KeepAlive(buf)

	if err := windows.ResetEvent(event); err != nil {
		return 0, err
	}
	var (
		n  uint32
		ov windows.Overlapped
	)
	ov.HEvent = event
	err := submit(&ov, &n)
	switch {
	case err == windows.ERROR_IO_PENDING:
		if _, werr := windows.WaitForSingleObject(event, windows.INFINITE); werr != nil {
			return 0, werr
		}
	case err != nil:
		return 0, err
	}
	// 完成状态（含被取消时的 ERROR_OPERATION_ABORTED）以重叠结构里的结果为准。
	if err := windows.GetOverlappedResult(t.handle, &ov, &n, false); err != nil {
		return 0, err
	}
	return int(n), nil
}

// beginIO 登记一次进行中的读写；适配器已在关闭则拒绝。
func (t *TAP) beginIO() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return net.ErrClosed
	}
	t.pending.Add(1)
	return nil
}

// Close 取消未完成的 I/O 并关闭适配器。不会撤销 Configure 落地的地址与路由——
// 那由返回的 TAPNetwork.Close 负责。可重复调用。
func (t *TAP) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closing = true
		t.mu.Unlock()
		// 先取消：阻塞中的读写会以 ERROR_OPERATION_ABORTED 返回。等它们都退出
		// 再关句柄，避免句柄值被复用时撞上迟到的调用。
		_ = windows.CancelIoEx(t.handle, nil)
		t.pending.Wait()
		t.closeErr = windows.CloseHandle(t.handle)
		for _, e := range []windows.Handle{t.readEvent, t.writeEvent} {
			if e != 0 {
				_ = windows.CloseHandle(e)
			}
		}
	})
	return t.closeErr
}

// TAPNetwork 是 Configure 在系统里落地的地址与路由；Close 时全部撤销。
type TAPNetwork struct {
	nteContext uint32 // AddIPAddress 返回的上下文；0 表示未添加
	routes     []windows.MibIpForwardRow2
}

// Configure 给适配器配置隧道地址与资源路由（需管理员），对应官方 open_tun 的
// 后半段（0x10003af4–0x10003b69）。任一步失败都会回滚已落地的部分。
//
// 路由是 on-link 的（下一跳 0.0.0.0，只绑定接口）：资源地址被视为直连在虚拟
// 网卡上，邻居解析由数据面的 ARP 代答完成。
func (t *TAP) Configure(vip netip.Addr, maskLen int, routes []netip.Prefix) (TapNetwork, error) {
	if err := validateIPv4Config(vip, maskLen); err != nil {
		return nil, err
	}
	ifc, err := t.Interface()
	if err != nil {
		return nil, err
	}
	idx := uint32(ifc.Index)

	_ = flushIpNetTable(idx)
	// 先清掉适配器上遗留的地址与路由（例如上次进程被强杀时留下的），避免新旧
	// 并存——遗留的同名路由还会让下面的添加报"对象已存在"。
	if err := deleteUnicastAddresses(idx); err != nil {
		return nil, err
	}
	_ = deleteStaleRoutes(idx)

	n := &TAPNetwork{}
	fail := func(err error) (TapNetwork, error) {
		_ = n.Close()
		return nil, err
	}

	mask := net.CIDRMask(maskLen, 32)
	var nteInstance uint32
	if r, _, _ := procAddIPAddress.Call(
		uintptr(ipAddr(vip.As4())), uintptr(ipAddr([4]byte(mask))), uintptr(idx),
		uintptr(unsafe.Pointer(&n.nteContext)), uintptr(unsafe.Pointer(&nteInstance))); r != 0 {
		return fail(fmt.Errorf("ssllink: 给 TAP 添加地址 %s/%d 失败: %w", vip, maskLen, syscall.Errno(r)))
	}

	for _, p := range routes {
		if !p.Addr().Is4() {
			continue // 仅支持 IPv4 资源路由（官方 IPv6 分支见 sub_10009c29）
		}
		row := ipv4ForwardRow(idx, p)
		if r, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row))); r != 0 {
			return fail(fmt.Errorf("ssllink: 添加资源路由 %s 失败: %w", p, syscall.Errno(r)))
		}
		n.routes = append(n.routes, row)
	}
	return n, nil
}

// ipv4ForwardRow 组一条 on-link 的 IPv4 路由项（下一跳 0.0.0.0），字段布局对照
// sub_10009980 的 0x10009d99–0x10009ded。
func ipv4ForwardRow(ifIndex uint32, p netip.Prefix) windows.MibIpForwardRow2 {
	row := &windows.MibIpForwardRow2{}
	_, _, _ = procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(row)))
	row.InterfaceIndex = ifIndex
	row.DestinationPrefix.PrefixLength = uint8(p.Bits())
	row.DestinationPrefix.Prefix.Family = windows.AF_INET
	addr := p.Addr().As4()
	copy(v4Bytes(&row.DestinationPrefix.Prefix), addr[:])
	row.NextHop.Family = windows.AF_INET
	return *row
}

// v4Bytes 把 RawSockaddrInet 里 IPv4 地址所在的 4 字节暴露成可写字节。
// 偏移 4 与 sin_port 之后 sin_addr 的位置一致（Family 2 + Port 2）。
func v4Bytes(sa *windows.RawSockaddrInet) []byte {
	return (*[4]byte)(unsafe.Pointer(&sa.Data[0]))[:]
}

// ipAddr 把 4 字节的 IPv4 地址转成 IPAddr 参数值：IPAddr 就是网络字节序的
// 4 个字节原样放进一个 DWORD，在小端主机上即按小端解读（与 inet_pton 填出的
// in_addr 逐位相同）。
func ipAddr(a [4]byte) uint32 { return binary.LittleEndian.Uint32(a[:]) }

// flushIpNetTable 清空接口上的邻居缓存（官方 0x10003af5）。失败不影响后续流程。
func flushIpNetTable(ifIndex uint32) error {
	if r, _, _ := procFlushIpNetTable.Call(uintptr(ifIndex)); r != 0 && r != uintptr(windows.ERROR_NO_MORE_ITEMS) {
		return syscall.Errno(r)
	}
	return nil
}

// deleteUnicastAddresses 删除接口上已有的单播 IP 地址（官方 sub_100094b0）。
func deleteUnicastAddresses(ifIndex uint32) error {
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &table); err != nil {
		return fmt.Errorf("ssllink: 读取接口地址表失败: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for i := uint32(0); i < table.NumEntries; i++ {
		row := unicastRow(table, i)
		if row.InterfaceIndex != ifIndex || row.Address.Family != windows.AF_INET {
			continue
		}
		if r, _, _ := procDeleteUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(row))); r != 0 {
			// 该地址可能正被别的进程持有；删不掉不致命，继续处理其余地址。
			continue
		}
	}
	return nil
}

// deleteStaleRoutes 删掉接口上由管理接口创建的 IPv4 路由（协议
// MIB_IPPROTO_NET_MGMT，即 CreateIpForwardEntry2 的产出）。这类路由不随网卡
// 断开而消失：进程被强杀后，上一次会话的资源路由会一直留在活动存储里。
// 系统自己生成的路由（协议为 Local 等）不动。
func deleteStaleRoutes(ifIndex uint32) error {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return fmt.Errorf("ssllink: 读取路由表失败: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	rows := table.Rows() // 变长表：必须经 Rows() 取切片，不能对 Table 下标
	for i := range rows {
		if rows[i].InterfaceIndex != ifIndex || rows[i].Protocol != windows.MIB_IPPROTO_NETMGMT {
			continue
		}
		row := rows[i]
		_, _, _ = procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	}
	return nil
}

// unicastRow 返回地址表第 i 项的指针。表是变长结构（C 里 Table[ANY_SIZE]），
// Go 的声明只带 1 个元素：第 2 项起越出该数组的边界，必须用指针步进而不是下标
// （MibUnicastIpAddressTable 没有 Rows()，MibIpForwardTable2 有）。
func unicastRow(table *windows.MibUnicastIpAddressTable, i uint32) *windows.MibUnicastIpAddressRow {
	return (*windows.MibUnicastIpAddressRow)(unsafe.Add(
		unsafe.Pointer(&table.Table[0]), uintptr(i)*unsafe.Sizeof(table.Table[0])))
}

// Close 撤销 Configure 落地的路由与地址。可重复调用。
func (n *TAPNetwork) Close() error {
	var firstErr error
	for i := len(n.routes) - 1; i >= 0; i-- {
		row := n.routes[i]
		if r, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row))); r != 0 && firstErr == nil {
			firstErr = fmt.Errorf("ssllink: 删除资源路由失败: %w", syscall.Errno(r))
		}
	}
	n.routes = nil
	if n.nteContext != 0 {
		if r, _, _ := procDeleteIPAddress.Call(uintptr(n.nteContext)); r != 0 && firstErr == nil {
			firstErr = fmt.Errorf("ssllink: 删除隧道地址失败: %w", syscall.Errno(r))
		}
		n.nteContext = 0
	}
	return firstErr
}
