package ssllink

// dataplane.go — M3 数据面：虚拟网卡的以太网帧 ↔ TLCP 数据帧。
//
// 这是 fm_winsdk.dll 里 OpenVPN 移植版 forward 循环的等价实现，行为逐条对照
// 反汇编（VA 见各函数注释；笔记 notes/fm_winsdk-login-protocol.md §6）：
//
//	网卡形态  open_tun（0x10003660）只做 GET_VERSION / GET_MTU /
//	          SET_MEDIA_STATUS，不下发 CONFIG_TUN——适配器保持**二层以太网模式**，
//	          ReadFile/WriteFile 交换带 14 字节以太网头的帧。
//	上行      TAP 读线程 0x10003230 → 过滤链 sub_10002ed0：
//	          - 只有目的地址落在资源前缀内的帧才放行（sub_100057d0：IPv4 看目的
//	          IP，ARP 看目标协议地址 TPA，按前缀逐位比较），其余丢弃；
//	          - 命中的 ARP 请求由本机代答（sub_10004a50），不上线；
//	          - 命中的 IPv4 帧去掉 14 字节以太网头后作为一个 TLCP 记录上线；
//	            首个上行帧的以太网头被记下（0x100348a0）供下行复用。
//	下行      socket 读线程 0x100029b0：解密明文以 IP 头开始，按 IP 总长切分
//	          （0x10002c50），每包前置 14 字节以太网头后写 TAP——目的 MAC 取
//	          记下的头的源 MAC（即网卡 MAC），源 MAC 取记下的头的目的 MAC
//	          （即代答用的假网关 MAC），以太类型按 IP 版本取 0x0800 / 0x86DD。
//	线缆      握手后每帧 = [u32 LE 记录长度][TLCP 应用数据记录]，见 framing.go。
//
// 与官方的两处有意差异：
//   - 代答用的假网关 MAC 在官方实现里是每个 ARP 请求各随机一次
//     （00:22:33:44:RR:RR，sub_10004aa1–0x10004ac8）；这里每个数据面会话固定
//     一个。它只出现在本机网卡上、不上线，对网关不可见。
//   - 官方会先删掉其它网卡上与资源前缀重合的既有路由（sub_10009980 前半段），
//     这里不做：资源路由是 on-link 的最长前缀，正常情况下已足够，删用户的
//     本地路由风险更大。
//
// 未实现（官方有、本包暂不支持）：IPv6 资源（邻居请求代答 sub_10004af0）、
// iplayer 端口级过滤（登录 cmd=0x13 路径）、errcode=101 的批量收发模式。
// IPv6 帧目前一律不上线。
//
// 本文件与平台无关，各平台一字不改；帧由哪块网卡提供见 tap.go，内核只有
// 三层设备的平台经 packetdevice.go 适配。

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

const (
	ethHeaderLen = 14
	ethTypeIPv4  = 0x0800
	ethTypeIPv6  = 0x86DD
	ethTypeARP   = 0x0806

	ipv4HeaderLen = 20
	arpPacketLen  = 28
	arpHtypeEth   = 1
	arpOpRequest  = 1
	arpOpReply    = 2

	// arpReplyLen 是代答帧长度：以太网最小帧长（不含 FCS），不足处零填充。
	arpReplyLen = 60

	// tapFrameBuf 是一次网卡读的帧缓冲：以太网头 + TAP 默认 MTU 1500，留余量。
	tapFrameBuf = 2048

	// tunnelBuf 是一次隧道读的明文缓冲：官方批量模式单个记录最多 0x3800 字节
	// 明文，外加 TLCP 记录上限以内的余量。
	tunnelBuf = 64 * 1024
)

// fakeGatewayMACPrefix 是代答 ARP 时给出的假网关 MAC 前缀（官方 0x10004abb）。
var fakeGatewayMACPrefix = []byte{0x00, 0x22, 0x33, 0x44}

// DataPlaneConfig 是数据面的转发策略。
type DataPlaneConfig struct {
	// Routes 是允许上线的目的前缀（登录响应下发的资源路由，对应 sub_100057d0
	// 的匹配表）。只收 IPv4 前缀。
	Routes []netip.Prefix
	// TAPMAC 是虚拟网卡的 MAC，用作下行帧的目的 MAC。留空则等首个上行帧的
	// 以太网头里学到（官方做法）；学到之前下行的目的 MAC 为全零。
	TAPMAC net.HardwareAddr
}

// ResourcePrefixes 把登录响应里的路由转成数据面匹配用的前缀（跳过非法项），
// 供 DataPlaneConfig.Routes 与 TAP.Configure 共用。
//
// Route.IP 是 inet_pton 填出的 16 字节地址（IPv4 也写成 ::ffff:a.b.c.d），
// 必须先 Unmap 再判 Is4——直接判 Is4 会把全部 IPv4 路由当成非法项丢掉。
func ResourcePrefixes(routes []Route) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(routes))
	for _, rt := range routes {
		addr, ok := netip.AddrFromSlice(rt.IP)
		if !ok || addr.Zone() != "" {
			continue
		}
		addr = addr.Unmap()
		if !addr.Is4() || rt.PrefixLen < 0 || rt.PrefixLen > 32 {
			continue
		}
		out = append(out, netip.PrefixFrom(addr, rt.PrefixLen).Masked())
	}
	return out
}

// DataPlaneStats 是数据面的累计计数，用于确认流量确实经过本进程。
type DataPlaneStats struct {
	Uplink     uint64 // 上线的 IP 包
	Downlink   uint64 // 写入网卡的 IP 包
	ARPReplies uint64 // 本机代答的 ARP 请求数
	Dropped    uint64 // 被资源前缀过滤掉的帧
}

// DataPlane 在虚拟网卡（以太网模式）与 TLCP 隧道之间转发 IP 包。
type DataPlane struct {
	routes  []netip.Prefix
	fakeMAC net.HardwareAddr // 代答 ARP 用、也是下行帧的源 MAC

	mu      sync.Mutex
	learned bool
	tapMAC  net.HardwareAddr // 下行帧目的 MAC
	gwMAC   net.HardwareAddr // 下行帧源 MAC

	stats DataPlaneStats
}

// NewDataPlane 按配置创建数据面。
func NewDataPlane(cfg DataPlaneConfig) *DataPlane {
	d := &DataPlane{routes: cfg.Routes}
	if len(cfg.TAPMAC) == 6 {
		d.tapMAC = append(net.HardwareAddr(nil), cfg.TAPMAC...)
	}
	d.fakeMAC = append(net.HardwareAddr(nil), fakeGatewayMACPrefix...)
	d.fakeMAC = append(d.fakeMAC, rand2()...)
	return d
}

// rand2 返回两个随机字节；取不到系统随机数时退化为固定值（只影响本机 MAC）。
func rand2() []byte {
	b := make([]byte, 2)
	if _, err := rand.Read(b); err != nil {
		b[0], b[1] = 0x5a, 0x5a
	}
	return b
}

// Stats 返回当前累计计数。
func (d *DataPlane) Stats() DataPlaneStats {
	return DataPlaneStats{
		Uplink:     atomic.LoadUint64(&d.stats.Uplink),
		Downlink:   atomic.LoadUint64(&d.stats.Downlink),
		ARPReplies: atomic.LoadUint64(&d.stats.ARPReplies),
		Dropped:    atomic.LoadUint64(&d.stats.Dropped),
	}
}

// contains 报告 IPv4 地址是否落在某条资源前缀内。
func (d *DataPlane) contains(addr netip.Addr) bool {
	for _, p := range d.routes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// learn 记下首个上线帧的以太网头，供下行帧复用（0x100033ff–0x1000342f）。
func (d *DataPlane) learn(frame []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.learned {
		return
	}
	d.tapMAC = append(net.HardwareAddr(nil), frame[6:12]...)
	d.gwMAC = append(net.HardwareAddr(nil), frame[0:6]...)
	d.learned = true
}

// downlinkMACs 返回下行帧用的（目的 MAC，源 MAC）。
func (d *DataPlane) downlinkMACs() (dst, src net.HardwareAddr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.learned {
		return d.tapMAC, d.gwMAC
	}
	// 尚未学到上行帧头：目的 MAC 用配置里的网卡 MAC（没有则全零，与官方一致），
	// 源 MAC 用本会话的假网关 MAC。
	return append(net.HardwareAddr(nil), d.tapMAC...), append(net.HardwareAddr(nil), d.fakeMAC...)
}

// uplink 判定一个从网卡读出的帧：返回需上线的裸 IP 包和需写回网卡的帧
// （二者至多一个非空）。都不空表示丢弃。
func (d *DataPlane) uplink(frame []byte) (payload, reply []byte) {
	if len(frame) < ethHeaderLen {
		atomic.AddUint64(&d.stats.Dropped, 1)
		return nil, nil
	}
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case ethTypeIPv4:
		if pkt := ipv4Payload(frame); pkt != nil && d.contains(ipv4Dst(frame)) {
			d.learn(frame)
			atomic.AddUint64(&d.stats.Uplink, 1)
			return pkt, nil
		}
	case ethTypeARP:
		if reply := d.arpReply(frame); reply != nil {
			atomic.AddUint64(&d.stats.ARPReplies, 1)
			return nil, reply
		}
	}
	atomic.AddUint64(&d.stats.Dropped, 1)
	return nil, nil
}

// ipv4Payload 在帧的以太网头后是完整的 IPv4 包时，返回恰好一个 IP 包长度的部分。
//
// 按 IP 头里的总长度截断，而不是一直取到帧尾：网卡驱动可能把短帧补齐到以太网
// 最小帧长（60 字节），补齐的字节不属于 IP 包，不应发给网关。这一点与平台和
// 驱动有关，所以在这里统一处理，不依赖某一台机器的实测行为。
//
// 总长度小于 IP 头长度，或超出了帧里实际有的字节（包被截断）时返回 nil。
func ipv4Payload(frame []byte) []byte {
	if len(frame) <= ethHeaderLen || frame[ethHeaderLen]>>4 != 4 {
		return nil
	}
	ihl := int(frame[ethHeaderLen]&0x0F) * 4
	if ihl < ipv4HeaderLen || len(frame) < ethHeaderLen+ihl {
		return nil
	}
	total := int(binary.BigEndian.Uint16(frame[ethHeaderLen+2 : ethHeaderLen+4]))
	if total < ihl || len(frame) < ethHeaderLen+total {
		return nil
	}
	return frame[ethHeaderLen : ethHeaderLen+total]
}

// ipv4Dst 返回帧中 IPv4 包的目的地址。目的地址在 IP 头的固定偏移 16，
// 与 IHL（选项长度）无关；调用方已确认帧头合法。
func ipv4Dst(frame []byte) netip.Addr {
	return netip.AddrFrom4([4]byte(frame[ethHeaderLen+16 : ethHeaderLen+20]))
}

// arpReply 对命中资源前缀的 ARP 请求构造代答帧；不该代答时返回 nil。
//
// 布局与 sub_10004a50 一致：以太网头目的 = 请求帧的源 MAC、源 = 全零；ARP 各
// 字段镜像请求，op=2；SHA = 假网关 MAC，SPA = 请求的 TPA，THA = 请求的 SHA，
// TPA = 请求的 SPA。
func (d *DataPlane) arpReply(frame []byte) []byte {
	if len(frame) < ethHeaderLen+arpPacketLen {
		return nil
	}
	arp := frame[ethHeaderLen:]
	if binary.BigEndian.Uint16(arp[0:2]) != arpHtypeEth ||
		binary.BigEndian.Uint16(arp[2:4]) != ethTypeIPv4 ||
		arp[4] != 6 || arp[5] != 4 ||
		binary.BigEndian.Uint16(arp[6:8]) != arpOpRequest {
		return nil
	}
	if !d.contains(netip.AddrFrom4([4]byte(arp[24:28]))) {
		return nil
	}
	reply := make([]byte, arpReplyLen)
	copy(reply[0:6], frame[6:12]) // 目的 = 请求方的 MAC
	// reply[6:12] 源 MAC 保持全零（与官方一致）
	copy(reply[12:14], frame[12:14])
	copy(reply[14:20], arp[0:6]) // htype ptype hlen plen
	binary.BigEndian.PutUint16(reply[20:22], arpOpReply)
	copy(reply[22:28], d.fakeMAC)
	copy(reply[28:32], arp[24:28]) // SPA ← 请求 TPA
	copy(reply[32:38], arp[8:14])  // THA ← 请求 SHA
	copy(reply[38:42], arp[14:18]) // TPA ← 请求 SPA
	return reply
}

// splitIP 以 IP 头开始的明文按 IP 总长切成多个包（0x10002c50：IPv4 取总长度
// 字段，IPv6 取 40 + 载荷长度）。遇到非 IP 字节或长度不足以一个完整包时停止，
// 剩余部分丢弃。
func splitIP(blob []byte) [][]byte {
	var pkts [][]byte
	for len(blob) >= ipv4HeaderLen {
		var n int
		switch blob[0] >> 4 {
		case 4:
			n = int(binary.BigEndian.Uint16(blob[2:4]))
			if n < ipv4HeaderLen {
				n = 0
			}
		case 6:
			if len(blob) < 40 {
				n = 0
			} else {
				n = 40 + int(binary.BigEndian.Uint16(blob[4:6]))
			}
		}
		if n <= 0 || n > len(blob) {
			break
		}
		pkts = append(pkts, blob[:n])
		blob = blob[n:]
	}
	return pkts
}

// downlinkFrame 给一个 IP 包前置以太网头（0x10002c9b–0x10002cdf）。
func (d *DataPlane) downlinkFrame(pkt []byte) []byte {
	dst, src := d.downlinkMACs()
	frame := make([]byte, ethHeaderLen+len(pkt))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	etherType := uint16(ethTypeIPv4)
	if len(pkt) > 0 && pkt[0]>>4 == 6 {
		etherType = ethTypeIPv6
	}
	binary.BigEndian.PutUint16(frame[12:14], etherType)
	copy(frame[ethHeaderLen:], pkt)
	return frame
}

// Run 启动双向转发，阻塞到 ctx 取消或任一侧出错。ctx 取消返回 nil，否则返回
// 首个错误。返回前会关闭隧道与网卡（tap 实现了 io.Closer 时），以唤醒另一侧
// 阻塞中的读写。
//
// tap 是以太网模式网卡的包读写端（一次 Read 返回一个完整帧）；tunnel 是握手
// 完成后的 TLCP 连接（Write 一次发一个记录，Read 一次返回一个记录的明文）。
func (d *DataPlane) Run(ctx context.Context, tap io.ReadWriter, tunnel net.Conn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errc := make(chan error, 2)
	go d.runUplink(tap, tunnel, errc)
	go d.runDownlink(tap, tunnel, errc)

	select {
	case <-ctx.Done():
		shutdown(tap, tunnel)
		return nil
	case err := <-errc:
		shutdown(tap, tunnel)
		return err
	}
}

// shutdown 关闭两侧，唤醒阻塞中的读写。
func shutdown(tap io.ReadWriter, tunnel net.Conn) {
	_ = tunnel.Close()
	if c, ok := tap.(io.Closer); ok {
		_ = c.Close()
	}
}

func (d *DataPlane) runUplink(tap io.ReadWriter, tunnel net.Conn, errc chan<- error) {
	buf := make([]byte, tapFrameBuf)
	for {
		n, err := tap.Read(buf)
		if n > 0 {
			payload, reply := d.uplink(buf[:n])
			if reply != nil {
				if _, werr := tap.Write(reply); werr != nil {
					errc <- werr
					return
				}
			}
			if payload != nil {
				if _, werr := tunnel.Write(payload); werr != nil {
					errc <- werr
					return
				}
			}
		}
		if err != nil {
			errc <- err
			return
		}
	}
}

func (d *DataPlane) runDownlink(tap io.ReadWriter, tunnel net.Conn, errc chan<- error) {
	buf := make([]byte, tunnelBuf)
	for {
		n, err := tunnel.Read(buf)
		for _, pkt := range splitIP(buf[:n]) {
			if _, werr := tap.Write(d.downlinkFrame(pkt)); werr != nil {
				errc <- werr
				return
			}
			atomic.AddUint64(&d.stats.Downlink, 1)
		}
		if err != nil {
			errc <- err
			return
		}
	}
}
