package main

// trace.go — probe 的分段计时（环境变量 SSLLINK_TRACE=1 时启用）。
//
// 给网卡与隧道的读写打时间戳并摘要包内容，用来判断时延落在哪一段：
//
//	上行：网卡读 → 隧道写        下行：隧道读 → 网卡写
//
// 只包住探测用的 io 对象，不改数据面的行为。

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

// traceEnabled 报告是否启用了分段计时。
func traceEnabled() bool { return os.Getenv("SSLLINK_TRACE") != "" }

// tapSide 包住以太网模式的网卡读写。
type tapSide struct {
	io.ReadWriter
	start time.Time
}

// tunnelSide 包住隧道连接。
type tunnelSide struct {
	net.Conn
	start time.Time
}

func (s *tapSide) Read(p []byte) (int, error) {
	n, err := s.ReadWriter.Read(p)
	if n > 0 {
		s.line("网卡读", frameSummary(p[:n]))
	}
	return n, err
}

func (s *tapSide) Write(p []byte) (int, error) {
	n, err := s.ReadWriter.Write(p)
	s.line("网卡写", frameSummary(p))
	return n, err
}

// Close 透传给被包住的网卡（数据面靠它唤醒阻塞中的读）。
func (s *tapSide) Close() error {
	if c, ok := s.ReadWriter.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (s *tunnelSide) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if n > 0 {
		s.line("隧道读", ipBlobsSummary(p[:n]))
	}
	return n, err
}

func (s *tunnelSide) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	s.line("隧道写", ipBlobsSummary(p))
	return n, err
}

func (s *tapSide) line(what, detail string) {
	fmt.Fprintf(os.Stderr, "[%6dms] %s %s\n", time.Since(s.start).Milliseconds(), what, detail)
}

func (s *tunnelSide) line(what, detail string) {
	fmt.Fprintf(os.Stderr, "[%6dms] %s %s\n", time.Since(s.start).Milliseconds(), what, detail)
}

// frameSummary 描述一个以太网帧。
func frameSummary(frame []byte) string {
	if len(frame) < 14 {
		return fmt.Sprintf("%d 字节（不足以太网头）", len(frame))
	}
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case 0x0800, 0x86DD:
		return ipSummary(frame[14:])
	case 0x0806:
		return arpSummary(frame[14:])
	}
	return fmt.Sprintf("以太类型 0x%04x %d 字节", binary.BigEndian.Uint16(frame[12:14]), len(frame))
}

// ipBlobsSummary 描述隧道上的明文：以 IP 头开始，可能含多个包。
func ipBlobsSummary(blob []byte) string {
	out := ""
	for len(blob) >= 20 && blob[0]>>4 == 4 {
		n := int(binary.BigEndian.Uint16(blob[2:4]))
		if n < 20 || n > len(blob) {
			break
		}
		if out != "" {
			out += " + "
		}
		out += ipSummary(blob[:n])
		blob = blob[n:]
	}
	if out == "" {
		out = ipSummary(blob)
	}
	return out
}

// ipSummary 描述一个 IP 包（IPv4 细到协议与端口/序号，IPv6 只到下一报头）。
func ipSummary(pkt []byte) string {
	if len(pkt) < 20 {
		return fmt.Sprintf("%d 字节（非 IP）", len(pkt))
	}
	if pkt[0]>>4 != 4 {
		if pkt[0]>>4 == 6 && len(pkt) >= 40 {
			return fmt.Sprintf("ipv6 %s > %s 下一报头 %d (%d 字节)",
				netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40])), pkt[6], len(pkt))
		}
		return fmt.Sprintf("%d 字节（非 IPv4）", len(pkt))
	}
	src := netip.AddrFrom4([4]byte(pkt[12:16]))
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))
	rest := pkt[20:] // 假定无 IP 选项；仅供诊断显示
	var what string
	switch proto := pkt[9]; proto {
	case 1:
		what = "icmp"
		if len(rest) >= 8 {
			kind := "其它"
			switch rest[0] {
			case 8:
				kind = "echo请求"
			case 0:
				kind = "echo回复"
			case 3:
				kind = "目的不可达"
			case 11:
				kind = "超时"
			}
			what = fmt.Sprintf("icmp %s id=%d seq=%d", kind,
				binary.BigEndian.Uint16(rest[4:6]), binary.BigEndian.Uint16(rest[6:8]))
		}
	case 6:
		if len(rest) >= 20 {
			flags := ""
			for _, f := range []struct {
				bit  byte
				name string
			}{{0x01, "F"}, {0x02, "S"}, {0x04, "R"}, {0x08, "P"}, {0x10, "A"}} {
				if rest[13]&f.bit != 0 { // 偏移 12 是数据偏移，13 才是标志
					flags += f.name
				}
			}
			what = fmt.Sprintf("tcp %d→%d seq=%d [%s] %d 字节载荷",
				binary.BigEndian.Uint16(rest[0:2]), binary.BigEndian.Uint16(rest[2:4]),
				binary.BigEndian.Uint32(rest[4:8]), flags, len(rest)-int(rest[12]>>4)*4)
		} else {
			what = "tcp（头不完整）"
		}
	case 17:
		if len(rest) >= 4 {
			what = fmt.Sprintf("udp %d→%d", binary.BigEndian.Uint16(rest[0:2]), binary.BigEndian.Uint16(rest[2:4]))
		} else {
			what = "udp（头不完整）"
		}
	default:
		what = fmt.Sprintf("proto %d", proto)
	}
	return fmt.Sprintf("%s > %s %s", src, dst, what)
}

// arpSummary 描述一个 ARP 包。
func arpSummary(arp []byte) string {
	if len(arp) < 28 {
		return fmt.Sprintf("arp %d 字节（过短）", len(arp))
	}
	spa := netip.AddrFrom4([4]byte(arp[14:18]))
	tpa := netip.AddrFrom4([4]byte(arp[24:28]))
	switch binary.BigEndian.Uint16(arp[6:8]) {
	case 1:
		return fmt.Sprintf("arp 请求 who-has %s tell %s", tpa, spa)
	case 2:
		sha := net.HardwareAddr(arp[8:14])
		return fmt.Sprintf("arp 回复 %s is-at %s", spa, sha)
	}
	return "arp"
}
