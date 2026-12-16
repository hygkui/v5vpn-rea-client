package ssllink

// netlink 报文布局的守卫测试。期望值全部逐字节手写，对照 linux/rtnetlink.h 的
// 结构体定义，不调用被测代码来"自己验证自己"。这些测试不带构建约束，在
// Windows、macOS 上同样运行——报文布局写错时不必等到 Linux 上才暴露。

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"syscall"
	"testing"
)

// on-link 的 /32 路由：不带网关，只有目的地址和出接口。
//
// 字节值逐项对照 linux/rtnetlink.h，不是照着实现抄的。其中容易记错的一项是
// 路由类型：RTN_UNSPEC=0、RTN_UNICAST=1。这里曾经把类型钉成 0（与实现出自
// 同一个错误认知，于是测试与实现互相印证通过），真实内核以 EINVAL 拒绝。
func TestNetlinkRouteMessage(t *testing.T) {
	got := nlRouteMessage(rtmNewRoute, 3, 7, netip.MustParsePrefix("198.51.100.9/32"))
	want := mustHex(t,
		"2c000000"+"1800"+"0506"+"03000000"+"00000000"+ // len, RTM_NEWROUTE, REQUEST|ACK|CREATE|EXCL, seq, pid
			"02200000fe04fd01"+"00000000"+ // 族, dst_len=32, src_len, tos, 表=MAIN, 协议=STATIC, 作用域=LINK, 类型=RTN_UNICAST(1), 标志
			"08000100c6336409"+ // RTA_DST = 198.51.100.9
			"0800040007000000") // RTA_OIF = 7
	if !bytes.Equal(got, want) {
		t.Fatalf("路由报文不符\n got % x\nwant % x", got, want)
	}
}

func TestNetlinkRouteMessageShapes(t *testing.T) {
	// 报文头里的长度必须与实际长度一致——内核按它切分报文。
	checkLen := func(msg []byte) {
		t.Helper()
		if n := binary.LittleEndian.Uint32(msg[0:4]); int(n) != len(msg) {
			t.Fatalf("报文头长度 = %d，实际 %d", n, len(msg))
		}
	}
	// 带前缀长度的目的地址：RTA_DST 的载荷在 16 字节消息头 + 12 字节 rtmsg + 4 字节属性头之后。
	p24 := nlRouteMessage(rtmNewRoute, 1, 2, netip.MustParsePrefix("192.0.2.0/24"))
	checkLen(p24)
	if p24[nlmsgHdrLen+1] != 24 || !bytes.Equal(p24[32:36], []byte{192, 0, 2, 0}) {
		t.Fatalf("/24 路由的前缀长度或目的地址不对: % x", p24)
	}
	// 删除请求不带 CREATE|EXCL，只要求应答确认。
	del := nlRouteMessage(rtmDelRoute, 1, 2, netip.MustParsePrefix("192.0.2.0/24"))
	checkLen(del)
	if typ := binary.LittleEndian.Uint16(del[4:6]); typ != rtmDelRoute {
		t.Fatalf("删除路由的消息类型 = %#x，want %#x", typ, rtmDelRoute)
	}
	if flags := binary.LittleEndian.Uint16(del[6:8]); flags != nlmFRequest|nlmFAck {
		t.Fatalf("删除路由的标志 = %#x，want %#x", flags, nlmFRequest|nlmFAck)
	}
}

func TestNetlinkAddrMessage(t *testing.T) {
	got := nlAddrMessage(rtmNewAddr, 9, 7, netip.MustParseAddr("192.0.2.1"), 24)
	want := mustHex(t,
		"30000000"+"1400"+"0506"+"09000000"+"00000000"+ // len, RTM_NEWADDR, flags, seq, pid
			"02180000"+"07000000"+ // 族, 前缀长度=24, 标志, 作用域=UNIVERSE, 网卡索引
			"08000200c0000201"+ // IFA_LOCAL
			"08000100c0000201"+ // IFA_ADDRESS
			"08000400c00002ff") // IFA_BROADCAST
	if !bytes.Equal(got, want) {
		t.Fatalf("地址报文不符\n got % x\nwant % x", got, want)
	}
}

func TestNetlinkAddrMessageShapes(t *testing.T) {
	// /32 没有广播地址，不应带 IFA_BROADCAST。
	p32 := nlAddrMessage(rtmNewAddr, 1, 2, netip.MustParseAddr("203.0.113.7"), 32)
	if len(p32) != nlmsgHdrLen+8+2*8 {
		t.Fatalf("/32 地址报文长度 = %d，want %d（不应带广播地址）", len(p32), nlmsgHdrLen+8+2*8)
	}
	// 地址带主机位时，广播地址按前缀算，而不是照抄地址本身。
	p8 := nlAddrMessage(rtmNewAddr, 1, 2, netip.MustParseAddr("10.1.2.3"), 8)
	if n := binary.LittleEndian.Uint32(p8[0:4]); int(n) != len(p8) {
		t.Fatalf("报文头长度 = %d，实际 %d", n, len(p8))
	}
	if bcast := p8[len(p8)-4:]; !bytes.Equal(bcast, []byte{10, 255, 255, 255}) {
		t.Fatalf("/8 的广播地址 = %v，want 10.255.255.255", bcast)
	}
}

// 属性按 4 字节对齐：载荷不是 4 的倍数时补齐，后续属性从对齐后的位置开始。
func TestNetlinkAttributePadding(t *testing.T) {
	msg := nlMessage(rtmNewRoute, nlmFRequest, 1, []byte{1, 2, 3, 4},
		nlAttr{rtaDst, []byte{0xAA, 0xBB, 0xCC}}, nlAttr{rtaOif, []byte{7, 0, 0, 0}})
	const first = nlmsgHdrLen + 4
	// 第一条属性：4 字节头 + 3 字节载荷 + 1 字节补齐 = 8。
	if l := binary.LittleEndian.Uint16(msg[first : first+2]); l != 8 {
		t.Fatalf("第一条属性长度 = %d，want 8（含补齐）", l)
	}
	if typ := binary.LittleEndian.Uint16(msg[first+2 : first+4]); typ != rtaDst {
		t.Fatalf("第一条属性类型 = %d，want %d", typ, rtaDst)
	}
	if msg[first+7] != 0 {
		t.Fatalf("补齐字节应为 0，得到 %#x", msg[first+7])
	}
	second := first + 8
	if typ := binary.LittleEndian.Uint16(msg[second+2 : second+4]); typ != rtaOif {
		t.Fatalf("第二条属性起点没有对齐：读到的类型 = %d，want %d（报文 % x）", typ, rtaOif, msg)
	}
}

func TestNetlinkAckError(t *testing.T) {
	// ack 组一条与内核等长的应答：nlmsghdr + struct nlmsgerr（errno + 原请求头）。
	ack := func(typ uint16, seq uint32, code int32) []byte {
		msg := make([]byte, nlmsgHdrLen+nlmsgerrLen)
		binary.LittleEndian.PutUint16(msg[0:2], uint16(len(msg)))
		binary.LittleEndian.PutUint16(msg[4:6], typ)
		binary.LittleEndian.PutUint32(msg[8:12], seq)
		binary.LittleEndian.PutUint32(msg[16:20], uint32(code))
		return msg
	}
	if err := nlAckError(ack(nlmsgError, 3, 0), 3); err != nil {
		t.Fatalf("成功的应答被当成错误: %v", err)
	}
	// 内核用负的 errno 表示失败（-EEXIST = -17）。错误只按 Linux 的 errno 编号
	// 表达，不依赖运行测试的平台。
	err := nlAckError(ack(nlmsgError, 3, -17), 3)
	if !errors.Is(err, syscall.Errno(17)) {
		t.Fatalf("EEXIST 应答解析为 %v，want errno 17", err)
	}
	if !strings.Contains(err.Error(), "EEXIST") {
		t.Fatalf("EEXIST 应答的错误信息 %q 应当说明原因", err)
	}
	if err := nlAckError(ack(nlmsgError, 4, 0), 3); err == nil {
		t.Fatal("序号不符的应答应当报错")
	}
	if err := nlAckError(ack(rtmNewRoute, 3, 0), 3); err == nil {
		t.Fatal("不是应答确认的消息应当报错")
	}
	if err := nlAckError(ack(nlmsgError, 3, 0)[:10], 3); err == nil {
		t.Fatal("过短的应答应当报错")
	}
}

// rawAttr 组一条属性的字节（头 + 载荷 + 补齐），用来拼内核的扩展应答。
func rawAttr(typ uint16, val []byte) []byte {
	b := make([]byte, nlAttrLen(len(val)))
	binary.LittleEndian.PutUint16(b[0:2], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:4], typ)
	copy(b[4:], val)
	return b
}

func TestNetlinkAckErrorCarriesKernelExplanation(t *testing.T) {
	msg := make([]byte, nlmsgHdrLen+nlmsgerrLen)
	binary.LittleEndian.PutUint16(msg[4:6], nlmsgError)
	bad := int32(-22)
	binary.LittleEndian.PutUint32(msg[16:20], uint32(bad))
	// 一条无关的属性在前（NLMSGERR_ATTR_OFFS，u32），原因说明在后：长度不对齐、
	// 带结束符，之后还跟着补齐和另一条属性。
	msg = append(msg, rawAttr(2, []byte{3, 0, 0, 0})...)
	msg = append(msg, rawAttr(nlmsgerrMsg, []byte("Nexthop device is not up\x00"))...)
	msg = append(msg, rawAttr(4, []byte{0, 0, 0, 0})...)
	binary.LittleEndian.PutUint16(msg[0:2], uint16(len(msg)))

	err := nlAckError(msg, 0)
	if !errors.Is(err, syscall.Errno(22)) {
		t.Fatalf("EINVAL 应答解析为 %v，want errno 22", err)
	}
	if got := err.Error(); !strings.Contains(got, "Nexthop device is not up") || strings.Contains(got, "\x00") {
		t.Fatalf("错误信息 %q 应当带上内核的原因说明，且不含结束符", got)
	}

	// 属性长度不足以放一个头：到此为止，不能越界或恐慌。
	broken := append([]byte{}, msg[:nlmsgHdrLen+nlmsgerrLen]...)
	broken = append(broken, 2, 0, 0, 0)
	if err := nlAckError(broken, 0); !errors.Is(err, syscall.Errno(22)) {
		t.Fatalf("属性损坏的应答解析为 %v，want errno 22", err)
	}
}
