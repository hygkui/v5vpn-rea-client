package ssllink

// netlinkmsg.go — Linux 路由 netlink 报文的纯字节构造与应答解析，不含任何
// 系统调用（系统调用在 tap_linux.go）。
//
// 不带构建约束是有意的：报文布局是 Linux 设备层里最容易出错、又最不容易在
// 开发机上调试的部分。把构造与解析做成纯函数，它的单元测试就能在 Windows、
// macOS 上照常运行，而不是等到有人在 Linux 上跑测试才发现布局写错。
//
// 常量取自 linux/netlink.h 与 linux/rtnetlink.h。报文里的整数都是小端（项目
// 支持的 Linux 平台只有 amd64 / arm64，二者相同）。

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// netlink 消息层。
const (
	nlmsgHdrLen = 16 // sizeof(struct nlmsghdr)
	// nlmsgError 是 NLMSG_ERROR：内核对带 NLM_F_ACK 的请求的应答。
	nlmsgError = 2

	// netlinkExtAck 是 NETLINK_EXT_ACK 套接字选项：请内核在拒绝请求时附带原因。
	netlinkExtAck = 11
	// solNetlink 是 netlink 套接字选项所在的协议层（SOL_NETLINK）。
	solNetlink = 270

	nlmFRequest = 0x001
	nlmFAck     = 0x004
	nlmFExcl    = 0x200
	nlmFCreate  = 0x400

	// nlAlign 是属性与消息的对齐单位（NETLINK_ALIGN）。
	nlAlign = 4
)

// 路由 netlink 的消息类型与属性（linux/rtnetlink.h）。
const (
	rtmNewAddr  = 0x14
	rtmDelAddr  = 0x15
	rtmNewRoute = 0x18
	rtmDelRoute = 0x19

	ifaAddress   = 1
	ifaLocal     = 2
	ifaBroadcast = 4

	rtaDst = 1
	rtaOif = 4

	nlAFINET = 2 // AF_INET

	rtTableMain   = 254 // RT_TABLE_MAIN
	rtprotoStatic = 4   // RTPROT_STATIC：由管理员配置，与 `ip route add` 一致
	rtScopeLink   = 253 // RT_SCOPE_LINK：直连，不需要下一跳
	// RTN_UNICAST 是 1：0 是 RTN_UNSPEC。写成 0 时内核以 EINVAL 拒绝整条路由，
	// 而且不附带原因说明（2026-12-14 在真实内核上踩到）。
	rtnUnicast = 1 // RTN_UNICAST
)

// nlAttr 是一条路由属性：类型 + 载荷。
type nlAttr struct {
	typ uint16
	val []byte
}

// nlMessage 组一条 netlink 请求：消息头 + 定长主体 + 若干属性（每条属性补齐
// 到 4 字节边界）。
func nlMessage(typ, flags uint16, seq uint32, body []byte, attrs ...nlAttr) []byte {
	n := nlmsgHdrLen + len(body)
	for _, a := range attrs {
		n += nlAttrLen(len(a.val))
	}
	msg := make([]byte, n)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(n))
	binary.LittleEndian.PutUint16(msg[4:6], typ)
	binary.LittleEndian.PutUint16(msg[6:8], flags)
	binary.LittleEndian.PutUint32(msg[8:12], seq)
	// msg[12:16] 是发送方 pid：请求里留 0，由内核填写
	off := nlmsgHdrLen + copy(msg[nlmsgHdrLen:], body)
	for _, a := range attrs {
		binary.LittleEndian.PutUint16(msg[off:off+2], uint16(nlAttrLen(len(a.val))))
		binary.LittleEndian.PutUint16(msg[off+2:off+4], a.typ)
		off += 4 + copy(msg[off+4:], a.val)
		if pad := nlAlign - len(a.val)%nlAlign; pad < nlAlign {
			off += pad
		}
	}
	return msg
}

// nlAttrLen 返回一条属性的总长：4 字节头 + 载荷 + 对齐补齐。
func nlAttrLen(payload int) int { return 4 + (payload+nlAlign-1)&^(nlAlign-1) }

// nlAddrMessage 组"给网卡加 / 删一个 IPv4 地址"的报文。主体是 struct
// ifaddrmsg：协议族、前缀长度、标志、作用域、网卡索引。
func nlAddrMessage(typ uint16, seq uint32, ifIndex uint32, addr netip.Addr, maskLen int) []byte {
	body := make([]byte, 8)
	body[0], body[1] = nlAFINET, byte(maskLen)
	// body[2] 标志取 0（主地址）；body[3] 作用域取 0（RT_SCOPE_UNIVERSE，全局可用）
	binary.LittleEndian.PutUint32(body[4:8], ifIndex)

	a := addr.As4()
	attrs := []nlAttr{
		{ifaLocal, a[:]},
		{ifaAddress, a[:]},
	}
	// 前缀小于 /32 时带上广播地址，与 `ip addr add` 的做法一致。
	if maskLen < 32 {
		mask := net.CIDRMask(maskLen, 32)
		bcast := make([]byte, 4)
		for i := range bcast {
			bcast[i] = a[i] | ^mask[i]
		}
		attrs = append(attrs, nlAttr{ifaBroadcast, bcast})
	}
	flags := uint16(nlmFRequest | nlmFAck)
	if typ == rtmNewAddr {
		flags |= nlmFCreate | nlmFExcl
	}
	return nlMessage(typ, flags, seq, body, attrs...)
}

// nlRouteMessage 组"加 / 删一条 on-link 路由"的报文。主体是 struct rtmsg：
// 协议族、目的前缀长度、源前缀长度、TOS、路由表、协议、作用域、路由类型、标志。
// 不带 RTA_GATEWAY、只带 RTA_OIF：目的地址被当作直连在本网卡上。
func nlRouteMessage(typ uint16, seq uint32, ifIndex uint32, prefix netip.Prefix) []byte {
	body := make([]byte, 12)
	body[0] = nlAFINET
	body[1] = byte(prefix.Bits())
	// body[2] 源前缀长度、body[3] TOS 取 0
	body[4], body[5], body[6], body[7] = rtTableMain, rtprotoStatic, rtScopeLink, rtnUnicast
	// body[8:12] 路由标志取 0

	dst := prefix.Addr().As4()
	oif := make([]byte, 4)
	binary.LittleEndian.PutUint32(oif, ifIndex)
	flags := uint16(nlmFRequest | nlmFAck)
	if typ == rtmNewRoute {
		flags |= nlmFCreate | nlmFExcl
	}
	return nlMessage(typ, flags, seq, body, nlAttr{rtaDst, dst[:]}, nlAttr{rtaOif, oif})
}

// struct nlmsgerr 的长度：int error + 被应答的那条请求的 nlmsghdr。
const nlmsgerrLen = 20

// NLMSGERR_ATTR_MSG：内核在拒绝请求时附带的原因说明。只有套接字设置了
// NETLINK_EXT_ACK 时才会带。
const nlmsgerrMsg = 1

// nlAckError 解析内核对一条带 NLM_F_ACK 的请求的应答：成功返回 nil，失败返回
// 对应的 errno（例如已存在时是 EEXIST）。应答的序号必须与请求一致。
//
// 应答里带有原因说明时（套接字设置了 NETLINK_EXT_ACK），把它接在 errno 后面：
// 内核对同一类请求会以 EINVAL 拒绝好几种不同的错误，只看编号无法区分。
func nlAckError(msg []byte, wantSeq uint32) error {
	if len(msg) < nlmsgHdrLen+4 {
		return errors.New("netlink 应答过短")
	}
	if typ := binary.LittleEndian.Uint16(msg[4:6]); typ != nlmsgError {
		return fmt.Errorf("netlink 应答类型 %d 不是应答确认", typ)
	}
	if seq := binary.LittleEndian.Uint32(msg[8:12]); seq != wantSeq {
		return fmt.Errorf("netlink 应答序号 %d 与请求 %d 不符", seq, wantSeq)
	}
	code := int32(binary.LittleEndian.Uint32(msg[16:20]))
	if code == 0 {
		return nil
	}
	err := error(nlErrno(-code))
	if why := nlmsgerrText(msg); why != "" {
		err = fmt.Errorf("%w: %s", err, why)
	}
	return err
}

// nlmsgerrText 返回应答里的原因说明；没有则返回空串。原因说明之后可以跟随
// 填充和其它属性。
func nlmsgerrText(msg []byte) string {
	for off := nlmsgHdrLen + nlmsgerrLen; off+4 <= len(msg); {
		n := int(binary.LittleEndian.Uint16(msg[off : off+2]))
		if n < 4 || off+n > len(msg) {
			break
		}
		if binary.LittleEndian.Uint16(msg[off+2:off+4]) == nlmsgerrMsg {
			return strings.TrimRight(string(msg[off+4:off+n]), "\x00")
		}
		off += nlAttrLen(n - 4)
	}
	return ""
}

// nlErrno 是内核拒绝一条 netlink 请求的原因：Linux errno 编号。
//
// 不直接用 syscall.Errno，因为 errno 的编号含义是 Linux 特有的，同一个数字
// 在别的平台上是另一回事。这个文件在所有平台上编译和测试，必须只表达
// "Linux 内核返回了第几号错误"。
type nlErrno int

// linuxErrnoNames 是配置地址和路由时会遇到的 errno。
var linuxErrnoNames = map[int]string{
	1:  "EPERM 权限不足",
	2:  "ENOENT 不存在",
	17: "EEXIST 已存在",
	19: "ENODEV 没有这样的网卡",
	22: "EINVAL 参数非法",
	99: "EADDRNOTAVAIL 地址不可用",
}

func (e nlErrno) Error() string {
	if name, ok := linuxErrnoNames[int(e)]; ok {
		return fmt.Sprintf("errno %d (%s)", int(e), name)
	}
	return fmt.Sprintf("errno %d", int(e))
}

// Is 只按编号比较，让 errors.Is(err, syscall.EEXIST) 这类判断在 Linux 上成立，
// 又不依赖宿主平台的 errno 编号。
func (e nlErrno) Is(target error) bool {
	t, ok := target.(syscall.Errno)
	return ok && int(t) == int(e)
}
