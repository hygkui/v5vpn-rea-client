package ssllink

// wire.go — SslLink 登录命令帧的编码与响应解码。
//
// 依据：登录协议笔记 §2（构造函数 sub_1000ae70）、§4（解析 sub_1000a7f0），
// 以及 §1.5 的真实网关空凭据探测（帧被接受、收到 [len][errcode] 响应）。
// 所有多字节字段小端；字符串字段定宽（vip[16]、route ip[16]，实测校准）。

import (
	"encoding/binary"
	"fmt"
	"net"
)

// 命令字（登录协议笔记 §2；0x13 为 iplayer 控制登录形态）。
const (
	CmdLogin        uint32 = 5
	CmdIPLayerLogin uint32 = 0x13
)

// 内部 logintype（笔记 §3 的映射表节选；4/7/8/9 在官方分发器里直接报错，
// 本包同样拒绝）。密码编码见 password.go。
const (
	LoginTypeHash31  uint32 = 1  // 密码 → h*31+c 哈希
	LoginTypeHash31B uint32 = 2  // u32 4 + 哈希（ukey 场景）
	LoginTypeHash31C uint32 = 3  // u32 4 + 哈希（证书场景）
	LoginTypeSM4     uint32 = 5  // 密码 → SM4-ECB（固定密钥）
	LoginTypeSM4B    uint32 = 6  // 同上
	LoginTypeSM3     uint32 = 10 // 密码 → SM3 摘要
)

// 登录魔数："@F12" + 0x02 0x01（笔记 §2，VA 0x1000b0dd）。
var loginMagic = []byte{'@', 'F', '1', '2', 0x02, 0x01}

// LoginRequest 是一帧登录请求的可序列化形态。
type LoginRequest struct {
	Cmd        uint32 // CmdLogin 或 CmdIPLayerLogin
	LoginType  uint32 // 内部 logintype，决定密码编码
	TimesFlage uint32 // [LOGINFLAGE]timesFlage：0=不拉证书（M1 唯一支持的值）
	Username   string
	Password   string // 明文，编码由 EncodePassword 完成
	MACList    string // 网卡 MAC 列表，格式见笔记 §2；可为空（实测网关接受）
}

// Encode 序列化整帧。密码编码失败（不支持的 logintype 等）原样返回错误。
func (r *LoginRequest) Encode() ([]byte, error) {
	if r.Cmd == 0 {
		r.Cmd = CmdLogin
	}
	encoded, err := EncodePassword(r.LoginType, r.Password)
	if err != nil {
		return nil, err
	}
	if r.TimesFlage != 0 {
		return nil, fmt.Errorf("ssllink: timesFlage=%d 需要证书拉取流程（M2），本阶段未实现", r.TimesFlage)
	}

	user := []byte(r.Username)
	mac := []byte(r.MACList)

	var body []byte
	body = binary.LittleEndian.AppendUint32(body, r.LoginType)
	body = binary.LittleEndian.AppendUint32(body, r.TimesFlage)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(user)))
	body = append(body, user...)
	body = append(body, encoded...)
	body = append(body, loginMagic...)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(mac)))
	body = append(body, mac...)

	pkt := make([]byte, 8, 8+len(body))
	binary.LittleEndian.PutUint32(pkt[0:4], r.Cmd)
	binary.LittleEndian.PutUint32(pkt[4:8], uint32(len(body)))
	pkt = append(pkt, body...)
	return pkt, nil
}

// Route 是登录响应里的一条下发路由（笔记 §4 的 route 结构）。
type Route struct {
	ID        [16]byte // 原样 16 字节标识，语义未知（推测路由名/ID）
	IP        net.IP   // inet_pton 校验后的地址
	PrefixLen int      // IPv4 模式合法域 [8,32]
	NextHop   string
}

// LoginResponse 是 [len] 前缀响应体的解码结果。
//
// 首 u32（Errcode）∈ {1,100,101} 时是官方客户端认定的错误/附加状态
// （笔记 §4 sub_1000a7f0），只有 Errcode 与 ErrExtra 有值；其余值一律
// 继续按成功布局解析——实测成功样本（2026-12-14，真实网关）首 u32 = 3，
// 并非 0。成功路径的后续字段（iplayer / Web 资源 / SM9 random）暂存
// Trailing 原始字节，待 M2 解析。
type LoginResponse struct {
	Errcode  uint32 // 首 u32：1/100/101=错误/附加状态；其余（实测成功=3）按成功解析
	ErrExtra uint32 // 错误体里 errcode 之后的 u32（实测样本：1 → 2）
	MaskLen  int    // 1..32
	VIP      net.IP
	Routes   []Route
	Trailing []byte // 路由表之后的原始字节（iplayer/Web资源/random，M2 解析）
}

// DecodeLoginResponse 解析响应体（不含开头的 u32 长度前缀）。
//
// 空凭据实测样本：body = 01 00 00 00 | 02 00 00 00 → Errcode=1, ErrExtra=2。
func DecodeLoginResponse(body []byte) (*LoginResponse, error) {
	if len(body) < 4 {
		return nil, fmt.Errorf("ssllink: 响应体过短（%d 字节）", len(body))
	}
	resp := &LoginResponse{}
	resp.Errcode = binary.LittleEndian.Uint32(body[0:4])

	// 官方客户端只把 1/100/101 当错误/附加状态（笔记 §4），其余值
	// （实测成功样本首 u32=3）一律继续按成功布局解析。
	if IsLoginErrorCode(resp.Errcode) {
		if len(body) >= 8 {
			resp.ErrExtra = binary.LittleEndian.Uint32(body[4:8])
		}
		return resp, nil
	}

	// ---- 成功布局：位置式定长字段（笔记 §4）----
	if len(body) < 0x1C {
		return nil, fmt.Errorf("ssllink: 成功响应体过短（%d 字节，需 ≥28）", len(body))
	}
	maskLen := binary.LittleEndian.Uint32(body[4:8])
	if maskLen < 1 || maskLen > 32 {
		return nil, fmt.Errorf("ssllink: 非法掩码长度 %d（合法域 1..32）", maskLen)
	}
	resp.MaskLen = int(maskLen)

	vip := net.ParseIP(cString(body[8:24]))
	if vip == nil || vip.To4() == nil {
		return nil, fmt.Errorf("ssllink: 非法虚拟 IP %q", cString(body[8:24]))
	}
	resp.VIP = vip.To4()

	routeCount := int(binary.LittleEndian.Uint32(body[0x18:0x1C]))
	off := 0x1C
	for i := 0; i < routeCount; i++ {
		// 实测成功样本（2026-12-14，真实网关）线上布局：16B 标识 + ip[16]
		// + prefixlen + nh_len + nexthop。笔记 §4 反汇编猜的 ip[0x20] 与
		// "unknown u32" 是内存结构宽度/误读，非线上字节——以真实网关为准。
		const fixed = 16 + 16 + 4 + 4
		if off+fixed > len(body) {
			return nil, fmt.Errorf("ssllink: 路由 #%d 越界（剩余 %d 字节）", i, len(body)-off)
		}
		var rt Route
		copy(rt.ID[:], body[off:off+16])
		ipStr := cString(body[off+16 : off+32])
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, fmt.Errorf("ssllink: 路由 #%d 非法地址 %q", i, ipStr)
		}
		rt.IP = ip
		prefixLen := int(binary.LittleEndian.Uint32(body[off+32 : off+36]))
		if prefixLen < 8 || prefixLen > 32 {
			return nil, fmt.Errorf("ssllink: 路由 #%d 非法前缀长度 %d", i, prefixLen)
		}
		rt.PrefixLen = prefixLen
		nhLen := int(binary.LittleEndian.Uint32(body[off+36 : off+40]))
		if nhLen < 0 || off+fixed+nhLen > len(body) {
			return nil, fmt.Errorf("ssllink: 路由 #%d 非法 nexthop 长度 %d", i, nhLen)
		}
		rt.NextHop = cString(body[off+fixed : off+fixed+nhLen])
		resp.Routes = append(resp.Routes, rt)
		off += fixed + nhLen
	}

	if off < len(body) {
		resp.Trailing = body[off:]
	}
	return resp, nil
}

// cString 取 NUL 结尾的定宽字符串字段。
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
