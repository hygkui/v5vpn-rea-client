package ssllink

// wire_test.go — 登录帧编码与响应解码的字节级测试。
//
// 黄金样本 1：真实网关空凭据探测帧（笔记 §1.5，2026-10-29 实测，网关
// 接受该帧并回复 errcode=1）。
// 黄金样本 2：真实网关错误响应 08 00 00 00 | 01 00 00 00 | 02 00 00 00。
// 成功响应布局来自反汇编（笔记 §4），尚无一手样本——测试构造的合成体
// 只验证本解码器与笔记一致，不代表真实网关字节。

import (
	"encoding/hex"
	"net"
	"testing"
)

// TestLoginRequestGoldenProbe 验证编码器产出与实测探测帧逐字节一致。
func TestLoginRequestGoldenProbe(t *testing.T) {
	req := &LoginRequest{
		Cmd:       CmdLogin,
		LoginType: LoginTypeHash31,
		Username:  "",
		Password:  "",
	}
	pkt, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	golden := "050000001a0000000100000000000000000000000000000040463132020100000000"
	if got := hex.EncodeToString(pkt); got != golden {
		t.Fatalf("编码不匹配:\n got  %s\n want %s", got, golden)
	}
}

// TestLoginRequestKnownUser 带用户名与 hash31 密码的编码（结构断言：
// 头 8 字节 + logintype + timesFlage + 变长字段顺序）。
func TestLoginRequestKnownUser(t *testing.T) {
	req := &LoginRequest{
		LoginType: LoginTypeHash31,
		Username:  "alice",
		Password:  "pw",
		MACList:   "AA:BB:CC:DD:EE:FF:",
	}
	pkt, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	// cmd=5, body_len=len-8
	if pkt[0] != 5 || pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
		t.Fatalf("cmd != 5: % x", pkt[0:4])
	}
	bodyLen := le32(pkt[4:8])
	if int(bodyLen) != len(pkt)-8 {
		t.Fatalf("body_len=%d, want %d", bodyLen, len(pkt)-8)
	}
	// logintype=1, timesFlage=0, user_len=5
	if le32(pkt[8:12]) != 1 || le32(pkt[12:16]) != 0 || le32(pkt[16:20]) != 5 {
		t.Fatalf("头部字段错误: % x", pkt[8:20])
	}
	if string(pkt[20:25]) != "alice" {
		t.Fatalf("user 编码错误: %q", pkt[20:25])
	}
	// hash31("pw") = 'p'*31 + 'w' = 112*31 + 119 = 3591
	if got := le32(pkt[25:29]); got != 3591 {
		t.Fatalf("hash31(\"pw\")=%d, want 3591", got)
	}
	// 魔数
	if string(pkt[29:35]) != "@F12\x02\x01" {
		t.Fatalf("魔数错误: % x", pkt[29:35])
	}
}

// TestLoginRequestTimesFlageRejected M1 阶段拒绝证书拉取模式。
func TestLoginRequestTimesFlageRejected(t *testing.T) {
	req := &LoginRequest{LoginType: LoginTypeHash31, TimesFlage: 1}
	if _, err := req.Encode(); err == nil {
		t.Fatal("timesFlage=1 应在 M1 被拒绝")
	}
}

// TestDecodeLoginResponseGoldenError 真实网关错误响应黄金样本。
func TestDecodeLoginResponseGoldenError(t *testing.T) {
	body := mustHex(t, "0100000002000000")
	resp, err := DecodeLoginResponse(body)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if resp.Errcode != 1 || resp.ErrExtra != 2 {
		t.Fatalf("errcode=%d extra=%d, want 1/2", resp.Errcode, resp.ErrExtra)
	}
}

// TestDecodeLoginResponseSuccess 合成成功体（笔记 §4 布局）。
func TestDecodeLoginResponseSuccess(t *testing.T) {
	// errcode=0, masklen=24, vip="10.0.0.58", route_count=1
	// route: 16B id + ip[0x20]="172.21.135.9" + prefix 32 + unknown 0
	//        + nh_len 0
	var b []byte
	b = appendU32(b, 0)
	b = appendU32(b, 24)
	b = appendFixed(b, "10.0.0.58", 16)
	b = appendU32(b, 1)
	var id [16]byte
	copy(id[:], "rt-1")
	b = append(b, id[:]...)
	b = appendFixed(b, "172.21.135.9", 0x20)
	b = appendU32(b, 32)
	b = appendU32(b, 0)
	b = appendU32(b, 0)

	resp, err := DecodeLoginResponse(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if resp.MaskLen != 24 {
		t.Fatalf("masklen=%d, want 24", resp.MaskLen)
	}
	if !resp.VIP.Equal(net.ParseIP("10.0.0.58")) {
		t.Fatalf("vip=%v, want 10.0.0.58", resp.VIP)
	}
	if len(resp.Routes) != 1 {
		t.Fatalf("routes=%d, want 1", len(resp.Routes))
	}
	rt := resp.Routes[0]
	if string(rt.ID[:4]) != "rt-1" {
		t.Fatalf("route id=% x", rt.ID)
	}
	if !rt.IP.Equal(net.ParseIP("172.21.135.9")) || rt.PrefixLen != 32 || rt.NextHop != "" {
		t.Fatalf("route = %v/%d nh=%q", rt.IP, rt.PrefixLen, rt.NextHop)
	}
	if len(resp.Trailing) != 0 {
		t.Fatalf("trailing=% x", resp.Trailing)
	}
}

// TestDecodeLoginResponseTrailing 成功体尾部残留字节进 Trailing（M2 解析）。
func TestDecodeLoginResponseTrailing(t *testing.T) {
	var b []byte
	b = appendU32(b, 0)
	b = appendU32(b, 24)
	b = appendFixed(b, "10.0.0.58", 16)
	b = appendU32(b, 0)
	b = append(b, 0xDE, 0xAD, 0xBE, 0xEF)

	resp, err := DecodeLoginResponse(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got := hex.EncodeToString(resp.Trailing); got != "deadbeef" {
		t.Fatalf("trailing=%s, want deadbeef", got)
	}
}

// TestDecodeLoginResponseRejects 校验失败路径。
func TestDecodeLoginResponseRejects(t *testing.T) {
	cases := []struct {
		name string
		body []byte
	}{
		{"过短", []byte{1, 2, 3}},
		{"成功体过短", appendU32(nil, 0)},
		{"非法掩码", func() []byte {
			b := appendU32(nil, 0)
			b = appendU32(b, 40)
			return b
		}()},
		{"非法VIP", func() []byte {
			b := appendU32(nil, 0)
			b = appendU32(b, 24)
			b = appendFixed(b, "not-an-ip", 16)
			return b
		}()},
		{"路由越界", func() []byte {
			b := appendU32(nil, 0)
			b = appendU32(b, 24)
			b = appendFixed(b, "10.0.0.58", 16)
			b = appendU32(b, 99)
			return b
		}()},
		{"非法前缀长度", func() []byte {
			b := appendU32(nil, 0)
			b = appendU32(b, 24)
			b = appendFixed(b, "10.0.0.58", 16)
			b = appendU32(b, 1)
			var id [16]byte
			b = append(b, id[:]...)
			b = appendFixed(b, "10.1.0.0", 0x20)
			b = appendU32(b, 2)
			return b
		}()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := DecodeLoginResponse(c.body); err == nil {
				t.Fatal("期望解码失败")
			}
		})
	}
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func appendFixed(b []byte, s string, width int) []byte {
	f := make([]byte, width)
	copy(f, s)
	return append(b, f...)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}
