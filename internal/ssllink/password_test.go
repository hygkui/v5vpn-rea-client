package ssllink

// password_test.go — 密码编码单元测试。
//
// hash31 路径对齐反汇编（h*31 + 有符号 char）；SM4/SM3 只测自洽
// （无一手密文样本，见 password.go 头注释）。

import (
	"bytes"
	"testing"

	"github.com/emmansun/gmsm/sm3"
)

func TestHash31(t *testing.T) {
	cases := []struct {
		in   string
		want uint32
	}{
		{"", 0},
		{"pw", 3591}, // 'p'(112)*31 + 'w'(119)
		{"abc", 'a'*31*31 + 'b'*31 + 'c'},
		{"\x80", 0xFFFFFF80}, // 有符号 char：int8(0x80) = -128 → 模 2^32
	}
	for _, c := range cases {
		if got := hash31(c.in); got != c.want {
			t.Errorf("hash31(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestEncodePasswordHash31(t *testing.T) {
	out, err := EncodePassword(LoginTypeHash31, "pw")
	if err != nil {
		t.Fatalf("EncodePassword: %v", err)
	}
	if len(out) != 4 || le32(out) != 3591 {
		t.Fatalf("logintype=1 编码 = % x", out)
	}
}

func TestEncodePasswordHash31B(t *testing.T) {
	out, err := EncodePassword(LoginTypeHash31B, "pw")
	if err != nil {
		t.Fatalf("EncodePassword: %v", err)
	}
	if len(out) != 8 || le32(out[:4]) != 4 || le32(out[4:]) != 3591 {
		t.Fatalf("logintype=2 编码 = % x", out)
	}
}

func TestEncodePasswordSM4RoundTrip(t *testing.T) {
	out, err := EncodePassword(LoginTypeSM4, "secret-password")
	if err != nil {
		t.Fatalf("EncodePassword: %v", err)
	}
	// 前置 u32 = 密文长度，密文 16 字节对齐。
	if le32(out[:4]) != uint32(len(out)-4) || (len(out)-4)%16 != 0 {
		t.Fatalf("SM4 编码结构错误: len=%d % x", len(out), out)
	}
	plain, err := sm4ECBDecrypt(out[4:])
	if err != nil {
		t.Fatalf("sm4ECBDecrypt: %v", err)
	}
	if string(plain) != "secret-password" {
		t.Fatalf("SM4 往返不一致: %q", plain)
	}
}

func TestEncodePasswordSM4EmptyPadsFullBlock(t *testing.T) {
	out, err := EncodePassword(LoginTypeSM4, "")
	if err != nil {
		t.Fatalf("EncodePassword: %v", err)
	}
	if len(out) != 4+16 {
		t.Fatalf("空密码应补整块: % x", out)
	}
}

func TestEncodePasswordSM3(t *testing.T) {
	out, err := EncodePassword(LoginTypeSM3, "pw")
	if err != nil {
		t.Fatalf("EncodePassword: %v", err)
	}
	if le32(out[:4]) != 32 {
		t.Fatalf("前置长度应为 32: % x", out[:4])
	}
	want := sm3.Sum([]byte("pw"))
	if !bytes.Equal(out[4:], want[:]) {
		t.Fatalf("SM3 摘要不匹配")
	}
}

func TestEncodePasswordRejects(t *testing.T) {
	for _, lt := range []uint32{4, 7, 8, 9, 0, 99} {
		if _, err := EncodePassword(lt, "x"); err == nil {
			t.Errorf("logintype %d 应被拒绝", lt)
		}
	}
}
