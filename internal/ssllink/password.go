package ssllink

// password.go — 登录帧里的密码编码（登录协议笔记 §2 的 logintype 跳表）。
//
// 官方客户端按内部 logintype 选择编码：
//
//	1      : u32 hash31              —— h = h*31 + c（c 为有符号 char）
//	2, 3   : u32 4, u32 hash31       —— 前置常数 4
//	5, 6   : u32 outlen, SM4-ECB 密文 —— 固定密钥 "1234567812345678"
//	10     : u32 0x20, SM3(pwd)      —— 32 字节摘要
//	4,7,8,9: 无编码（官方分发器直接报错，本包同样拒绝）
//
// hash31 路径已通过真实网关空凭据探测验证（帧被接受）；SM4/SM3 路径
// 无一手密文样本，填充方式按厂商在 .vpnpwd 上观测到的 padlen-1 规则
// 实现，待 mock 复放校准（SSLLINK_PROTOCOL_ANALYSIS.md §7 待办）。

import (
	"fmt"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm4"
)

// sm4Key 是官方客户端硬编码的 SM4-ECB 密钥（fm_winsdk.dll VA 0x1002E7B8，
// 复用于密码编码 / 证书解密 / 旁路控制协议三处）。
var sm4Key = []byte("1234567812345678")

// EncodePassword 按内部 logintype 编码密码字段（不含前置 u32 长度之外的内容，
// 前置常数/长度由本函数一并写入，与官方构包顺序一致）。
func EncodePassword(loginType uint32, password string) ([]byte, error) {
	switch loginType {
	case LoginTypeHash31:
		return appendU32(nil, hash31(password)), nil
	case LoginTypeHash31B, LoginTypeHash31C:
		out := appendU32(nil, 4)
		return appendU32(out, hash31(password)), nil
	case LoginTypeSM4, LoginTypeSM4B:
		ct, err := sm4ECBEncrypt([]byte(password))
		if err != nil {
			return nil, err
		}
		out := appendU32(nil, uint32(len(ct)))
		return append(out, ct...), nil
	case LoginTypeSM3:
		digest := sm3.Sum([]byte(password))
		out := appendU32(nil, uint32(len(digest)))
		return append(out, digest[:]...), nil
	default:
		return nil, fmt.Errorf("ssllink: 不支持的 logintype %d（官方客户端同样拒绝 4/7/8/9）", loginType)
	}
}

// hash31 实现官方的 h = h*31 + c 编码（VA 0x1000af70–0x1000af8f，
// 有符号 char：字节 ≥0x80 按负数参与运算——GBK 密码会走到这个分支）。
func hash31(s string) uint32 {
	var h int32
	for i := 0; i < len(s); i++ {
		h = h*31 + int32(int8(s[i]))
	}
	return uint32(h)
}

// sm4ECBEncrypt 用固定密钥做 SM4-ECB 加密，填充规则 padlen-1
// （若 padlen 个填充字节，则每字节值为 padlen-1；满块补整块——厂商
// 在 .vpnpwd 上的观测值，笔记 notes/ui-and-service-ipc.md）。
func sm4ECBEncrypt(plain []byte) ([]byte, error) {
	block, err := sm4.NewCipher(sm4Key)
	if err != nil {
		return nil, fmt.Errorf("ssllink: SM4 初始化失败: %w", err)
	}
	padLen := 16 - len(plain)%16
	padded := make([]byte, len(plain)+padLen)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(padLen - 1)
	}
	cipherText := make([]byte, len(padded))
	for off := 0; off < len(padded); off += 16 {
		block.Encrypt(cipherText[off:off+16], padded[off:off+16])
	}
	return cipherText, nil
}

// sm4ECBDecrypt 是 sm4ECBEncrypt 的逆运算，供后续 M2 证书解密复用。
func sm4ECBDecrypt(cipherText []byte) ([]byte, error) {
	if len(cipherText)%16 != 0 || len(cipherText) == 0 {
		return nil, fmt.Errorf("ssllink: SM4 密文长度非法（%d）", len(cipherText))
	}
	block, err := sm4.NewCipher(sm4Key)
	if err != nil {
		return nil, fmt.Errorf("ssllink: SM4 初始化失败: %w", err)
	}
	plain := make([]byte, len(cipherText))
	for off := 0; off < len(cipherText); off += 16 {
		block.Decrypt(plain[off:off+16], cipherText[off:off+16])
	}
	// 去掉 padlen-1 填充：末字节值 v → 填充长度 v+1（仅在合法域内剥除）。
	v := int(plain[len(plain)-1]) + 1
	if v > 0 && v <= 16 && v <= len(plain) {
		plain = plain[:len(plain)-v]
	}
	return plain, nil
}

func appendU32(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}
