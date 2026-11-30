package ssllink

// errors.go — 协议层错误类型。
//
// 与 atrust 包同理：传输错误（值得重试）与业务码（不该重试）分开。

import (
	"errors"
	"fmt"
)

// LoginError 表示网关在登录帧之后返回了非 0 errcode。
//
// 已知码（登录协议笔记 §4/§11，反汇编证据）：
//
//	1    认证失败（空凭据实测样本）
//	100  附加状态（官方客户端置 [0x10035518]=1，疑似强制改密）
//	101  附加状态（触发官方客户端一段二次交互循环，语义待验证）
type LoginError struct {
	Errcode uint32
	Extra   uint32
}

func (e *LoginError) Error() string {
	if e.Extra != 0 {
		return fmt.Sprintf("ssllink: 登录被网关拒绝，errcode=%d extra=%d", e.Errcode, e.Extra)
	}
	return fmt.Sprintf("ssllink: 登录被网关拒绝，errcode=%d", e.Errcode)
}

// IsAuthFailure 报告 err 是否为凭据类错误（errcode=1）。
// 调用方据此提示「用户名或密码错误」而不是笼统的连接失败。
func IsAuthFailure(err error) bool {
	var le *LoginError
	return errors.As(err, &le) && le.Errcode == 1
}

// IsPasswordChangeRequired 报告网关是否要求改密（errcode 100/101 之一，
// 具体语义尚未验证——M2 mock 复放后校准）。
func IsPasswordChangeRequired(err error) bool {
	var le *LoginError
	return errors.As(err, &le) && (le.Errcode == 100 || le.Errcode == 101)
}
