package univpn

// errors.go — 错误哨兵与网关码表。
//
// RejCode 的码值映射在原厂二进制里只有通道没有常量（.backup/univpn/
// spec/09 开放问题 Q5），下面的数值是本客户端与 mock 网关共同约定的
// **临时码表**，语义名称取自原厂语言资源 RETURN_AUTH_MSGCODE。真实
// 网关校准后只需要改这一张表。

import (
	"errors"
	"fmt"
)

// 协议层哨兵错误。
var (
	// ErrNotUniVPNGateway 表示目标地址没有给出 UniVPN 门户特征。
	ErrNotUniVPNGateway = errors.New("目标地址不是 UniVPN 网关")
	// ErrNoSession 表示尚未登录就调用了需要会话的接口。
	ErrNoSession = errors.New("UniVPN 会话尚未建立")
	// ErrSMSRequired 表示网关要求短信二次认证。
	ErrSMSRequired = errors.New("网关要求短信动态验证码")
	// ErrPasswordExpired 表示网关判定口令过期/初始，必须先改密。
	ErrPasswordExpired = errors.New("口令已过期或为初始密码，需要修改密码")
)

// 临时 RejCode 码表（与 test/mock/univpn 对齐）。
const (
	rejOK          = 0   // 成功
	rejBadPassword = 1   // 非法的用户名或错误的密码
	rejUserLocked  = 2   // 账号被锁定
	rejUserOverTop = 3   // 用户连接数已达上限
	rejPwdExpired  = 10  // 初始/过期口令，须改密后重连
	rejSMSCheck    = 100 // 需要短信动态验证码
	rejSMSCodeBad  = 101 // 短信验证码错误
)

// GatewayError 表示网关在应答体里给出了 ulErrorCode。
//
// 与传输错误分开（对齐 atrust.APIError 的理由）：传输错误值得重试，
// 网关拒绝不重试。
type GatewayError struct {
	Code   int
	Reason string
	Path   string
}

func (e *GatewayError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("UniVPN %s 返回 ulErrorCode=%d: %s", e.Path, e.Code, e.Reason)
	}
	return fmt.Sprintf("UniVPN %s 返回 ulErrorCode=%d", e.Path, e.Code)
}

// IsGatewayError 报告 err 是否是网关拒绝，并取回码值。
func IsGatewayError(err error) (code int, ok bool) {
	var gwErr *GatewayError
	if errors.As(err, &gwErr) {
		return gwErr.Code, true
	}
	return 0, false
}

// Unwrap 让语义性网关码可以 errors.Is 判定：
// rejPwdExpired → ErrPasswordExpired，rejSMSCheck/rejSMSCodeBad →
// ErrSMSRequired（短信路径的两种码都归到"需要验码"语义上）。
func (e *GatewayError) Unwrap() error {
	switch e.Code {
	case rejPwdExpired:
		return ErrPasswordExpired
	case rejSMSCheck, rejSMSCodeBad:
		return ErrSMSRequired
	}
	return nil
}

// rejText 把临时码值翻译成原厂语言资源里的语义文案。
func rejText(code int) string {
	switch code {
	case rejBadPassword:
		return "非法的用户名或错误的密码"
	case rejUserLocked:
		return "认证失败（账号可能被锁定）"
	case rejUserOverTop:
		return "用户连接数已达到上限，请稍候重试"
	case rejPwdExpired:
		return "您的密码为初始状态或已过期，请修改密码后再开始业务"
	case rejSMSCheck:
		return "请提供动态验证码"
	case rejSMSCodeBad:
		return "动态验证码错误"
	}
	return "网关拒绝"
}

// SMSChallengeError 携带短信挑战的会话材料，供上层继续挑战会话。
type SMSChallengeError struct {
	Session Session
}

func (e *SMSChallengeError) Error() string {
	return ErrSMSRequired.Error()
}

// Unwrap 让 errors.Is(err, ErrSMSRequired) 成立。
func (e *SMSChallengeError) Unwrap() error { return ErrSMSRequired }
