package univpn

// login.go — 登录链路的流程编排。
//
// 分层：endpoints.go 已经把单次请求的应答拆成 loginOutcome；这里负责
// 语义解释——哪个应答算成功、哪个算可续接的挑战、哪个算终态拒绝——
// 并把会话收进 Client。上层（internal/service/univpn_service.go）只
// 面对这层的结果与哨兵错误，不接触 outcome。
//
// 覆盖的链路（spec/03）：
//   账密登录 → 成功（302）                 → LoginResult
//   账密登录 → 短信挑战（MOREAUTH）        → *SMSChallengeError
//   验码续接 → 成功                        → LoginResult
//   账密登录 → 口令过期（rejPwdExpired）    → GatewayError（Unwrap 到
//                                             ErrPasswordExpired），
//                                             改密后重登由 service 层编排
//
// 不在本层：V1 二进制认证、FirstConn 探测、L3 数据面（见 doc.go 的
// 未实现清单）。

import (
	"context"
	"errors"
	"fmt"
)

// LoginResult 是一次成功登录的产物。
type LoginResult struct {
	Session Session
}

// Login 执行账密登录并解释应答。
//
// 返回值约定（上层依赖）：
//   - 成功 → (*LoginResult, nil)
//   - 短信挑战 → (nil, *SMSChallengeError)，材料已暂存在 Client，
//     调 ContinueLogin 续接；链路重建后不可续接，需重新 Login
//   - 网关拒绝（含口令过期）→ (nil, *GatewayError)
//   - 其它 → 传输/解析错误
func (c *Client) Login(ctx context.Context, username, password string) (*LoginResult, error) {
	out, err := c.LoginWithPassword(ctx, username, password)
	if err != nil {
		return nil, err
	}
	return interpretOutcome(pathLogin, out)
}

// ContinueLogin 续接短信挑战：提交动态验证码。
//
// 非法输入（码错 rejSMSCodeBad=101）同样以 GatewayError 返回，但
// errors.Is(err, ErrSMSRequired) 成立，上层可据此保留挑战态让用户
// 重试而不是退回登录页。
func (c *Client) ContinueLogin(ctx context.Context, username, code string) (*LoginResult, error) {
	out, err := c.SubmitSMSCode(ctx, username, code)
	if err != nil {
		return nil, err
	}
	return interpretOutcome(pathCheckSMS, out)
}

// interpretOutcome 把端点应答归一成 LoginResult 或语义错误。
func interpretOutcome(path string, out loginOutcome) (*LoginResult, error) {
	switch out.Result {
	case "OK":
		// 302 解析路径已置 Result=OK；若 200 应答体直接给了 OK
		// 但没有会话材料，按协议破损处理。
		sess := out.session()
		if sess.UserID == 0 || sess.SessionID == "" {
			return nil, fmt.Errorf("%w: %s 应答 OK 但缺少会话三元组", ErrNotUniVPNGateway, path)
		}
		return &LoginResult{Session: sess}, nil

	case "MOREAUTH":
		if out.SessionID == "" && out.SVNSessionID == "" {
			return nil, fmt.Errorf("%w: %s MOREAUTH 缺少挑战会话材料", ErrNotUniVPNGateway, path)
		}
		return nil, &SMSChallengeError{Session: out.session()}

	case "FAILL", "FAIL":
		return nil, &GatewayError{
			Code:   out.ErrorCode,
			Reason: rejText(out.ErrorCode),
			Path:   path,
		}

	default:
		return nil, fmt.Errorf("%w: %s 应答 ulResult=%q", ErrNotUniVPNGateway, path, out.Result)
	}
}

// LogoutAndClear 结束会话并清理本地状态；未登录时是幂等空操作
// （atrust.LogoutAndClear 同款语义：登出不该因为本来没登录而报错）。
func (c *Client) LogoutAndClear(ctx context.Context) error {
	err := c.Logout(ctx)
	if errors.Is(err, ErrNoSession) {
		return nil
	}
	return err
}
