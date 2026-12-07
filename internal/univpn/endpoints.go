package univpn

// endpoints.go — 每个门户端点一个方法。
//
// 约定：这里只做"应答体里的字段拆出来、按码表归一"，不做流程决策
// （那是 login.go 的事）。网关拒绝原样放进 GatewayError，挑战材料
// 原样放进 loginOutcome，由上层解释。
//
// 应答体是 HTML 里嵌 ulResult=/ulErrorCode= 键值对的形态，字段名以
// 原厂模板字符串为准。解析只认这些键，其它内容（标记、脚本、样式）
// 一律跳过——原厂页面带完整 HTML 外壳，靠子串扫描比解析 DOM 稳
// （mock 与真实网关只要求这些键存在，不要求页面结构）。

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	pathLogin     = "/login.html"
	pathCheckSMS  = "/checkrdsverificationcode.html"
	pathChangePwd = "/modifypw.html"
	pathLogout    = "/logout.html"

	// markerPortal 是探测 UniVPN 门户的特征串：登录页模板里隐藏的
	// SVN_Seco_AaA=1 提交标记（spec/03 §1）。
	markerPortal = "SVN_Seco_AaA"
)

// Probe 探测目标是否是 UniVPN 门户：GET /login.html 应为 200，且
// 页面里含 SVN_Seco_AaA 标记。
func (c *Client) Probe(ctx context.Context) error {
	resp, raw, err := c.doGet(ctx, pathLogin, userAgentPortal)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrNotUniVPNGateway, resp.StatusCode)
	}
	if !strings.Contains(string(raw), markerPortal) {
		return ErrNotUniVPNGateway
	}
	return nil
}

// LoginWithPassword 提交账号口令登录。
//
// 成功（302）：应答体为空，材料在 Location 的 query 里，且 Set-Cookie
// 下发 SVN_SessionID。失败（200）：ulResult=FAILL + ulErrorCode=N。
// 短信挑战（200）：ulResult=MOREAUTH + 三元组 + cookie。
func (c *Client) LoginWithPassword(ctx context.Context, username, password string) (loginOutcome, error) {
	form := loginForm(username, "", c.currentMAC())

	resp, raw, err := c.doForm(ctx, pathLogin, form, userAgentPortal)
	if err != nil {
		return loginOutcome{}, err
	}

	if resp.StatusCode == http.StatusFound {
		out, err := parseRedirectOutcome(pathLogin, resp)
		if err != nil {
			return loginOutcome{}, err
		}
		c.adoptSession(out)
		return out, nil
	}

	out, err := parseLoginOutcome(pathLogin, resp, raw)
	if err != nil {
		return loginOutcome{}, err
	}
	// MOREAUTH：暂存挑战会话，SubmitSMSCode 靠它续接（FAILL 无材料，
	// adopt 自然空操作）。
	c.adoptSession(out)
	return out, nil
}

// SubmitSMSCode 提交短信动态验证码，续接挑战会话。
//
// 语义上是登录的续篇：成功同样 302，失败 200 + ulErrorCode
// （rejSMSCodeBad=101 表示码错，可让用户重试）。寻址靠挑战阶段
// 拿到的会话三元组与 cookie，因此调用前必须先经历一次 MOREAUTH。
func (c *Client) SubmitSMSCode(ctx context.Context, username, code string) (loginOutcome, error) {
	if !c.hasChallengeSession() {
		return loginOutcome{}, ErrNoSession
	}
	form := loginForm(username, code, c.currentMAC())

	resp, raw, err := c.doForm(ctx, pathCheckSMS, form, userAgentPortal)
	if err != nil {
		return loginOutcome{}, err
	}

	if resp.StatusCode == http.StatusFound {
		out, err := parseRedirectOutcome(pathCheckSMS, resp)
		if err != nil {
			return loginOutcome{}, err
		}
		c.adoptSession(out)
		return out, nil
	}

	return parseLoginOutcome(pathCheckSMS, resp, raw)
}

// ChangePassword 修改密码（口令过期/初始密码流程）。
//
// 原厂用 SVN3000 UA 单独 POST /modifypw.html；成功应答 ulResult=OK，
// 失败 ulErrorCode= 且附带 minlen=/maxlen=/namediff=/complexity= 策略
// 字段（spec/03 §5）。改密成功后原厂回到登录页用新口令重登，由
// login.go 编排，这里只报结果。
func (c *Client) ChangePassword(ctx context.Context, username, oldPassword, newPassword string) (changePasswordOutcome, error) {
	form := url.Values{}
	form.Set("UserName", username)
	form.Set("OldPassword", EncodePassword(username, oldPassword))
	form.Set("NewPassword", EncodePassword(username, newPassword))
	form.Set("ReNewPassword", EncodePassword(username, newPassword))

	_, raw, err := c.doForm(ctx, pathChangePwd, form, userAgentPwdChange)
	if err != nil {
		return changePasswordOutcome{}, err
	}

	out := parseChangePasswordOutcome(string(raw))
	return out, nil
}

// Logout 结束会话。
//
// GET，带会话三元组 query；应答 302 → /relogin.html（视为成功，
// 网关已回收会话）。会话不存在时报 ErrNoSession 由上层决定语义。
func (c *Client) Logout(ctx context.Context) error {
	sess := c.Session()
	if sess.SessionID == "" && sess.SVNSessionID == "" {
		return ErrNoSession
	}

	q := url.Values{}
	q.Set("VTID", strconv.Itoa(sess.VTID))
	q.Set("UserID", strconv.Itoa(sess.UserID))
	q.Set("SessionID", sess.SessionID)

	_, _, err := c.doGet(ctx, pathLogout+"?"+q.Encode(), userAgentPortal)
	if err != nil {
		// 302 → relogin 是成功路径，exec 已放行；走到这里的都是
		// 传输层失败。会话标记清掉，避免下次误用已死会话。
		c.clearSession()
		return err
	}

	c.clearSession()
	return nil
}

// ---------- 内部 ----------

// loginForm 拼 /login.html 与 /checkrdsverificationcode.html 共用的
// 表单（模板字段集一致，验码端点少 Password、多 VerificationCode 值）。
func loginForm(username, code, mac string) url.Values {
	form := url.Values{}
	form.Set("UserName", username)
	form.Set("MacAddress", mac)
	form.Set("SelectLanguage", "0")
	form.Set("VerificationCode", code)
	form.Set("SVN_Seco_AaA", "1")
	return form
}

func (c *Client) currentMAC() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.mac
}

// hasChallengeSession 报告是否持有 MOREAUTH 阶段的会话材料。
func (c *Client) hasChallengeSession() bool {
	sess := c.Session()
	return sess.UserID != 0 && sess.SessionID != ""
}

// adoptSession 把应答里的会话材料收进客户端（登录成功时）。
func (c *Client) adoptSession(out loginOutcome) {
	if s := out.session(); s.SessionID != "" || s.SVNSessionID != "" {
		c.SetSession(s)
	}
}

func (c *Client) clearSession() {
	c.mu.Lock()
	c.session = Session{}
	c.mu.Unlock()
}
