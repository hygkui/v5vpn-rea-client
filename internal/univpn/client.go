package univpn

// client.go — UniVPN 控制面的 HTTP 客户端。
//
// 与 atrust.Client 的分工一致：这里只管"把表单发出去、把应答收回来、
// 把会话 cookie 维持住"，流程编排在 login.go。
//
// ⚠ 会话机制：UniVPN 的会话靠 Set-Cookie 下发的 SVN_SessionID
// （标记 `; secure`），后续 logout / 验码请求同时带 cookie 与
// VTID/UserID/SessionID 三元组。因此 cookie jar 是必需品，且不能
// 自动跟随重定向——登录成功是 302，应答体里没有会话材料，材料全
// 在 Location 的 query 里，必须自己解析。

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// apiTimeout 限制单个控制面请求。
	apiTimeout = 30 * time.Second

	// userAgentPortal 与原厂 CAUTH 模板一致（login/sms/logout 用）。
	userAgentPortal = "Mozilla/4.0 (compatible; MSIE 6.0; NT 5.1; SV1; .NET CLR 2.0.50727)"

	// userAgentPwdChange 是 /modifypw.html 专用的 UA（原厂模板原文）。
	userAgentPwdChange = "SVN3000"

	// cookieSVNSession 是会话 cookie 名。
	cookieSVNSession = "SVN_SessionID"
)

// Client 是 UniVPN 控制面客户端。
//
// 一个 Client 绑定一个网关地址与一份会话。并发安全（内部有锁），
// 但同一时刻只应有一个登录流程在跑。
type Client struct {
	baseURL string // 形如 https://host:port，不含尾部斜杠
	http    *http.Client

	mu      sync.RWMutex
	session Session
	mac     string

	logf func(format string, args ...any)
}

// Options 是 NewClient 的可选参数。
type Options struct {
	// InsecureSkipVerify 跳过 TLS 证书校验。默认 false。
	// 联软网关普遍自签证书，原厂客户端有"不可信服务器证书"告警
	// 后用户选择继续的分支（spec/03 §7），产品层默认跳过校验。
	InsecureSkipVerify bool
	// Timeout 覆盖默认的单请求超时。
	Timeout time.Duration
	// Logf 用于记录协议层事件；nil 表示不记录。
	Logf func(format string, args ...any)
}

// NewClient 创建绑定到 rawURL 的客户端。rawURL 可带或不带 scheme，
// 不带时按 https 处理（UniVPN 门户在 TLS 上）。
func NewClient(rawURL string, opt Options) (*Client, error) {
	base, err := normalizeBaseURL(rawURL)
	if err != nil {
		return nil, err
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("univpn: 创建 cookie jar 失败: %w", err)
	}

	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = apiTimeout
	}

	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: opt.InsecureSkipVerify},
		MaxIdleConnsPerHost: 4,
		ForceAttemptHTTP2:   false,
	}

	logf := opt.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	return &Client{
		baseURL: base,
		http: &http.Client{
			Timeout:   timeout,
			Jar:       jar,
			Transport: transport,
			// 不自动跟随重定向：登录成功是 302，会话三元组在 Location
			// 的 query 里，静默跟随会把材料丢进一个我们不认识的页面。
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		mac:  localMAC(),
		logf: logf,
	}, nil
}

// BaseURL 返回规范化后的网关地址（无尾斜杠）。
func (c *Client) BaseURL() string { return c.baseURL }

// Session 返回当前会话（未登录时为零值）。
func (c *Client) Session() Session {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.session
}

// SetSession 手动注入会话（从持久化状态恢复、以及测试预置场景）。
//
// cookie 不会随 SetSession 写入 jar：jar 只认 Set-Cookie。恢复会话时
// 后续请求是否能被网关认回，取决于网关是否只按 cookie 判定；本协议
// 的后续请求同时带 URL 三元组，因此恢复路径在当前阶段够用。
func (c *Client) SetSession(s Session) {
	c.mu.Lock()
	c.session = s
	c.mu.Unlock()
}

// SetMAC 覆盖表单里的 MacAddress 字段（测试与特殊部署用）。
func (c *Client) SetMAC(mac string) {
	c.mu.Lock()
	c.mac = mac
	c.mu.Unlock()
}

// Close 释放空闲连接。
func (c *Client) Close() {
	if t, ok := c.http.Transport.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
}

// ---------- 请求原语 ----------

// doForm 发一个表单 POST 并读全应答（含 302：不视为错误）。
func (c *Client) doForm(ctx context.Context, path string, form url.Values, userAgent string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path,
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, fmt.Errorf("univpn: 构造请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Connection", "Keep-Alive")
	return c.exec(req)
}

// doGet 发一个 GET 并读全应答（含 302：不视为错误）。
func (c *Client) doGet(ctx context.Context, path string, userAgent string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("univpn: 构造请求失败: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Connection", "Keep-Alive")
	return c.exec(req)
}

// exec 执行请求并读全应答体。非 2xx/3xx 一律视为传输层错误。
func (c *Client) exec(req *http.Request) (*http.Response, []byte, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("univpn: 请求 %s 失败: %w", req.URL.Path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("univpn: 读取 %s 响应失败: %w", req.URL.Path, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return nil, nil, fmt.Errorf("univpn: %s 返回 HTTP %d: %s",
			req.URL.Path, resp.StatusCode, truncate(string(raw), 200))
	}
	return resp, raw, nil
}

// sessionCookie 从应答的 Set-Cookie 里取 SVN_SessionID。
func sessionCookie(resp *http.Response) string {
	for _, ck := range resp.Cookies() {
		if ck.Name == cookieSVNSession {
			return ck.Value
		}
	}
	return ""
}

// ---------- 小工具 ----------

func normalizeBaseURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("univpn: 网关地址为空")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("univpn: 网关地址无效: %w", err)
	}
	if u.Host == "" {
		return "", errors.New("univpn: 网关地址缺少主机部分")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("univpn: 不支持的协议 %q", u.Scheme)
	}
	return u.Scheme + "://" + u.Host, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
