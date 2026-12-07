package main

// main.go — mock UniVPN 网关（联软 SSL VPN 门户）。
//
// 用途：作为 internal/univpn 与将来真实客户端行为校准的**裁判**
// （test/README.md 三条约定）。覆盖规范 .backup/univpn/spec/03 定义的
// HTTP 认证腿：login.html / checkrdsverificationcode.html /
// modifypw.html / logout.html。
//
// ⚠ 契约状态：应答形态（ulResult/ulErrorCode 键值对嵌在 HTML 里、
// 成功走 302 + Set-Cookie SVN_SessionID + Location 三元组）是本 mock
// 与客户端共同约定的，真实网关校准前**不代表联软原厂行为**——
// 见 internal/univpn/doc.go 的契约状态警告。
//
// 账号口令约定（magic 口令，全部不校验真实凭据）：
//
//	口令 "expired" → ulErrorCode=10（口令过期，走改密流程）
//	口令 "sms"     → ulResult=MOREAUTH（短信挑战）
//	口令 "locked"  → ulErrorCode=2（账号锁定）
//	口令 "overtop" → ulErrorCode=3（连接数上限）
//	其它任意口令   → 登录成功（302）
//
// 改密成功后新口令写入 passwords.json（跨重启），此后该用户用新口令
// 登录成功、旧 magic 口令退回原语义。
//
// 安全边界：只监听 127.0.0.1；自签证书；不含任何真实凭据。

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func nowStr() string { return time.Now().Format("2006-01-02 15:04:05.000") }

// cookieSVNSession 是会话 cookie 名（与客户端常量对齐：原厂模板字符串）。
const cookieSVNSession = "SVN_SessionID"

// Server 持有 mock 网关的全部可变状态。
type Server struct {
	mu       sync.Mutex
	sessions map[string]*session // key = SVN_SessionID
	// passwords 是改密流程写下的用户口令覆盖（username → 新口令明文），
	// 临时编码本身就是转义明文，mock 侧持有明文即可。
	passwords map[string]string

	smsCode string

	dataDir string

	logMu   sync.Mutex
	logF    *os.File
	verbose bool
}

// session 是一次登录尝试/成功后的会话记录。
//
// state 三种值：
//
//	challenge — MOREAUTH 已下发，等待验码（三元组 + cookie 都有效）
//	online    — 登录成功（302 已发出）
//	expired   — 口令过期（cookie 有效，供 modifypw 使用）
type session struct {
	State     string
	Username  string
	VTID      int
	UserID    int
	SessionID string
	Created   time.Time
}

// ---------- 持久化 ----------

const sessionsFile = "sessions.json"

type sessionRecord struct {
	Cookie    string `json:"cookie"`
	State     string `json:"state"`
	Username  string `json:"username"`
	VTID      int    `json:"vtid"`
	UserID    int    `json:"userid"`
	SessionID string `json:"sessionid"`
	Created   int64  `json:"created"`
}

// persistSessions 把会话落到磁盘，让 mock 重启后旧 cookie 仍然有效
// （与 atrust mock 同款理由：重启清空会话会造成假失败，掩盖真正在
// 验证的东西）。
func (s *Server) persistSessions() {
	s.mu.Lock()
	recs := make([]sessionRecord, 0, len(s.sessions))
	for cookie, v := range s.sessions {
		recs = append(recs, sessionRecord{
			Cookie: cookie, State: v.State, Username: v.Username,
			VTID: v.VTID, UserID: v.UserID, SessionID: v.SessionID,
			Created: v.Created.Unix(),
		})
	}
	s.mu.Unlock()

	b, err := json.Marshal(recs)
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(s.dataDir, sessionsFile), b, 0o600)
}

func (s *Server) loadSessions() int {
	b, err := os.ReadFile(filepath.Join(s.dataDir, sessionsFile))
	if err != nil {
		return 0
	}
	var recs []sessionRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		s.logf("⚠ 会话文件解析失败，忽略: %v", err)
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range recs {
		if time.Since(time.Unix(r.Created, 0)) > 24*time.Hour {
			continue
		}
		s.sessions[r.Cookie] = &session{
			State: r.State, Username: r.Username, VTID: r.VTID,
			UserID: r.UserID, SessionID: r.SessionID,
			Created: time.Unix(r.Created, 0),
		}
	}
	return len(s.sessions)
}

const passwordsFile = "passwords.json"

func (s *Server) persistPasswords() {
	s.mu.Lock()
	b, err := json.Marshal(s.passwords)
	s.mu.Unlock()
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(s.dataDir, passwordsFile), b, 0o600)
}

func (s *Server) loadPasswords() {
	b, err := os.ReadFile(filepath.Join(s.dataDir, passwordsFile))
	if err != nil {
		return
	}
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		s.logf("⚠ 口令文件解析失败，忽略: %v", err)
		return
	}
	s.mu.Lock()
	s.passwords = m
	s.mu.Unlock()
}

// ---------- 会话操作 ----------

var userSeq int

// newSession 建立一条新会话并返回其 cookie。
func (s *Server) newSession(state, username string) (cookie string, sess *session) {
	userSeq++
	cookie = newHex(16)
	sess = &session{
		State:     state,
		Username:  username,
		VTID:      1,
		UserID:    100 + userSeq,
		SessionID: fmt.Sprintf("%08d", 90000000+userSeq),
		Created:   time.Now(),
	}
	s.mu.Lock()
	s.sessions[cookie] = sess
	s.mu.Unlock()
	s.persistSessions()
	return cookie, sess
}

// lookupSession 按请求携带的会话凭据精确查找（cookie；本协议的
// 后续请求同时带 URL 三元组，但 cookie 是唯一的凭据承载）。
func (s *Server) lookupSession(r *http.Request) (*session, bool) {
	var tok string
	if c, err := r.Cookie(cookieSVNSession); err == nil {
		tok = c.Value
	}
	if tok == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[tok]
	return sess, ok
}

// dropSession 删除会话（登出）。
func (s *Server) dropSession(r *http.Request) {
	if c, err := r.Cookie(cookieSVNSession); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
		s.persistSessions()
	}
}

// ---------- 日志 ----------

func (s *Server) logf(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s", nowStr(), fmt.Sprintf(format, args...))
	s.logMu.Lock()
	defer s.logMu.Unlock()
	fmt.Println(line)
	if s.logF != nil {
		fmt.Fprintln(s.logF, line)
	}
}

// record 把一次请求的完整细节落到 requests.log——本 mock 的核心产出。
func (s *Server) record(r *http.Request, body []byte) {
	if !s.verbose {
		return
	}
	hdrs := make([]string, 0, len(r.Header))
	for k, v := range r.Header {
		hdrs = append(hdrs, fmt.Sprintf("%s: %s", k, strings.Join(v, ", ")))
	}
	sort.Strings(hdrs)

	var sb strings.Builder
	fmt.Fprintf(&sb, "\n╔══ %s %s %s\n", nowStr(), r.Method, r.URL.RequestURI())
	fmt.Fprintf(&sb, "║ from  %s  host %s  tls=%v\n", r.RemoteAddr, r.Host, r.TLS != nil)
	for _, h := range hdrs {
		fmt.Fprintf(&sb, "║ %s\n", h)
	}
	if len(body) > 0 {
		fmt.Fprintf(&sb, "║ body (%d B)  %s\n", len(body), redactForm(string(body)))
	}
	sb.WriteString("╚══\n")
	s.logMu.Lock()
	defer s.logMu.Unlock()
	fmt.Print(sb.String())
	if s.logF != nil {
		fmt.Fprint(s.logF, sb.String())
	}
}

// redactForm 把表单里的口令类字段的值折叠，避免日志泄露口令
// （临时编码是转义明文，等于明文）。
func redactForm(b string) string {
	for _, key := range []string{"Password", "OldPassword", "NewPassword", "ReNewPassword", "VerificationCode"} {
		b = redactFormKey(b, key)
	}
	return b
}

func redactFormKey(b, key string) string {
	for {
		idx := strings.Index(b, key+"=")
		if idx < 0 {
			return b
		}
		if idx > 0 && isWordByte(b[idx-1]) {
			b = b[idx+1:]
			continue
		}
		end := idx + len(key) + 1
		for end < len(b) && b[end] != '&' && b[end] != '\n' && b[end] != '\r' {
			end++
		}
		return b[:idx+len(key)+1] + "<redacted>" + b[end:]
	}
}

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

// parseForm 解析表单体；Content-Type 不严格校验（原厂客户端发的是
// 标准 x-www-form-urlencoded，宽容一点能让手工 curl 排查更省事）。
func parseForm(body []byte) url.Values {
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return url.Values{}
	}
	return form
}

// ---------- 应答助手 ----------

// setSessionCookie 下发 SVN_SessionID（secure，与原厂标记一致）。
func setSessionCookie(w http.ResponseWriter, cookie string) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieSVNSession,
		Value:    cookie,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
	})
}

// replyResult 输出带 ulResult/ulErrorCode 键值对的 HTML 页。
//
// 页面外壳随意（客户端只做键值扫描），字段名对齐原厂模板。
func replyResult(w http.ResponseWriter, pairs ...string) {
	var sb strings.Builder
	sb.WriteString("<!DOCTYPE html><html><head><title>UniVPN mock</title></head><body>\n")
	sb.WriteString("<script type=\"text/javascript\">\n")
	for i := 0; i+1 < len(pairs); i += 2 {
		fmt.Fprintf(&sb, "var %s = \"%s\";\n", pairs[i], html.EscapeString(pairs[i+1]))
	}
	sb.WriteString("</script>\n</body></html>\n")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, sb.String())
}

// replyLoginSuccess 输出登录成功应答：302 + cookie + Location 三元组。
func replyLoginSuccess(w http.ResponseWriter, sess *session) {
	loc := fmt.Sprintf("/vpnclient/index.html?VTID=%d&UserID=%d&SessionID=%s",
		sess.VTID, sess.UserID, sess.SessionID)
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

// decodeFormValue 取表单值并做与客户端对偶的临时解码（url 转义明文）。
// 解码失败按原文处理并记日志——契约失配应当在测试里显形而不是 500。
func (s *Server) decodeFormValue(form url.Values, key string) string {
	v := form.Get(key)
	if v == "" {
		return ""
	}
	dec, err := url.QueryUnescape(v)
	if err != nil {
		s.logf("⚠ 表单字段 %s 临时解码失败（契约失配?）: %v", key, err)
		return v
	}
	return dec
}

// ---------- 路由 ----------

// route 是全局唯一请求入口——未实现的路径也会被记录（含价值信息）。
func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	s.record(r, body)

	path := r.URL.Path
	switch {
	case path == "/login.html" && r.Method == http.MethodGet:
		s.handleLoginPage(w, r)
	case path == "/login.html" && r.Method == http.MethodPost:
		s.handleLogin(w, r, body)
	case path == "/checkrdsverificationcode.html" && r.Method == http.MethodPost:
		s.handleCheckSMS(w, r, body)
	case path == "/modifypw.html" && r.Method == http.MethodPost:
		s.handleModifyPassword(w, r, body)
	case path == "/logout.html" && r.Method == http.MethodGet:
		s.handleLogout(w, r)
	case path == "/relogin.html":
		s.handleRelogin(w, r)
	case path == "/vpnclient/index.html":
		s.handlePortalIndex(w, r)
	default:
		s.logf("⚠ 未实现的路径: %s %s —— 已记录，可据此补实现", r.Method, path)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<html><body>not implemented in mock: "+html.EscapeString(path)+"</body></html>\n")
	}
}

// handleLoginPage 输出登录页（探测目标：含 SVN_Seco_AaA 隐藏标记）。
func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	var sb strings.Builder
	sb.WriteString("<!DOCTYPE html><html><head><title>UniVPN Login</title></head><body>\n")
	sb.WriteString("<form id=\"loginform\" action=\"/login.html\" method=\"post\">\n")
	sb.WriteString("<input type=\"text\" name=\"UserName\" />\n")
	sb.WriteString("<input type=\"password\" name=\"Password\" />\n")
	sb.WriteString("<input type=\"hidden\" name=\"MacAddress\" />\n")
	sb.WriteString("<input type=\"hidden\" name=\"SelectLanguage\" value=\"0\" />\n")
	sb.WriteString("<input type=\"text\" name=\"VerificationCode\" />\n")
	sb.WriteString("<input type=\"hidden\" name=\"SVN_Seco_AaA\" value=\"1\" />\n")
	sb.WriteString("<input type=\"submit\" value=\"Login\" />\n")
	sb.WriteString("</form>\n</body></html>\n")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, sb.String())
}

// handleLogin 处理 POST /login.html。
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, body []byte) {
	form := parseForm(body)
	username := s.decodeFormValue(form, "UserName")
	password := s.decodeFormValue(form, "Password")

	if username == "" {
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "1")
		return
	}

	// 改密覆盖优先：该用户改过密码则以新口令为准，旧 magic 口令退回原语义。
	s.mu.Lock()
	override, hasOverride := s.passwords[username]
	s.mu.Unlock()
	if hasOverride {
		if password != override {
			replyResult(w, "ulResult", "FAILL", "ulErrorCode", "1")
			return
		}
	} else {
		switch password {
		case "locked":
			replyResult(w, "ulResult", "FAILL", "ulErrorCode", "2")
			return
		case "overtop":
			replyResult(w, "ulResult", "FAILL", "ulErrorCode", "3")
			return
		case "expired":
			// 口令过期：下发 cookie（供 modifypw 用），ulErrorCode=10。
			cookie, _ := s.newSession("expired", username)
			setSessionCookie(w, cookie)
			replyResult(w, "ulResult", "FAILL", "ulErrorCode", "10")
			return
		case "sms":
			// 短信挑战：MOREAUTH + 三元组 + cookie。
			cookie, sess := s.newSession("challenge", username)
			setSessionCookie(w, cookie)
			replyResult(w,
				"ulResult", "MOREAUTH",
				"VTID", strconv.Itoa(sess.VTID),
				"UserID", strconv.Itoa(sess.UserID),
				"SessionID", sess.SessionID)
			s.logf("login: 用户 %s 进入短信挑战（期望验码 %s）", username, s.smsCode)
			return
		}
	}

	cookie, sess := s.newSession("online", username)
	setSessionCookie(w, cookie)
	replyLoginSuccess(w, sess)
	s.logf("login: 用户 %s 登录成功（cookie %s…）", username, cookie[:8])
}

// handleCheckSMS 处理 POST /checkrdsverificationcode.html。
func (s *Server) handleCheckSMS(w http.ResponseWriter, r *http.Request, body []byte) {
	form := parseForm(body)
	username := s.decodeFormValue(form, "UserName")
	code := s.decodeFormValue(form, "VerificationCode")

	sess, ok := s.lookupSession(r)
	if !ok || sess.State != "challenge" {
		// 没有挑战会话：按原厂语义应回到登录页；这里给一个明确
		// 的失败码，方便客户端侧定位"挑战材料丢失"类 bug。
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "1")
		return
	}
	if username != "" && sess.Username != username {
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "1")
		return
	}

	if code != s.smsCode {
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "101")
		return
	}

	// 验码通过：升级为 online 并按成功路径应答（302 + 新 cookie。
	// 简化：沿用挑战会话的三元组，重发一条 online cookie 替换旧值——
	// 客户端只看 Location 与最新 Set-Cookie，与原厂"验码即登录"一致）。
	sess.State = "online"
	s.persistSessions()
	replyLoginSuccess(w, sess)
	s.logf("sms: 用户 %s 验码通过，登录成功", sess.Username)
}

// handleModifyPassword 处理 POST /modifypw.html（UA 应为 SVN3000）。
func (s *Server) handleModifyPassword(w http.ResponseWriter, r *http.Request, body []byte) {
	form := parseForm(body)
	username := s.decodeFormValue(form, "UserName")
	oldPwd := s.decodeFormValue(form, "OldPassword")
	newPwd := s.decodeFormValue(form, "NewPassword")
	reNew := s.decodeFormValue(form, "ReNewPassword")

	// 旧口令校验：改密覆盖存在则必须匹配覆盖值，否则必须是 "expired"
	// （过期流程的入口口令）。
	s.mu.Lock()
	override, hasOverride := s.passwords[username]
	s.mu.Unlock()
	wantOld := "expired"
	if hasOverride {
		wantOld = override
	}
	if oldPwd != wantOld {
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "1")
		return
	}

	// 策略校验（键名对齐原厂模板）：minlen=6 maxlen=20 namediff=1 complexity=1。
	const policyPairs = "minlen=6;maxlen=20;namediff=1;complexity=1;"
	if newPwd != reNew {
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "3")
		return
	}
	if len([]rune(newPwd)) < 6 || len([]rune(newPwd)) > 20 {
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "2", "policy", policyPairs)
		return
	}
	if newPwd == username {
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "2", "policy", policyPairs)
		return
	}
	if !hasLetterAndDigit(newPwd) {
		replyResult(w, "ulResult", "FAILL", "ulErrorCode", "2", "policy", policyPairs)
		return
	}

	s.mu.Lock()
	s.passwords[username] = newPwd
	s.mu.Unlock()
	s.persistPasswords()

	// 改密成功：使该用户的既有会话失效（原厂语义：改密后须重新登录）。
	s.dropSession(r)
	replyResult(w, "ulResult", "OK")
	s.logf("modifypw: 用户 %s 改密成功", username)
}

func hasLetterAndDigit(s string) bool {
	var hasL, hasD bool
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			hasL = true
		case c >= '0' && c <= '9':
			hasD = true
		}
	}
	return hasL && hasD
}

// handleLogout 处理 GET /logout.html：302 → /relogin.html。
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.lookupSession(r)
	if ok {
		s.logf("logout: 用户 %s 登出", sess.Username)
	}
	s.dropSession(r)
	random := newHex(8)
	userID := r.URL.Query().Get("UserID")
	w.Header().Set("Location", "/relogin.html?UserID="+url.QueryEscape(userID)+"&RandomID="+random)
	w.WriteHeader(http.StatusFound)
}

func (s *Server) handleRelogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "<!DOCTYPE html><html><body>relogin</body></html>\n")
}

func (s *Server) handlePortalIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "<!DOCTYPE html><html><body>vpnclient index</body></html>\n")
}

// ---------- main ----------

func main() {
	var (
		addr    = flag.String("addr", "127.0.0.1:443", "监听地址（默认 443，与真实网关一致；改端口需在客户端填 https://127.0.0.1:<port>）")
		dataDir = flag.String("dir", ".", "证书与状态存放目录")
		smsCode = flag.String("smscode", "123456", "短信挑战的期望验证码")
		verbose = flag.Bool("v", true, "打印完整请求（含 header/body，口令已折叠）")
	)
	flag.Parse()

	abs, err := filepath.Abs(*dataDir)
	if err != nil {
		log.Fatalf("解析目录失败: %v", err)
	}

	certPath, keyPath, created, err := loadOrCreateTLSCert(abs)
	if err != nil {
		log.Fatalf("TLS 证书: %v", err)
	}

	logPath := filepath.Join(abs, "requests.log")
	logF, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Fatalf("打开日志: %v", err)
	}
	defer logF.Close()

	s := &Server{
		sessions:  map[string]*session{},
		passwords: map[string]string{},
		smsCode:   *smsCode,
		dataDir:   abs,
		logF:      logF,
		verbose:   *verbose,
	}
	if n := s.loadSessions(); n > 0 {
		s.logf("已恢复 %d 个会话（重启后客户端无需重新登录）", n)
	}
	s.loadPasswords()

	if created {
		s.logf("已生成自签 TLS 证书: %s", certPath)
	}
	s.logf("请求日志: %s", logPath)
	s.logf("magic 口令: expired=改密流程  sms=短信挑战（期望码 %s）  locked/overtop=锁定与上限", s.smsCode)
	s.logf("")
	s.logf("★ 在客户端里把网关地址改成: https://%s", *addr)
	s.logf("")

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Fatalf("加载 TLS 证书失败: %v", err)
	}

	srv := &http.Server{
		Addr:    *addr,
		Handler: http.HandlerFunc(s.route),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS10,
		},
		ReadHeaderTimeout: 15 * time.Second,
	}

	s.logf("listening on https://%s …", *addr)
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		log.Fatalf("服务退出: %v", err)
	}
}
