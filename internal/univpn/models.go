package univpn

// models.go — UniVPN 控制面的报文与会话结构。
//
// 会话模型来自规范证据（.backup/univpn/spec/03 §1）：SVN cookie +
// VTID/UserID/SessionID 三元组。应答形态是 mock 对齐产物，字段名以
// 原厂模板字符串为准（ulResult / ulErrorCode / minlen / maxlen …）。

// Session 是一次登录成功后的会话凭据。
//
// 原厂客户端把这三个值带在后续 URL 上（logout / checkrdsverificationcode
// 的模板里都是 %d），cookie 则由 http.Client 的 jar 自动携带。
type Session struct {
	// SVNSessionID 是 Set-Cookie 下发的 SVN_SessionID。
	SVNSessionID string
	// VTID 是网关分配的隧道/站点标识（int）。
	VTID int
	// UserID 是网关分配的用户数字标识（int）。
	UserID int
	// SessionID 是网关分配的会话数字串（模板里以 %s 出现，按字符串保留）。
	SessionID string
}

// loginOutcome 是 /login.html 与 /checkrdsverificationcode.html 共用的
// 应答形态。字段名全部来自原厂模板字符串（spec/03）。
type loginOutcome struct {
	// Result 是 ulResult 的值：OK / FAILL / MOREAUTH。
	Result string
	// ErrorCode 是 ulErrorCode 的值（语义见 errors.go 的码表）。
	ErrorCode int
	// SVNSessionID 是 Set-Cookie 下发的 SVN_SessionID（如有）。
	SVNSessionID string
	// VTID / UserID / SessionID 在 MOREAUTH 应答体里随发，
	// 成功应答则从 302 的 Location query 里解析。
	VTID      int
	UserID    int
	SessionID string
}

// session 把应答材料归并为会话结构。
func (o loginOutcome) session() Session {
	return Session{
		SVNSessionID: o.SVNSessionID,
		VTID:         o.VTID,
		UserID:       o.UserID,
		SessionID:    o.SessionID,
	}
}

// PasswordPolicy 是 /modifypw.html 失败应答里附带的密码策略字段。
//
// 键名直接取自原厂模板（minlen= / maxlen= / namediff= / complexity=，
// spec/03 §5）。只做展示用，不参与客户端侧校验——以网关判定为准。
type PasswordPolicy struct {
	MinLen      int
	MaxLen      int
	NameDiff    bool
	Complexity  int
	Unsupported []string // 应答里出现但本结构没接的键，排查用
}

// changePasswordOutcome 是 /modifypw.html 的应答。
type changePasswordOutcome struct {
	OK        bool
	ErrorCode int
	Reason    string
	Policy    *PasswordPolicy
}
