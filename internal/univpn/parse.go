package univpn

// parse.go — 门户应答的键值扫描。
//
// 原厂应答是完整 HTML 页面，语义字段以 `ulResult=OK` 这类裸键值对
// 形式嵌在里面（无稳定 DOM 结构，也没约定引号风格）。因此用受限的
// 子串扫描而不是 HTML 解析：每个键只取第一次出现，值截至下一个
// 定界符（引号 / 分号 / 换行 / 标签），不会执行页面里的任何内容。
//
// 这套扫描同时约束了 mock：mock 应答里只要这些键存在、值格式一致
// 就能被解析——页面外壳随便。

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// valueDelimiters 是键值对的值终止字符集。
const valueDelimiters = "\"';<>\r\n&"

// scanValue 找 `key=` 第一次出现并取到下一个定界符为止的值。
// 值是 URL 转义形态的（Location query 与表单回显都用这种），先按
// 原样返回，调用方按需 QueryUnescape。
func scanValue(body, key string) string {
	idx := indexOfKey(body, key)
	if idx < 0 {
		return ""
	}
	rest := body[idx+len(key)+1:]
	end := strings.IndexAny(rest, valueDelimiters)
	if end < 0 {
		end = len(rest)
	}
	return rest[:end]
}

// scanInt 是 scanValue 的整型版；值缺失或非数字时 ok=false。
func scanInt(body, key string) (int, bool) {
	v := scanValue(body, key)
	if v == "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, false
	}
	return n, true
}

// indexOfKey 找 `key=` 的位置，要求前一个字符不是字母数字
// （避免 SessionID= 命中 SessionID 前缀之外的伪键，或 UserID 命中
// MyUserID 之类）。
func indexOfKey(body, key string) int {
	for from := 0; ; {
		idx := strings.Index(body[from:], key+"=")
		if idx < 0 {
			return -1
		}
		idx += from
		if idx == 0 || !isWordByte(body[idx-1]) {
			return idx
		}
		from = idx + len(key)
	}
}

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

// parseLoginOutcome 解析 200 应答体里的 ulResult/ulErrorCode/三元组。
func parseLoginOutcome(path string, resp *http.Response, raw []byte) (loginOutcome, error) {
	body := string(raw)
	var out loginOutcome

	out.Result = scanValue(body, "ulResult")
	if out.Result == "" {
		return out, fmt.Errorf("%w: %s 应答缺少 ulResult", ErrNotUniVPNGateway, path)
	}
	if v, ok := scanInt(body, "ulErrorCode"); ok {
		out.ErrorCode = v
	}
	out.VTID, _ = scanInt(body, "VTID")
	out.UserID, _ = scanInt(body, "UserID")
	out.SessionID = scanValue(body, "SessionID")
	if ck := sessionCookie(resp); ck != "" {
		out.SVNSessionID = ck
	}
	return out, nil
}

// parseRedirectOutcome 解析登录成功 302 的 Location：
// /vpnclient/index.html?VTID=..&UserID=..&SessionID=..。
func parseRedirectOutcome(path string, resp *http.Response) (loginOutcome, error) {
	loc := resp.Header.Get("Location")
	if loc == "" {
		return loginOutcome{}, fmt.Errorf("%w: %s 302 缺少 Location", ErrNotUniVPNGateway, path)
	}

	u, err := url.Parse(loc)
	if err != nil {
		return loginOutcome{}, fmt.Errorf("%w: %s 302 Location 无法解析: %v", ErrNotUniVPNGateway, path, err)
	}
	q := u.Query()

	var out loginOutcome
	out.Result = "OK"
	out.SVNSessionID = sessionCookie(resp)
	out.VTID = atoiDefault(q.Get("VTID"))
	out.UserID = atoiDefault(q.Get("UserID"))
	out.SessionID = q.Get("SessionID")

	if out.UserID == 0 || out.SessionID == "" {
		return loginOutcome{}, fmt.Errorf("%w: %s 302 Location 缺少会话三元组", ErrNotUniVPNGateway, path)
	}
	return out, nil
}

// parseChangePasswordOutcome 解析 /modifypw.html 应答：
// ulResult=OK 成功；否则 ulErrorCode= + 可选策略字段。
func parseChangePasswordOutcome(body string) changePasswordOutcome {
	var out changePasswordOutcome
	if scanValue(body, "ulResult") == "OK" {
		out.OK = true
		return out
	}

	if v, ok := scanInt(body, "ulErrorCode"); ok {
		out.ErrorCode = v
	}
	out.Reason = scanValue(body, "ulErrorReason")

	if v, ok := scanInt(body, "minlen"); ok {
		out.Policy = &PasswordPolicy{}
		out.Policy.MinLen = v
		if mv, ok := scanInt(body, "maxlen"); ok {
			out.Policy.MaxLen = mv
		}
		out.Policy.NameDiff = scanValue(body, "namediff") == "1"
		out.Policy.Complexity = atoiDefault(scanValue(body, "complexity"))
	}
	return out
}

func atoiDefault(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
