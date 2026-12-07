package univpn

// password.go — 登录口令的编码（临时实现）。
//
// ⚠ 开放问题 Q4（.backup/univpn/spec/09）：原厂客户端把 Password= 字段
// 加密后才上送，网关侧解密并校验"解出的用户名与请求一致"
// （[SSL login][Data decrypt failed, Username inconsistent] 日志），
// 但算法与密钥来源尚未从 UniVPNCS.exe 反汇编还原（长度上限 129 字节
// 暗示 RSA 或短分组对称）。
//
// 在真实网关校准之前，本函数是**唯一**的替换点：客户端侧与
// test/mock/univpn 侧各持一半，两边对同一种临时编码达成一致
// （现阶段 = URL 转义后的明文）。届时换成真实算法时只改这一个
// 函数与 mock 的对偶函数，不改调用链。

import "net/url"

// EncodePassword 产生 /login.html 请求体里 Password= 字段的值。
//
// 输入 username 是因为原厂密文里内嵌了用户名（解密侧做一致性校验）；
// 临时实现先忽略它，接口上留着，避免将来改签名时波及调用方。
func EncodePassword(username, password string) string {
	_ = username
	return url.QueryEscape(password)
}

// DecodePassword 是 EncodePassword 的对偶（mock 网关侧使用）。
//
// 返回错误而不是静默回退：解码失败说明客户端与 mock 的临时编码
// 失配，这属于实现 bug，应当在测试里炸出来而不是被吞掉。
func DecodePassword(enc string) (string, error) {
	return url.QueryUnescape(enc)
}

// localMAC 返回本机第一个非环回网卡的 MAC 地址（冒号分隔小写）。
//
// 原厂表单带 MacAddress= 字段（MAC 准入判定用，AUTH_MSGCODE_LOGIN_
// MAC_ERROR），格式未知（[Auth request message V1][mac:%s] 只证明是
// 可打印串）。这里取一个稳定可见的值，真实网关若校验格式再对齐。
// 取不到时返回空串，不阻断登录——原厂也允许非 MAC 准入的网关。
func localMAC() string {
	if mac, err := defaultMACAddr(); err == nil {
		return mac
	}
	return ""
}
