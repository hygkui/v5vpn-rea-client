package service

// univpn_service.go — UniVPN（联软）后端服务。
//
// 与 atrust_service.go 同款边界（§14.5.2 边界二、边界三的推广）：
//
//   - 独立类型、独立注册（mygo.BindAs("UniVPNService", …)），与
//     VPNService / ATrustService 互不复用方法签名。
//   - 配置读写与日志通过 UniVPNHost 接口借用，不直接持有
//     *config.AppConfig —— 配置由 VPNService 的锁保护。
//   - 连接状态是本结构体自己的字段，UniVPN 侧的失败不影响其它后端。
//
// ⚠ 数据面未实现：本服务完成的是控制面登录（HTTP 认证腿），
// L3 隧道（NEM over SSL、TAP、DHCP VIP、路由下发）不在范围内
// （.backup/univpn/spec/04）。登录日志里会写明，免得用户以为内网已通。
//
// 交互式挑战的挂起状态（短信验码、口令过期改密）保存在本结构体里：
// Login 触发挑战后返回非错误的结果（status=SMSPending /
// PasswordExpired），UI 据此切换视图并调 LoginWithSMSCode /
// ChangePassword 续接。挂起态跨登录重试要被替换而不是叠加。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hygkui/v5vpn-rea-client/internal/config"
	"github.com/hygkui/v5vpn-rea-client/internal/univpn"
)

// univpnLoginTimeout 限制整条认证链（login → 可选验码/改密 → 重登）。
const univpnLoginTimeout = 30 * time.Second

// UniVPNHost 是 UniVPNService 向宿主（VPNService）借用的能力。
//
// 方法集与 ATrustHost 一致（VPNService 同时满足两者），但**故意
// 独立声明**：两个后端各自的可见边界，不因为方法集相同就共享类型。
type UniVPNHost interface {
	GetConfig() *config.AppConfig
	SaveGateway(gw config.GatewayProfile) error
	SetLastUseGateway(name string) error
	GetLogs() []string
	Log(level string, format string, args ...any)
	UserDataDir() string
}

// UniVPNService 是 UniVPN 后端的会话与状态容器。
type UniVPNService struct {
	host UniVPNHost

	// client 是当前控制面客户端；未连接且无挂起挑战时为 nil。
	Client *univpn.Client

	Status       string // "Disconnected" / "Connecting" / "Connected" / "Error"
	StatusDetail string

	username string

	// pendingAction 是挂起的交互式挑战：
	//   "sms"      — 等待短信验码（client 持有挑战会话）
	//   "password" — 等待改密（client 持有过期会话 cookie）
	//   ""         — 无挂起
	pendingAction string

	// OnStatusChange 在状态变化时被异步调用，用于刷新托盘与窗口。
	OnStatusChange func(string)

	mu sync.Mutex
}

// NewUniVPNService 创建 UniVPN 后端服务。
func NewUniVPNService(host UniVPNHost) *UniVPNService {
	return &UniVPNService{
		host:         host,
		Status:       "Disconnected",
		StatusDetail: "Ready",
	}
}

// ---------- 状态 ----------

func (s *UniVPNService) setStatus(status, detail string) {
	s.mu.Lock()
	s.Status = status
	s.StatusDetail = detail
	fn := s.OnStatusChange
	s.mu.Unlock()
	if fn != nil {
		go fn(status)
	}
}

// IsActive 报告当前是否有 UniVPN 会话（连接中、已连接或挂起挑战）。
//
// 退出钩子用它决定要不要调本后端的 Logout：挂起挑战时网关侧同样
// 有会话记录（挑战会话/过期会话），退出时应当一并清理。
func (s *UniVPNService) IsActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Status == "Connecting" || s.Status == "Connected" ||
		(s.pendingAction != "" && s.Client != nil)
}

// GetStatus 返回与 VPNService.GetStatus 同形的状态快照。
func (s *UniVPNService) GetStatus() map[string]any {
	s.mu.Lock()
	status := s.Status
	detail := s.StatusDetail
	username := s.username
	pending := s.pendingAction
	s.mu.Unlock()

	return map[string]any{
		"status":         status,
		"statusDetail":   detail,
		"username":       username,
		"pendingAction":  pending,
		"lastUseGateway": s.lastUseGateway(),
		"logCount":       len(s.host.GetLogs()),
		"protocol":       config.ProtocolUniVPN,
	}
}

func (s *UniVPNService) lastUseGateway() string {
	if cfg := s.host.GetConfig(); cfg != nil {
		return cfg.LastUseGateway
	}
	return ""
}

// ---------- 登录 ----------

// Login 执行 UniVPN 口令登录。
//
// 返回 map 的 status 三种非错误形态：
//
//	"Connected"      — 登录成功（sessionId / username 附带）
//	"SMSPending"     — 网关要求短信验码，调 LoginWithSMSCode(code) 续接
//	"PasswordExpired"— 口令过期，调 ChangePassword(old, new) 续接
//
// 网关拒绝（口令错/锁定/上限）与传输错误走 error 返回。
func (s *UniVPNService) Login(gwIdentifier, username, password string, remember, auto bool) (map[string]any, error) {
	cfg := s.host.GetConfig()
	if cfg == nil {
		return nil, fmt.Errorf("配置尚未加载")
	}
	gw := cfg.FindGateway(gwIdentifier)
	if gw == nil {
		return nil, fmt.Errorf("gateway %q not found", gwIdentifier)
	}

	// 后端分流在这层再校验一次（理由同 ATrustService.Login）：
	// UI 按 gateway.protocol 选 endpoint，判断失误时这里给出能读懂的原因。
	if !gw.IsUniVPN() {
		err := fmt.Errorf("网关 %q 的协议是 %s，不能由 UniVPN 后端登录",
			gw.Name, gw.EffectiveProtocol())
		s.setStatus("Error", err.Error())
		return nil, err
	}

	address := univpnGatewayURL(*gw)
	if address == "" {
		err := fmt.Errorf("网关 %q 缺少地址", gw.Name)
		s.setStatus("Error", err.Error())
		return nil, err
	}

	// 「上次使用的网关」与 V5VPN / aTrust 共写同一字段：不写的话
	// UniVPN 用户重启后会落回错误协议的界面。
	if err := s.host.SetLastUseGateway(gw.Name); err != nil {
		s.host.Log("WARN", "univpn: 记录最近使用网关失败: %v", err)
	}

	soc := *gw
	if remember {
		s.saveAccount(soc, username, password, remember, auto)
	}

	// 拆掉旧会话（含挂起挑战）：网关侧会留下孤儿在线记录。
	s.mu.Lock()
	stale := s.Client
	s.Client = nil
	s.username = username
	s.pendingAction = ""
	s.Status = "Connecting"
	s.StatusDetail = fmt.Sprintf("正在连接 %s (%s)...", gw.Name, address)
	fn := s.OnStatusChange
	s.mu.Unlock()
	if stale != nil {
		stale.Close()
	}
	if fn != nil {
		go fn("Connecting")
	}

	s.host.Log("INFO", "univpn: 正在登录 %s (%s)，用户 %s", gw.Name, address, username)

	client, err := univpn.NewClient(address, univpn.Options{
		// 联软网关普遍自签证书，与 V5VPN / aTrust 侧处理一致。
		InsecureSkipVerify: true,
		Logf: func(format string, args ...any) {
			s.host.Log("INFO", "univpn: "+format, args...)
		},
	})
	if err != nil {
		s.setStatus("Error", fmt.Sprintf("网关地址无效: %v", err))
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), univpnLoginTimeout)
	defer cancel()

	result, err := client.Login(ctx, username, password)
	if err != nil {
		client.Close()
		var challenge *univpn.SMSChallengeError
		switch {
		case errors.As(err, &challenge):
			return s.enterSMSPending(client, username), nil
		case errors.Is(err, univpn.ErrPasswordExpired):
			return s.enterPasswordExpired(client, username), nil
		}
		msg := univpnLoginError(err)
		s.setStatus("Error", msg)
		return nil, err
	}

	return s.enterConnected(client, username, "password", result.Session), nil
}

// LoginWithSMSCode 续接短信挑战。
//
// 验码错误（rejSMSCodeBad）不清挂起态：返回错误但保留挑战会话，
// UI 可以让用户改码重试；其它错误清挂起态退回 Error。
func (s *UniVPNService) LoginWithSMSCode(code string) (map[string]any, error) {
	s.mu.Lock()
	client := s.Client
	username := s.username
	pending := s.pendingAction
	s.mu.Unlock()

	if client == nil || pending != "sms" {
		return nil, fmt.Errorf("当前没有等待验码的 UniVPN 登录")
	}

	ctx, cancel := context.WithTimeout(context.Background(), univpnLoginTimeout)
	defer cancel()

	result, err := client.ContinueLogin(ctx, username, code)
	if err != nil {
		if errors.Is(err, univpn.ErrSMSRequired) {
			// 验码不匹配：挂起态保留，用户可重试。
			var gwErr *univpn.GatewayError
			if errors.As(err, &gwErr) {
				return nil, fmt.Errorf("动态验证码错误（可重试）: %s", gwErr.Reason)
			}
			return nil, fmt.Errorf("动态验证码错误（可重试）: %w", err)
		}
		s.clearPending()
		s.setStatus("Error", univpnLoginError(err))
		return nil, err
	}

	s.clearPending()
	return s.enterConnected(client, username, "sms", result.Session), nil
}

// ChangePassword 续接口令过期流程：改密后自动用新口令重登。
//
// 改密失败（旧口令错、策略不满足）保留挂起态供用户重试。
func (s *UniVPNService) ChangePassword(oldPassword, newPassword string) (map[string]any, error) {
	s.mu.Lock()
	client := s.Client
	username := s.username
	pending := s.pendingAction
	s.mu.Unlock()

	if client == nil || pending != "password" {
		return nil, fmt.Errorf("当前没有等待改密的 UniVPN 登录")
	}

	ctx, cancel := context.WithTimeout(context.Background(), univpnLoginTimeout)
	defer cancel()

	outcome, err := client.ChangePassword(ctx, username, oldPassword, newPassword)
	if err != nil {
		var gwErr *univpn.GatewayError
		if errors.As(err, &gwErr) {
			// 网关拒绝（旧口令错/策略不满足）：挂起态保留，错误文案带策略。
			msg := fmt.Sprintf("修改密码失败: %s", gwErr.Reason)
			if outcome.Policy != nil {
				msg = fmt.Sprintf("修改密码失败: %s（策略: 长度 %d–%d，需含字母与数字，且与用户名不同）",
					gwErr.Reason, outcome.Policy.MinLen, outcome.Policy.MaxLen)
			}
			return nil, errors.New(msg)
		}
		s.clearPending()
		s.setStatus("Error", univpnLoginError(err))
		return nil, err
	}
	if !outcome.OK {
		return nil, fmt.Errorf("修改密码失败（网关应答 ulResult != OK）")
	}

	s.host.Log("SUCCESS", "univpn: 用户 %s 已修改密码，正在用新口令重新登录...", username)

	// 改密成功后原厂流程是回登录页重登。会话已被网关回收，直接在
	// 同一 client 上重登（cookie jar 里的旧 cookie 会被网关忽略/覆盖）。
	s.clearPending()

	result, err := client.Login(ctx, username, newPassword)
	if err != nil {
		client.Close()
		s.mu.Lock()
		s.Client = nil
		s.mu.Unlock()
		msg := univpnLoginError(err)
		s.setStatus("Error", msg)
		return nil, err
	}

	return s.enterConnected(client, username, "password", result.Session), nil
}

// enterConnected 发布已连接状态。
//
// UniVPN 控制面没有可拉取的资源列表概念（资源可达性靠 L3 隧道与
// 推送路由实现，未实现），所以这里没有 loadResources 的对偶。
func (s *UniVPNService) enterConnected(client *univpn.Client, username, authType string, sess univpn.Session) map[string]any {
	s.mu.Lock()
	s.Client = client
	s.username = username
	s.pendingAction = ""
	s.Status = "Connected"
	s.StatusDetail = fmt.Sprintf("已连接 %s（控制面会话）", username)
	fn := s.OnStatusChange
	s.mu.Unlock()
	if fn != nil {
		go fn("Connected")
	}

	s.host.Log("SUCCESS", "univpn: 认证成功，会话已建立（UserID=%d，VTID=%d）。", sess.UserID, sess.VTID)
	s.host.Log("INFO", "univpn: 数据面（L3 隧道、虚拟 IP、路由下发）尚未实现，当前仅控制面登录，内网资源暂不可达")

	return map[string]any{
		"status":    "Connected",
		"username":  username,
		"authType":  authType,
		"sessionId": sess.SessionID,
	}
}

// enterSMSPending 发布短信挑战挂起态。
func (s *UniVPNService) enterSMSPending(client *univpn.Client, username string) map[string]any {
	s.mu.Lock()
	s.Client = client
	s.username = username
	s.pendingAction = "sms"
	s.Status = "Connecting"
	s.StatusDetail = "等待短信动态验证码"
	fn := s.OnStatusChange
	s.mu.Unlock()
	if fn != nil {
		go fn("Connecting")
	}

	s.host.Log("INFO", "univpn: 网关要求短信动态验证码，请在界面输入验码后继续")

	return map[string]any{
		"status":   "SMSPending",
		"username": username,
	}
}

// enterPasswordExpired 发布口令过期挂起态。
func (s *UniVPNService) enterPasswordExpired(client *univpn.Client, username string) map[string]any {
	s.mu.Lock()
	s.Client = client
	s.username = username
	s.pendingAction = "password"
	s.Status = "Connecting"
	s.StatusDetail = "口令已过期，需要修改密码"
	fn := s.OnStatusChange
	s.mu.Unlock()
	if fn != nil {
		go fn("Connecting")
	}

	s.host.Log("INFO", "univpn: 网关判定口令为初始/过期状态，需要修改密码后再登录")

	return map[string]any{
		"status":   "PasswordExpired",
		"username": username,
	}
}

// clearPending 清挂起态（不清 client：重登/续接还在用它）。
func (s *UniVPNService) clearPending() {
	s.mu.Lock()
	s.pendingAction = ""
	s.mu.Unlock()
}

// ---------- 登出 ----------

// Logout 结束 UniVPN 会话并清空本地状态。
//
// 返回 (bool, error) 与 VPNService.Logout / ATrustService.Logout 同形。
func (s *UniVPNService) Logout() (bool, error) {
	s.mu.Lock()
	client := s.Client
	s.Client = nil
	s.username = ""
	s.pendingAction = ""
	s.Status = "Disconnected"
	s.StatusDetail = "Disconnected"
	fn := s.OnStatusChange
	s.mu.Unlock()

	if fn != nil {
		go fn("Disconnected")
	}

	if client == nil {
		return true, nil
	}

	s.host.Log("INFO", "univpn: 正在断开连接...")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := client.LogoutAndClear(ctx)
	client.Close()

	if err != nil {
		// 本地状态已清空；远端登出失败只可能留一条网关侧在线记录，
		// 不应让 UI 停在"已连接"。
		s.host.Log("WARN", "univpn: 网关登出请求失败（本地会话已清除）: %v", err)
		return true, nil
	}
	s.host.Log("SUCCESS", "univpn: 已断开连接。")
	return true, nil
}

// ---------- 内部 ----------

// saveAccount 与 ATrustService.saveAccount 同款：走 host.SaveGateway，
// 由 VPNService 的锁保护配置写盘。
func (s *UniVPNService) saveAccount(gw config.GatewayProfile, username, password string, remember, auto bool) {
	gw.LastUserName = username
	for i := range gw.SavedAccounts {
		if gw.SavedAccounts[i].Username == username {
			gw.SavedAccounts[i].Password = password
			gw.SavedAccounts[i].Remember = remember
			gw.SavedAccounts[i].Auto = auto
			if err := s.host.SaveGateway(gw); err != nil {
				s.host.Log("WARN", "univpn: 保存账号失败: %v", err)
			}
			return
		}
	}
	gw.SavedAccounts = append(gw.SavedAccounts, config.UserAccount{
		Username: username,
		Password: password,
		Remember: remember,
		Auto:     auto,
	})
	if err := s.host.SaveGateway(gw); err != nil {
		s.host.Log("WARN", "univpn: 保存账号失败: %v", err)
	}
}

// univpnGatewayURL 把网关配置拼成 univpn.NewClient 认识的地址
// （与 atrustGatewayURL 同款逻辑：兼容裸主机名 / host:port / 完整 URL）。
func univpnGatewayURL(gw config.GatewayProfile) string {
	host := strings.TrimSpace(gw.IP)
	if host == "" {
		return ""
	}
	if strings.Contains(host, "://") {
		return host
	}
	if strings.Contains(host, ":") && !strings.Contains(host, "::") {
		return "https://" + host
	}
	port := gw.Port
	if port <= 0 {
		port = 443
	}
	return fmt.Sprintf("https://%s:%d", host, port)
}

// univpnLoginError 把协议层错误翻译成用户能读的一句话。
func univpnLoginError(err error) string {
	switch {
	case errors.Is(err, univpn.ErrNotUniVPNGateway):
		return "目标地址不是 UniVPN 网关"
	case errors.Is(err, univpn.ErrNoSession):
		return "会话材料缺失（挑战流程断裂），请重新登录"
	case errors.Is(err, univpn.ErrSMSRequired):
		return "网关要求短信动态验证码"
	}
	if code, ok := univpn.IsGatewayError(err); ok {
		return fmt.Sprintf("UniVPN 网关拒绝登录（错误码 %d）: %v", code, err)
	}
	return fmt.Sprintf("UniVPN 登录失败: %v", err)
}

// UniVPNErrorCode 把 UniVPN 的失败翻译成 UI 认识的稳定错误码。
//
// 与 ATrustErrorCode / AuthErrorCode 并列，三套码值不混用。
func UniVPNErrorCode(err error) string {
	switch {
	case errors.Is(err, univpn.ErrNotUniVPNGateway):
		return "not_univpn_gateway"
	case errors.Is(err, univpn.ErrSMSRequired):
		return "sms_code_bad"
	}
	if code, ok := univpn.IsGatewayError(err); ok {
		switch code {
		case 1:
			return "bad_password"
		case 2:
			return "user_locked"
		case 3:
			return "user_over_top"
		}
	}
	return ""
}
