package ssllink

// client.go — SslLink 登录往返的 TCP 客户端。
//
// 官方流程（登录协议笔记 §3，sub_1000b650）：阻塞式 connect → 发整帧 →
// 读 u32 小端长度 → 读满 len 字节 → 解析。失败码 0x1002/0x1003/0x1004/0x1005
// 分别对应连不上/发不出/读长度失败/读体失败——本包统一包成带原因的 error。
//
// 只做登录往返（M1）。登录成功后同一 socket 上的 GMSSL 升级（M2）与
// 数据面（M3）不在本文件范围内；Login 返回时连接即由调用方处置。

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// Config 是创建 Client 的参数。零值可用：DialTimeout/ReadTimeout 取默认。
type Config struct {
	Host        string        // 网关地址（client.conf [SERVER] serverip）
	Port        int           // 网关端口（[SERVER] serverPort，本网关 8446）
	LoginType   uint32        // 内部 logintype，默认 LoginTypeHash31（实测网关接受）
	TimesFlage  uint32        // 证书拉取模式，M1 仅支持 0
	MACList     string        // 网卡 MAC 列表（可空，实测网关接受空表）
	DialTimeout time.Duration // 默认 6s（对齐 [TIME] timeout=5 加余量）
	ReadTimeout time.Duration // 默认 30s
}

func (c *Config) setDefaults() {
	if c.LoginType == 0 {
		c.LoginType = LoginTypeHash31
	}
	if c.DialTimeout == 0 {
		c.DialTimeout = 6 * time.Second
	}
	if c.ReadTimeout == 0 {
		c.ReadTimeout = 30 * time.Second
	}
}

// Client 执行一次登录往返。不保存会话状态：SslLink 的会话凭据
// （VIP/路由）在登录响应里一次给全，无 cookie/token 之类需要维持的东西。
type Client struct {
	cfg Config
}

// NewClient 按 Config 创建客户端。host/port 在 Login 时才使用。
func NewClient(cfg Config) *Client {
	cfg.setDefaults()
	return &Client{cfg: cfg}
}

// Login 连接网关并完成一次登录往返。
//
// 凭据错误返回 *LoginError（IsAuthFailure / IsPasswordChangeRequired 可判别）；
// 其余错误为传输或协议格式问题。成功时连接已被服务端保留用于后续 GMSSL
// 升级——本阶段直接关闭（M2 实现握手后改为交还 net.Conn）。
func (c *Client) Login(ctx context.Context, username, password string) (*LoginResponse, error) {
	req := &LoginRequest{
		Cmd:        CmdLogin,
		LoginType:  c.cfg.LoginType,
		TimesFlage: c.cfg.TimesFlage,
		Username:   username,
		Password:   password,
		MACList:    c.cfg.MACList,
	}
	pkt, err := req.Encode()
	if err != nil {
		return nil, err
	}

	addr := net.JoinHostPort(c.cfg.Host, fmt.Sprintf("%d", c.cfg.Port))
	d := &net.Dialer{Timeout: c.cfg.DialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssllink: 连接网关失败（官方码 0x1002）: %w", err)
	}
	defer conn.Close()

	// 读超时取 ReadTimeout 与 ctx 截止时间的较早者：ctx 取消必须能中断
	// 阻塞中的 Read（TCP conn 不感知 ctx）。
	deadline := time.Now().Add(c.cfg.ReadTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	// 发整帧（官方 fm_sock_write_all，失败码 0x1003）。
	if _, err := conn.Write(pkt); err != nil {
		return nil, fmt.Errorf("ssllink: 发送登录帧失败（官方码 0x1003）: %w", err)
	}

	// 读 4 字节长度前缀（失败码 0x1004）。
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("ssllink: 读响应长度失败（官方码 0x1004）: %w", err)
	}
	bodyLen := binary.LittleEndian.Uint32(lenBuf[:])
	if bodyLen == 0 || bodyLen > 1<<20 {
		return nil, fmt.Errorf("ssllink: 非法响应长度 %d（官方码 0x1004）", bodyLen)
	}

	// 读满 body（失败码 0x1005）。
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, fmt.Errorf("ssllink: 读响应体失败（官方码 0x1005）: %w", err)
	}

	resp, err := DecodeLoginResponse(body)
	if err != nil {
		return nil, err
	}
	if IsLoginErrorCode(resp.Errcode) {
		return resp, &LoginError{Errcode: resp.Errcode, Extra: resp.ErrExtra}
	}
	return resp, nil
}
