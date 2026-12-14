package ssllink

// client_test.go — 用进程内 mock 网关验证 Login 往返。
//
// mock 只实现服务端最小行为：读一帧、按剧本回 [len][body]。
// 与 test/mock/ssllink（独立进程、供官方客户端连）是两套实现，
// 有意为之——两条独立实现互为裁判（仓库测试约定）。

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// startMockGateway 在随机端口起一个单连接 mock，回包由 reply 决定，
// 收到的请求帧通过 gotC 交回测试。
func startMockGateway(t *testing.T, reply func(body []byte) []byte) (addr string, gotFrame <-chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ch := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		// 帧自带长度：头 8 字节里 body_len 足够还原整帧。
		var head [8]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			return
		}
		bodyLen := binary.LittleEndian.Uint32(head[4:8])
		frame := append(head[:], make([]byte, bodyLen)...)
		if _, err := io.ReadFull(conn, frame[8:]); err != nil {
			return
		}
		ch <- frame
		out := reply(frame)
		_, _ = conn.Write(out)
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), ch
}

func TestLoginRoundTripSuccess(t *testing.T) {
	// mock 按实测线上布局构造成功响应（首 u32=3，路由 ip[16]+nexthop）。
	mkReply := func(body []byte) []byte {
		var b []byte
		b = appendU32(b, 3)
		b = appendU32(b, 24)
		b = appendFixed(b, "10.0.0.58", 16)
		b = appendU32(b, 1)
		var id [16]byte
		copy(id[:], "rt-1")
		b = append(b, id[:]...)
		b = appendFixed(b, "172.21.135.9", 16)
		b = appendU32(b, 32)
		b = appendU32(b, 12)
		b = append(b, "172.21.135.9"...)
		out := appendU32(nil, uint32(len(b)))
		return append(out, b...)
	}
	addr, gotFrame := startMockGateway(t, mkReply)

	c := NewClient(Config{Host: "127.0.0.1", Port: portOf(t, addr)})
	resp, err := c.Login(context.Background(), "alice", "pw")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !resp.VIP.Equal(net.ParseIP("10.0.0.58")) || resp.MaskLen != 24 {
		t.Fatalf("resp = %v/%d", resp.VIP, resp.MaskLen)
	}
	if len(resp.Routes) != 1 || !resp.Routes[0].IP.Equal(net.ParseIP("172.21.135.9")) || resp.Routes[0].NextHop != "172.21.135.9" {
		t.Fatalf("routes = %+v", resp.Routes)
	}

	// 客户端发出的帧应能被独立解码回请求语义。
	frame := <-gotFrame
	if binary.LittleEndian.Uint32(frame[0:4]) != CmdLogin {
		t.Fatalf("cmd = %d", le32(frame[0:4]))
	}
	if string(frame[20:25]) != "alice" {
		t.Fatalf("username 编码错误: %q", frame[20:25])
	}
}

func TestLoginAuthFailure(t *testing.T) {
	// 真实网关空凭据行为：[len=8][errcode=1][extra=2]。
	mkReply := func(body []byte) []byte {
		out := appendU32(nil, 8)
		out = appendU32(out, 1)
		out = appendU32(out, 2)
		return out
	}
	addr, _ := startMockGateway(t, mkReply)

	c := NewClient(Config{Host: "127.0.0.1", Port: portOf(t, addr)})
	_, err := c.Login(context.Background(), "user", "bad")
	if err == nil {
		t.Fatal("期望认证失败错误")
	}
	var le *LoginError
	if !errors.As(err, &le) {
		t.Fatalf("错误类型 %T, want *LoginError", err)
	}
	if le.Errcode != 1 || le.Extra != 2 {
		t.Fatalf("LoginError = %d/%d, want 1/2", le.Errcode, le.Extra)
	}
	if !IsAuthFailure(err) {
		t.Fatal("IsAuthFailure 应为 true")
	}
	if IsPasswordChangeRequired(err) {
		t.Fatal("IsPasswordChangeRequired 应为 false")
	}
}

func TestLoginPasswordChangeCode(t *testing.T) {
	mkReply := func(body []byte) []byte {
		out := appendU32(nil, 8)
		out = appendU32(out, 100)
		out = appendU32(out, 0)
		return out
	}
	addr, _ := startMockGateway(t, mkReply)

	c := NewClient(Config{Host: "127.0.0.1", Port: portOf(t, addr)})
	_, err := c.Login(context.Background(), "user", "expired")
	if !IsPasswordChangeRequired(err) {
		t.Fatalf("IsPasswordChangeRequired 应为 true（err=%v）", err)
	}
	if IsAuthFailure(err) {
		t.Fatal("IsAuthFailure 应为 false")
	}
}

func TestLoginGatewayUnreachable(t *testing.T) {
	// 占住端口再立刻关掉，保证连接被拒。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	c := NewClient(Config{Host: "127.0.0.1", Port: portOf(t, addr), DialTimeout: 2 * time.Second})
	_, err = c.Login(context.Background(), "u", "p")
	if err == nil {
		t.Fatal("期望连接失败")
	}
	if IsAuthFailure(err) {
		t.Fatal("连接失败不应被误判为认证失败")
	}
}

func TestLoginGarbageResponse(t *testing.T) {
	// 回非法长度前缀（0）应报协议错误而非认证错误。
	mkReply := func(body []byte) []byte { return appendU32(nil, 0) }
	addr, _ := startMockGateway(t, mkReply)

	c := NewClient(Config{Host: "127.0.0.1", Port: portOf(t, addr)})
	_, err := c.Login(context.Background(), "u", "p")
	if err == nil {
		t.Fatal("期望协议错误")
	}
	var le *LoginError
	if errors.As(err, &le) {
		t.Fatalf("不应是 LoginError: %v", err)
	}
}

func TestLoginContextCancel(t *testing.T) {
	// mock 故意不回包，靠 ctx 取消中断。
	mkReply := func(body []byte) []byte { time.Sleep(3 * time.Second); return nil }
	addr, _ := startMockGateway(t, mkReply)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	c := NewClient(Config{Host: "127.0.0.1", Port: portOf(t, addr), ReadTimeout: 10 * time.Second})
	_, err := c.Login(ctx, "u", "p")
	if err == nil {
		t.Fatal("期望超时错误")
	}
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("addr: %v", err)
	}
	p := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			t.Fatalf("port %q 非数字", port)
		}
		p = p*10 + int(c-'0')
	}
	return p
}
