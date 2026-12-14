package ssllink

// dataplane_test.go — PumpDataPlane 守卫测试：双向转发 + ctx 取消即关两侧。
// 用 net.Pipe 模拟 TLCP 隧道、fakeTAP 模拟裸 IP 网卡，不依赖真实驱动/管理员。

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeTAP 是一个包边界的 io.ReadWriter+Closer：reads 供给 Read，writes 记录 Write。
type fakeTAP struct {
	reads     chan []byte
	writes    chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newFakeTAP() *fakeTAP {
	return &fakeTAP{
		reads:  make(chan []byte, 8),
		writes: make(chan []byte, 8),
		closed: make(chan struct{}),
	}
}

func (f *fakeTAP) Read(p []byte) (int, error) {
	select {
	case pkt, ok := <-f.reads:
		if !ok {
			return 0, io.EOF
		}
		return copy(p, pkt), nil
	case <-f.closed:
		return 0, io.EOF
	}
}

func (f *fakeTAP) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case f.writes <- cp:
	default:
	}
	return len(p), nil
}

func (f *fakeTAP) Close() error {
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

func TestPumpDataPlaneBidirectional(t *testing.T) {
	tap := newFakeTAP()
	tunnel, peer := net.Pipe()
	defer peer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- PumpDataPlane(ctx, tap, tunnel) }()

	// TAP → 隧道：网卡读出的包应原样上线。
	out := []byte{0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01}
	tap.reads <- out
	got := make([]byte, 64)
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := peer.Read(got)
	if err != nil {
		t.Fatalf("隧道侧读失败: %v", err)
	}
	if !bytes.Equal(got[:n], out) {
		t.Fatalf("TAP→隧道 包不一致: got %x want %x", got[:n], out)
	}

	// 隧道 → TAP：对端写来的包应原样写网卡。
	in := []byte{0x45, 0x00, 0x00, 0x1c, 0x00, 0x02, 0x00, 0x00, 0x40, 0x11}
	go func() { _, _ = peer.Write(in) }()
	select {
	case w := <-tap.writes:
		if !bytes.Equal(w, in) {
			t.Fatalf("隧道→TAP 包不一致: got %x want %x", w, in)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("隧道→TAP 超时：网卡未收到包")
	}

	// ctx 取消：泵应返回 nil 并关闭两侧。
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ctx 取消应返回 nil，got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ctx 取消后泵未退出")
	}
	select {
	case <-tap.closed:
	default:
		t.Fatal("ctx 取消后 TAP 未被关闭")
	}
}

func TestPumpDataPlaneErrorClosesBoth(t *testing.T) {
	tap := newFakeTAP()
	tunnel, peer := net.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- PumpDataPlane(ctx, tap, tunnel) }()

	// 对端关闭 → 隧道 Read 得 EOF → 泵返回错误并关闭 TAP。
	peer.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("隧道关闭后泵应返回非 nil 错误")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("隧道关闭后泵未退出")
	}
	select {
	case <-tap.closed:
	default:
		t.Fatal("出错后 TAP 未被关闭")
	}
}
