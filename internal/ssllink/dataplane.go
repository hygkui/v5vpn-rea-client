package ssllink

// dataplane.go — M3 数据面泵：虚拟网卡（TAP，裸 IP 包）↔ TLCP 加密通道。
//
// 官方 forward.c 移植的两个方向（fm_winsdk 笔记 §6）：
//   - TUN 读线程：ReadFile(TAP) 得裸 IP 包 → ssl_encrypt → 上线；
//   - socket 读线程：收 TLCP 记录 → ssl_decrypt 得裸 IP 包 → WriteFile(TAP)。
//
// gotlcp 的 tlcp.Conn.Read/Write 已实现记录层加解密，故这里只做双向拷贝。
// 每个 TAP Read 返回一个完整 IP 包；每次 tlcp Write 封一个应用数据记录。

import (
	"context"
	"io"
	"net"
	"sync"
)

// PumpDataPlane 在 tap（裸 IP 包读写）与 tunnel（TLCP 连接）间双向转发，直到
// ctx 取消或任一侧出错。返回首个错误（nil 表示 ctx 正常结束）。
func PumpDataPlane(ctx context.Context, tap io.ReadWriter, tunnel net.Conn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	errc := make(chan error, 2)
	var once sync.Once
	fail := func(err error) { once.Do(func() { errc <- err; cancel() }) }

	// TAP → 隧道：读裸 IP 包，加密上线。
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := tap.Read(buf)
			if err != nil {
				fail(err)
				return
			}
			if n == 0 {
				continue
			}
			if _, err := tunnel.Write(buf[:n]); err != nil {
				fail(err)
				return
			}
		}
	}()

	// 隧道 → TAP：解密得裸 IP 包，写网卡。
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := tunnel.Read(buf)
			if err != nil {
				fail(err)
				return
			}
			if n == 0 {
				continue
			}
			if _, err := tap.Write(buf[:n]); err != nil {
				fail(err)
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		// 关闭两侧以唤醒阻塞中的 Read/Write。
		_ = tunnel.Close()
		if c, ok := tap.(io.Closer); ok {
			_ = c.Close()
		}
		return nil
	case err := <-errc:
		_ = tunnel.Close()
		if c, ok := tap.(io.Closer); ok {
			_ = c.Close()
		}
		return err
	}
}
