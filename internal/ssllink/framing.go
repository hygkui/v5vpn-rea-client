package ssllink

// framing.go — 数据面线缆帧：握手后每个 TLCP 记录前带 4 字节小端长度。
//
// fm_winsdk 的 forward 循环有两种成帧模式，由登录响应解析器置位的全局
// [0x10035518] 选择（sub_1000a7f0：默认清 0，仅 errcode=100 置 1）：
//
//	模式 0（普通登录成功，真实网关实测）：发送线程 0x1000355a 先写
//	        u32 LE outlen，再 send_all(sock, buf, outlen+4)；读线程 0x100029b0
//	        先收 4+5 字节（跳过前缀），再按记录头长度续收。
//	        即线缆上每个数据帧 = [u32 LE 记录长度][TLCP 记录]。
//	模式 1（errcode=100）：记录裸发，无前缀。
//
// 握手本身（ssl_connect）始终是裸 TLCP 记录，所以前缀只在握手完成后启用。
// gotlcp 的 Conn.Write 每个应用数据记录恰好调用一次底层 Write，Read 侧把
// 底层连接当字节流用，因此把本封装垫在 TLCP 连接与 TCP 连接之间即可：
// 写方向给每次 Write 加前缀，读方向去前缀后再交给记录层。
//
// 反面案例：只发裸记录（M3 首版）时，网关把记录头 "17 01 01 LL" 当成
// u32 LE 长度（≈0xLL010117 字节）去等包体——表现为"不回包也不断开"。

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
)

// maxFramedRecord 是一帧记录的上限：记录头 5 字节 + 长度字段 u16 的最大值。
const maxFramedRecord = 5 + 0xffff

// framedConn 垫在 TLCP 连接与底层 TCP 连接之间；framing 未启用时完全透传。
type framedConn struct {
	net.Conn
	framing atomic.Bool

	// 读状态。net.Conn 约定同一时刻只有一个 Read 在进行，故不加锁。
	pending []byte  // 已从线上读到、尚未交付的记录字节
	need    int     // 当前帧还差多少字节（0 = 下一步读长度前缀）
	hdr     [4]byte // 长度前缀的暂存
	hdrGot  int     // 前缀已读到的字节数
}

// newFramedConn 包装 conn；调用方在握手成功后调用 enableFraming。
func newFramedConn(conn net.Conn) *framedConn {
	return &framedConn{Conn: conn}
}

// enableFraming 在握手完成后启用长度前缀成帧。
func (f *framedConn) enableFraming() {
	f.framing.Store(true)
}

func (f *framedConn) Write(p []byte) (int, error) {
	if !f.framing.Load() || len(p) == 0 {
		return f.Conn.Write(p)
	}
	// 前缀与记录必须一次写出，避免两个 TCP 段之间被插入其它写。
	buf := make([]byte, 4+len(p))
	binary.LittleEndian.PutUint32(buf, uint32(len(p)))
	copy(buf[4:], p)
	n, err := f.Conn.Write(buf)
	if n >= 4 {
		return n - 4, err
	}
	return 0, err
}

func (f *framedConn) Read(p []byte) (int, error) {
	if !f.framing.Load() {
		return f.Conn.Read(p)
	}
	if len(p) == 0 {
		return 0, nil
	}
	for len(f.pending) == 0 {
		if err := f.readFrame(); err != nil {
			return 0, err
		}
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

// readFrame 读入下一帧。超时/中断时保留已读进度（pending / need / hdrGot），
// 下次调用从断点续读，不会与线上字节流错位。
func (f *framedConn) readFrame() error {
	if f.need == 0 {
		n, err := io.ReadFull(f.Conn, f.hdr[f.hdrGot:])
		f.hdrGot += n
		if err != nil {
			return err
		}
		size := binary.LittleEndian.Uint32(f.hdr[:])
		f.hdrGot = 0
		if size < 5 || size > maxFramedRecord {
			return fmt.Errorf("ssllink: 非法数据帧长度 %d", size)
		}
		f.need = int(size)
	}
	buf := make([]byte, f.need)
	n, err := io.ReadFull(f.Conn, buf)
	f.pending = append(f.pending, buf[:n]...)
	f.need -= n
	return err
}
