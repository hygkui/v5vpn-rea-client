package ssllink

// framing_test.go — framedConn 守卫测试：握手阶段透传；启用后写方向每个
// Write 前置 u32 LE 长度、读方向按长度取帧；超时中断后能从断点续读。

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// readFramed 从对端读一帧，校验前缀长度等于帧体长度，返回帧体。
func readFramed(t *testing.T, c net.Conn) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatalf("读帧头失败: %v", err)
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatalf("读帧体(%d 字节)失败: %v", n, err)
	}
	return body
}

func TestFramedConnPassthroughBeforeEnabled(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	fc := newFramedConn(a)

	// 握手阶段：裸记录原样通过，不加前缀。
	rec := []byte{0x16, 0x01, 0x01, 0x00, 0x03, 1, 2, 3}
	go func() { _, _ = fc.Write(rec) }()
	buf := make([]byte, 16)
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := b.Read(buf)
	if err != nil {
		t.Fatalf("对端读失败: %v", err)
	}
	if !bytes.Equal(buf[:n], rec) {
		t.Fatalf("启用前应原样透传: got %x want %x", buf[:n], rec)
	}
}

func TestFramedConnWritePrefixesLength(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	fc := newFramedConn(a)
	fc.enableFraming()

	rec := []byte{0x17, 0x01, 0x01, 0x00, 0x02, 0xAA, 0xBB}
	go func() {
		n, err := fc.Write(rec)
		if err != nil || n != len(rec) {
			t.Errorf("Write = (%d, %v)， want (%d, nil)", n, err, len(rec))
		}
	}()
	got := readFramed(t, b)
	if !bytes.Equal(got, rec) {
		t.Fatalf("帧体不一致: got %x want %x", got, rec)
	}
}

func TestFramedConnReadSplitsFrames(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	fc := newFramedConn(a)
	fc.enableFraming()

	f1 := []byte{0x17, 1, 1, 0, 1, 0x11}
	f2 := []byte{0x17, 1, 1, 0, 2, 0x22, 0x33}
	go func() {
		var w []byte
		w = binary.LittleEndian.AppendUint32(w, uint32(len(f1)))
		w = append(w, f1...)
		w = binary.LittleEndian.AppendUint32(w, uint32(len(f2)))
		w = append(w, f2...)
		_, _ = b.Write(w) // 两帧一次写出
	}()

	// 小缓冲读取：按字节流交付，拼起来必须恰是两帧的记录体，不含前缀。
	var got []byte
	buf := make([]byte, 3)
	_ = fc.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(got) < len(f1)+len(f2) {
		n, err := fc.Read(buf)
		if err != nil {
			t.Fatalf("Read 失败（已读 %d 字节）: %v", len(got), err)
		}
		got = append(got, buf[:n]...)
	}
	want := append(append([]byte{}, f1...), f2...)
	if !bytes.Equal(got, want) {
		t.Fatalf("读到的记录体不一致:\n got %x\nwant %x", got, want)
	}
}

func TestFramedConnRejectsBadLength(t *testing.T) {
	for name, size := range map[string]uint32{"zero": 0, "shorter than record header": 4, "oversized": maxFramedRecord + 1} {
		a, b := net.Pipe()
		fc := newFramedConn(a)
		fc.enableFraming()
		go func() {
			_, _ = b.Write(binary.LittleEndian.AppendUint32(nil, size))
		}()
		buf := make([]byte, 8)
		_ = fc.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := fc.Read(buf); err == nil {
			t.Errorf("%s: 长度 %d 应被拒绝", name, size)
		}
		a.Close()
		b.Close()
	}
}

// 守卫反面案例：读超时打断一帧后，已读到的半帧不能丢，续读要能拼回整帧。
func TestFramedConnResumesAfterTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	fc := newFramedConn(a)
	fc.enableFraming()

	rec := []byte{0x17, 1, 1, 0, 6, 1, 2, 3, 4, 5, 6}
	head := binary.LittleEndian.AppendUint32(nil, uint32(len(rec)))
	go func() {
		_, _ = b.Write(append(head, rec[:4]...)) // 只发半帧
		time.Sleep(50 * time.Millisecond)
		_, _ = b.Write(rec[4:]) // 超时之后补齐
	}()

	var got []byte
	buf := make([]byte, 64)
	_ = fc.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	n, err := fc.Read(buf)
	if err == nil {
		t.Fatalf("半帧时应读超时")
	}
	got = append(got, buf[:n]...)
	_ = fc.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(got) < len(rec) {
		n, err = fc.Read(buf)
		if err != nil {
			t.Fatalf("续读失败（已读 %d 字节）: %v", len(got), err)
		}
		got = append(got, buf[:n]...)
	}
	if !bytes.Equal(got, rec) {
		t.Fatalf("续读后帧体不一致: got %x want %x", got, rec)
	}
}
