package ssllink

// upgrade_test.go — M2/M3 线缆守卫：UpgradeTLS 与**标准** gotlcp 服务端（裁判，
// 模拟网关）握手并交换应用数据，断言握手是裸 TLCP 记录、握手后每个数据记录
// 前带 u32 LE 长度（framing.go；对照 fm_winsdk 0x1000355a / 0x100029b0）。
//
// 证书在测试里现用 SM2 生成，不依赖任何外部 pem。

import (
	"context"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// newTestCA 生成一个自签名 SM2 根 CA。
func newTestCA(t *testing.T) (*smx509.Certificate, *sm2.PrivateKey) {
	t.Helper()
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &smx509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ssllink-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              smx509.KeyUsageCertSign | smx509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := smx509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// newTestCert 由 CA 签发一张叶证书（签名证书或加密证书）。
func newTestCert(t *testing.T, ca *smx509.Certificate, caKey *sm2.PrivateKey, cn string, ext smx509.ExtKeyUsage, usage smx509.KeyUsage) tlcp.Certificate {
	t.Helper()
	key, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &smx509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     usage,
		ExtKeyUsage:  []smx509.ExtKeyUsage{ext},
	}
	der, err := smx509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := smx509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tlcp.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func newTestCertPair(t *testing.T, ca *smx509.Certificate, caKey *sm2.PrivateKey, cn string, ext smx509.ExtKeyUsage) (sign, enc tlcp.Certificate) {
	sign = newTestCert(t, ca, caKey, cn+"-sign", ext, smx509.KeyUsageDigitalSignature|smx509.KeyUsageContentCommitment)
	enc = newTestCert(t, ca, caKey, cn+"-enc", ext, smx509.KeyUsageKeyEncipherment|smx509.KeyUsageDataEncipherment|smx509.KeyUsageDigitalSignature)
	return sign, enc
}

// wireTap 记录两个方向上实际经过线缆的字节。
type wireTap struct {
	net.Conn
	mu             sync.Mutex
	clientToServer []byte // 服务端读到的（客户端发出的）
	serverToClient []byte // 服务端写出的
}

func (w *wireTap) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	w.mu.Lock()
	w.clientToServer = append(w.clientToServer, p[:n]...)
	w.mu.Unlock()
	return n, err
}

func (w *wireTap) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.serverToClient = append(w.serverToClient, p...)
	w.mu.Unlock()
	return w.Conn.Write(p)
}

func TestUpgradeTLSDataFramesCarryLengthPrefix(t *testing.T) {
	ca, caKey := newTestCA(t)
	pool := smx509.NewCertPool()
	pool.AddCert(ca)
	srvSign, srvEnc := newTestCertPair(t, ca, caKey, "gateway", smx509.ExtKeyUsageServerAuth)
	cliSign, cliEnc := newTestCertPair(t, ca, caKey, "client", smx509.ExtKeyUsageClientAuth)

	clientEnd, serverEnd := net.Pipe()
	// 裁判：标准 gotlcp 服务端。握手后网关同样按 [u32 LE 长度][记录] 成帧。
	tap := &wireTap{Conn: serverEnd}
	serverConn := newFramedConn(tap)
	srv := tlcp.Server(serverConn, &tlcp.Config{
		Certificates: []tlcp.Certificate{srvSign, srvEnc},
		ClientAuth:   tlcp.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		CipherSuites: []uint16{tlcp.ECC_SM4_CBC_SM3},
	})
	srvErr := make(chan error, 1)
	go func() {
		if err := srv.Handshake(); err != nil {
			srvErr <- err
			return
		}
		serverConn.enableFraming()
		buf := make([]byte, 1024)
		n, err := srv.Read(buf)
		if err != nil {
			srvErr <- err
			return
		}
		_, err = srv.Write(append([]byte("pong:"), buf[:n]...))
		srvErr <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tc, err := UpgradeTLS(ctx, clientEnd, cliSign, cliEnc, pool, false)
	if err != nil {
		t.Fatalf("UpgradeTLS: %v", err)
	}
	defer tc.Close()

	if _, err := tc.Write([]byte("ping")); err != nil {
		t.Fatalf("客户端写应用数据: %v", err)
	}
	buf := make([]byte, 64)
	_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := tc.Read(buf)
	if err != nil {
		t.Fatalf("客户端读应用数据: %v", err)
	}
	if string(buf[:n]) != "pong:ping" {
		t.Fatalf("客户端读到 %q，want %q", buf[:n], "pong:ping")
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("服务端（裁判）出错: %v", err)
	}

	// 握手飞行是裸 TLCP 记录；客户端发出的最后一段线上字节应是
	// [u32 LE n][17 01 01 hi lo …]，且 n 恰为记录长度。
	tap.mu.Lock()
	wire := append([]byte(nil), tap.clientToServer...)
	tap.mu.Unlock()
	start := -1
	for s := len(wire) - 9; s >= 0; s-- {
		n := int(binary.LittleEndian.Uint32(wire[s : s+4]))
		if wire[s+4] == 0x17 && wire[s+5] == 0x01 && wire[s+6] == 0x01 &&
			n == 5+int(binary.BigEndian.Uint16(wire[s+7:s+9])) && s+4+n == len(wire) {
			start = s
			break
		}
	}
	if start < 0 {
		t.Fatalf("客户端发出的数据记录缺少 u32 LE 长度前缀。线缆尾部:\n%x", wire[max(0, len(wire)-48):])
	}
	// 该记录的明文是 4 字节 "ping"；SM4-CBC 记录 = 头 5 + IV 16 + 密文（含 HMAC 与填充）。
	if recLen := int(binary.LittleEndian.Uint32(wire[start : start+4])); recLen <= 5+16+len("ping") {
		t.Errorf("数据记录长度 = %d，小于一个承载 %d 字节明文的 SM4-CBC 记录", recLen, len("ping"))
	}
}
