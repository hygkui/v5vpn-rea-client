package main

// keys.go — 生成并持久化 mock 网关的自签 TLS 证书。
//
// 设计要点（与 atrust mock 同款）：
//   - 证书持久化：每次重启换新证书会让"客户端侧缓存了指纹"类问题
//     难以排查。
//   - 本协议的客户端默认跳过证书校验（联软网关普遍自签），自签足够。

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	tlsCertFile = "mock_tls_cert.pem"
	tlsKeyFile  = "mock_tls_key.pem"
)

// loadOrCreateTLSCert 生成自签证书（含 127.0.0.1 / localhost，方便客户端直连）。
func loadOrCreateTLSCert(dir string) (certPath, keyPath string, created bool, err error) {
	certPath = filepath.Join(dir, tlsCertFile)
	keyPath = filepath.Join(dir, tlsKeyFile)

	if fileExists(certPath) && fileExists(keyPath) {
		return certPath, keyPath, false, nil
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", false, fmt.Errorf("生成 TLS 私钥失败: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", false, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"UniVPN Mock Gateway"},
			CommonName:   "univpn.mock.local",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost", "univpn.mock.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", false, fmt.Errorf("签发自签证书失败: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return "", "", false, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", false, err
	}
	return certPath, keyPath, true, nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// newHex 生成长度 n*2 的随机小写 hex 串（cookie / RandomID 用）。
func newHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// rand 失败极罕见；退化为时间戳，保证可运行。
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
