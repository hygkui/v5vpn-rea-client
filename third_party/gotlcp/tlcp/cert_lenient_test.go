package tlcp

// cert_lenient_test.go — 守卫测试：本地补丁 parseCertificateLenient 必须容忍
// 渔翁/BJCA SM2 证书把中文机构名塞进 dNSName SAN 的非标准做法。
//
// 裁判是 smx509 本身：合成一张 dNSName 含中文（UTF-8，非 IA5）的自签 SM2
// 证书，严格 ParseCertificate 必报 "SAN dNSName is malformed"；宽松解析须
// 剥离 SAN 后成功，且还原原始 DER（上线字节/签名验证仍基于原证书）。
// 不依赖任何外部证书文件，纯合成，可进 CI。

import (
	"bytes"
	"crypto/rand"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// makeMalformedSANCert 合成一张 dNSName 含非 IA5 字节的自签 SM2 证书 DER。
// smx509.CreateCertificate 编码时即拒绝中文 dNSName，故先造合法 IA5 SAN，
// 再就地把 dNSName 内容替换为等长非 IA5 字节（模拟渔翁/BJCA 把中文 UTF-8
// 塞进 dNSName 的非标准做法）；等长替换无需改动任何 DER 长度字段。
func makeMalformedSANCert(t *testing.T) []byte {
	t.Helper()
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成 SM2 密钥: %v", err)
	}
	const dns = "malformed-san-probe.example.com"
	tmpl := &smx509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lenient-test", Organization: []string{"测试机构"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{dns},
		KeyUsage:     smx509.KeyUsageDigitalSignature,
	}
	der, err := smx509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("合成证书: %v", err)
	}
	idx := bytes.Index(der, []byte(dns))
	if idx < 0 {
		t.Fatal("DER 中找不到 dNSName 内容")
	}
	for i := idx; i < idx+len(dns); i++ {
		der[i] = 0xE6 // 非 IA5（>=0x80），严格解析必判 malformed
	}
	return der
}

func TestParseCertificateLenientMalformedSAN(t *testing.T) {
	der := makeMalformedSANCert(t)

	// 裁判：严格解析必须因中文 dNSName 失败。
	if _, err := smx509.ParseCertificate(der); err == nil {
		t.Skip("此 smx509 版本接受中文 dNSName，无需宽松补丁（环境差异）")
	} else if !strings.Contains(err.Error(), "SAN") || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("期望 SAN malformed 错误，实际: %v", err)
	}

	// 宽松解析必须成功。
	cert, err := parseCertificateLenient(der)
	if err != nil {
		t.Fatalf("宽松解析失败: %v", err)
	}
	if cert == nil {
		t.Fatal("宽松解析返回 nil 证书")
	}
	// 还原原始 DER：上线字节与签名验证基于原证书。
	if string(cert.Raw) != string(der) {
		t.Errorf("cert.Raw 未还原为原始 DER（len %d != %d）", len(cert.Raw), len(der))
	}
	if cert.Subject.CommonName != "lenient-test" {
		t.Errorf("主体丢失: CN=%q", cert.Subject.CommonName)
	}
	// SAN 扩展已被整体剥离，不应再残留任何 dNSName。
	if len(cert.DNSNames) != 0 {
		t.Errorf("SAN 未剥离，仍含 dNSName: %v", cert.DNSNames)
	}
}

func TestParseCertificateLenientValidCertUnchanged(t *testing.T) {
	// 正常证书（IA5 dNSName）走严格路径，不被补丁改动。
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &smx509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "valid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"example.com"},
	}
	der, err := smx509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := parseCertificateLenient(der)
	if err != nil {
		t.Fatalf("正常证书宽松解析失败: %v", err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "example.com" {
		t.Errorf("正常 SAN 被误改: %v", cert.DNSNames)
	}
}
