package ssllink

// upgrade.go — M2：登录成功后在同一 TCP 连接上升级标准 TLCP（GM/T 0024）。
//
// 实测（2026-12-14，真实网关）：M1 登录后发标准 TLCP ClientHello（版本
// 0101、单套件 ECC_SM4_CBC_SM3=0xE013、无扩展），网关回完整标准握手飞行
// ServerHello → Certificate(双 SM2) → ServerKeyExchange(SM2 签名) →
// CertificateRequest → ServerHelloDone。即网关走标准 TLCP，算法层为标准
// 国密原语（fmssl-transport 笔记 §7），故用 gotlcp + gmsm 即可兼容。
//
// 证书来源：渔翁客户端 pem/{ca,SignCert,SignCertKey,EncCert,EncCertKey}。
// 证书为 DER X.509（SM2）；密钥文件为 4B 头 + 32B 大端 SM2 私钥标量
// （fm_winsdk 笔记 §5）。本文件只做加载与握手升级，不持有会话状态。

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// LoadCertificate 读取一对渔翁证书/密钥：certFile 为 DER X.509（SM2），
// keyFile 为 4B 头 + 32B 大端 SM2 私钥标量。返回 gotlcp 证书密钥对。
func LoadCertificate(certFile, keyFile string) (tlcp.Certificate, error) {
	der, err := os.ReadFile(certFile)
	if err != nil {
		return tlcp.Certificate{}, fmt.Errorf("ssllink: 读证书 %s: %w", certFile, err)
	}
	kb, err := os.ReadFile(keyFile)
	if err != nil {
		return tlcp.Certificate{}, fmt.Errorf("ssllink: 读密钥 %s: %w", keyFile, err)
	}
	if len(kb) < 4+32 {
		return tlcp.Certificate{}, fmt.Errorf("ssllink: 密钥文件过短 %s（%d 字节，需 ≥36）", keyFile, len(kb))
	}
	priv, err := sm2.NewPrivateKey(kb[4 : 4+32])
	if err != nil {
		return tlcp.Certificate{}, fmt.Errorf("ssllink: 解析 SM2 私钥 %s: %w", keyFile, err)
	}
	// Leaf 留空：渔翁/BJCA 证书含中文 dNSName SAN，严格解析会拒绝；
	// gotlcp（本地补丁 parseCertificateLenient）在需要时宽松解析。
	return tlcp.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// LoadCAPool 读取 DER CA 证书构造根池，用于验证服务端证书。
func LoadCAPool(caFile string) (*smx509.CertPool, error) {
	der, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("ssllink: 读 CA %s: %w", caFile, err)
	}
	ca, err := smx509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ssllink: 解析 CA %s: %w", caFile, err)
	}
	pool := smx509.NewCertPool()
	pool.AddCert(ca)
	return pool, nil
}

// UpgradeTLS 在登录用过的同一连接上升级 TLCP。sign/enc 为客户端签名/加密
// 证书对（网关 CertificateRequest 要求客户端身份认证）；roots 为验证服务端
// 证书的根池；insecure=true 跳过服务端证书验证（仅调试）。握手在返回前完成。
//
// 握手是裸 TLCP 记录；握手成功后启用数据面成帧（framing.go）：之后每次
// Write 发出 [u32 LE 记录长度][TLCP 记录]，每次 Read 去掉前缀。
func UpgradeTLS(ctx context.Context, conn net.Conn, sign, enc tlcp.Certificate, roots *smx509.CertPool, insecure bool) (*tlcp.Conn, error) {
	cfg := &tlcp.Config{
		Certificates:       []tlcp.Certificate{sign, enc},
		RootCAs:            roots,
		CipherSuites:       []uint16{tlcp.ECC_SM4_CBC_SM3},
		MinVersion:         tlcp.VersionTLCP,
		MaxVersion:         tlcp.VersionTLCP,
		InsecureSkipVerify: insecure,
	}
	fc := newFramedConn(conn)
	tc := tlcp.Client(fc, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("ssllink: TLCP 握手失败: %w", err)
	}
	// 清掉登录阶段遗留的读写 deadline：数据面是长连接，超时由调用方控制。
	_ = tc.SetDeadline(time.Time{})
	fc.enableFraming()
	return tc, nil
}
