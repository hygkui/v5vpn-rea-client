package tlcp

// cert_lenient.go — 本地补丁（v5vpn-rea-client）：容忍渔翁/BJCA SM2 证书把
// 中文机构名塞进 dNSName SAN 的非标准做法。严格 smx509.ParseCertificate 要求
// dNSName 为 IA5String，遇到这些证书报 "SAN dNSName is malformed"，导致
// 客户端与服务端证书都无法解析（官方 fmssl 用宽松解析）。
//
// 策略：先按严格解析；仅当错误为 SAN malformed 时，从 DER 中剥离 SAN 扩展
// （OID 2.5.29.17）后重试，并把 cert.Raw / RawTBSCertificate 还原为原始 DER，
// 使上线字节与签名验证仍基于原始证书。SAN 仅承载机构名，不参与密码运算。

import (
	"errors"
	"strings"

	"github.com/emmansun/gmsm/smx509"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// parseCertificateLenient 严格解析证书，仅在 SAN malformed 时剥离 SAN 重试。
func parseCertificateLenient(der []byte) (*smx509.Certificate, error) {
	cert, err := smx509.ParseCertificate(der)
	if err == nil {
		return cert, nil
	}
	if !strings.Contains(err.Error(), "SAN") || !strings.Contains(err.Error(), "malformed") {
		return nil, err
	}
	stripped, origTBS, serr := stripSANExtension(der)
	if serr != nil {
		return nil, err
	}
	cert, err = smx509.ParseCertificate(stripped)
	if err != nil {
		return nil, err
	}
	// 还原原始 DER：上线字节与签名验证基于原始证书（SAN 不影响公钥/主体/签名）。
	cert.Raw = der
	if len(origTBS) > 0 {
		cert.RawTBSCertificate = origTBS
	}
	return cert, nil
}

// stripSANExtension 从证书 DER 中移除 SAN 扩展（2.5.29.17），返回新 DER 与
// 原始 TBSCertificate 元素字节。
func stripSANExtension(der []byte) (stripped []byte, origTBS []byte, err error) {
	input := cryptobyte.String(der)
	var outer cryptobyte.String
	if !input.ReadASN1(&outer, cryptobyte_asn1.SEQUENCE) {
		return nil, nil, errors.New("cert: 外层非 SEQUENCE")
	}
	var tbs cryptobyte.String
	if !outer.ReadASN1(&tbs, cryptobyte_asn1.SEQUENCE) {
		return nil, nil, errors.New("cert: 无 TBSCertificate")
	}
	sigRest := []byte(outer) // signatureAlgorithm + signatureValue
	origTBS = tbsElementBytes(der)

	// 逐个读出 TBS 组件（version[0]/serial/sigAlg/issuer/validity/subject/
	// spki/[1]/[2]/extensions[3]），仅过滤 extensions[3] 里的 SAN。
	var comps [][]byte
	for !tbs.Empty() {
		var e cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !tbs.ReadAnyASN1Element(&e, &tag) {
			return nil, nil, errors.New("cert: TBS 组件读取失败")
		}
		comp := []byte(e)
		if len(comp) > 0 && comp[0] == 0xA3 {
			filtered, ferr := filterSANFromExtensions(comp)
			if ferr != nil {
				return nil, nil, ferr
			}
			comp = filtered
		}
		comps = append(comps, comp)
	}

	var tb cryptobyte.Builder
	tb.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, c := range comps {
			b.AddBytes(c)
		}
	})
	tbsBytes, err := tb.Bytes()
	if err != nil {
		return nil, nil, err
	}
	var ob cryptobyte.Builder
	ob.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(tbsBytes)
		b.AddBytes(sigRest)
	})
	out, err := ob.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return out, origTBS, nil
}

// tbsElementBytes 取原始 TBSCertificate 的完整元素字节（tag+len+content）。
func tbsElementBytes(der []byte) []byte {
	input := cryptobyte.String(der)
	var outer cryptobyte.String
	if !input.ReadASN1(&outer, cryptobyte_asn1.SEQUENCE) {
		return nil
	}
	var tbs cryptobyte.String
	if !outer.ReadASN1Element(&tbs, cryptobyte_asn1.SEQUENCE) {
		return nil
	}
	return []byte(tbs)
}

// filterSANFromExtensions 输入 extensions[3] 元素，输出剔除 SAN 后的同构元素。
func filterSANFromExtensions(ext []byte) ([]byte, error) {
	s := cryptobyte.String(ext)
	var inner cryptobyte.String
	if !s.ReadASN1(&inner, cryptobyte_asn1.Tag(0xA3)) {
		return nil, errors.New("cert: extensions[3] 读取失败")
	}
	var seq cryptobyte.String
	if !inner.ReadASN1(&seq, cryptobyte_asn1.SEQUENCE) {
		return nil, errors.New("cert: Extensions 非 SEQUENCE")
	}
	var kept [][]byte
	for !seq.Empty() {
		var e cryptobyte.String
		if !seq.ReadASN1Element(&e, cryptobyte_asn1.SEQUENCE) {
			return nil, errors.New("cert: Extension 读取失败")
		}
		if isSANExtension(e) {
			continue
		}
		kept = append(kept, []byte(e))
	}
	var sb cryptobyte.Builder
	sb.AddASN1(cryptobyte_asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, k := range kept {
			b.AddBytes(k)
		}
	})
	seqBytes, err := sb.Bytes()
	if err != nil {
		return nil, err
	}
	var wb cryptobyte.Builder
	wb.AddASN1(cryptobyte_asn1.Tag(0xA3), func(b *cryptobyte.Builder) {
		b.AddBytes(seqBytes)
	})
	return wb.Bytes()
}

// isSANExtension 判断 Extension 的 extnID 是否为 2.5.29.17（subjectAltName）。
// e 为完整 Extension 元素（SEQUENCE 标签开头），需先解包再读 OID。
func isSANExtension(e cryptobyte.String) bool {
	var inner cryptobyte.String
	if !e.ReadASN1(&inner, cryptobyte_asn1.SEQUENCE) {
		return false
	}
	var oid cryptobyte.String
	if !inner.ReadASN1(&oid, cryptobyte_asn1.OBJECT_IDENTIFIER) {
		return false
	}
	return len(oid) == 3 && oid[0] == 0x55 && oid[1] == 0x1D && oid[2] == 0x11
}
