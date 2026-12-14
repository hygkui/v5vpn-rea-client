module github.com/hygkui/v5vpn-rea-client

go 1.27.1

require (
	github.com/egoist/mygo v0.4.5
	golang.org/x/text v0.43.0
	software.sslmate.com/src/go-pkcs12 v0.7.4
)

require (
	gitee.com/Trisia/gotlcp v1.6.3 // indirect
	github.com/ebitengine/purego v0.11.1 // indirect
	github.com/emmansun/gmsm v0.45.3 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
)

tool github.com/egoist/mygo/cmd/mygo

// 本地补丁 gotlcp：容忍渔翁/BJCA SM2 证书的中文 dNSName SAN（严格 smx509
// 会报 "SAN dNSName is malformed"）。补丁见 third_party/gotlcp/tlcp/cert_lenient.go。
replace gitee.com/Trisia/gotlcp => ./third_party/gotlcp
