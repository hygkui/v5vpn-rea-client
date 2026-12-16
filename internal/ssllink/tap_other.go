//go:build !windows && !linux

package ssllink

// tap_other.go — 其余平台的设备层：尚未实现。
//
// 这里返回 ErrUnsupportedPlatform，而不是静默退化或假装成功：上层据此向
// 用户说明"本平台暂不支持"，而不是把它当作连接故障去重试。
//
// macOS 为什么不能直接照搬：内核只提供三层的 utun（读写裸 IP 包，没有以太网
// 头，也没有 ARP）。数据面不需要另写——packetdevice.go 在设备边界补上和去掉
// 以太网头；缺的是 utun 的打开、地址与路由配置（路由套接字）和提权方式，
// 在有 macOS 环境验证之前不提交这部分代码。
// 设计见 docs/ssllink-dataplane.md 的跨平台一节。

// OpenTap 在没有实现设备层的平台上返回 ErrUnsupportedPlatform。
func OpenTap(string) (TapDevice, error) { return nil, ErrUnsupportedPlatform }
