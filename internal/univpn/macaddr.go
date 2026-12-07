package univpn

// macaddr.go — 本机 MAC 地址获取。
//
// 单独一个文件：跨平台行为差异（虚拟网卡、无网卡环境）都圈在这里，
// password.go 的 localMAC 只是薄封装。

import (
	"fmt"
	"net"
)

// defaultMACAddr 取第一个非环回、有硬件地址的接口 MAC。
func defaultMACAddr() (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("枚举网卡失败: %w", err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		if len(ifc.HardwareAddr) >= 6 {
			return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
				ifc.HardwareAddr[0], ifc.HardwareAddr[1], ifc.HardwareAddr[2],
				ifc.HardwareAddr[3], ifc.HardwareAddr[4], ifc.HardwareAddr[5]), nil
		}
	}
	return "", fmt.Errorf("没有可用的物理网卡")
}
