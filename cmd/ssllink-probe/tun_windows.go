//go:build windows

package main

// tun_windows.go — probe 在 Windows 上与平台有关的部分：列出 tap0901 适配器。
// -tun 的流程本身在 tun.go，各平台共用。

import (
	"fmt"
	"os"

	"github.com/hygkui/v5vpn-rea-client/internal/ssllink"
)

// listTAPs 实现 -taplist：列出本机 tap0901 适配器。
//
// 只有 Windows 需要这一步：这里的网卡随官方客户端的驱动预先安装，一直存在，
// 所以要从中选一个；Linux 的网卡在运行时按需创建、关闭即销毁，没有可列的。
func listTAPs() {
	adapters, err := ssllink.ListTAPAdapters()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	if len(adapters) == 0 {
		fmt.Println("未找到 tap0901 适配器")
		return
	}
	for i, a := range adapters {
		name := a.Name
		if name == "" {
			name = "(未命名)"
		}
		fmt.Printf("#%d %s  %q\n", i, a.GUID, name)
	}
}
