//go:build !windows

package main

// tun_other.go — probe 在非 Windows 平台上与平台有关的部分。
// -tun 的流程本身在 tun.go，各平台共用。

import (
	"fmt"
	"os"
	"runtime"
)

// listTAPs 实现 -taplist。这些平台没有预先安装的适配器可以列出：Linux 的网卡
// 在 -tun 运行时按需创建，其余平台尚未实现设备层。
func listTAPs() {
	if runtime.GOOS == "linux" {
		fmt.Println("本平台的网卡在 -tun 运行时按需创建（/dev/net/tun），没有预装的适配器。用 -tapguid 指定网卡名，留空则自动分配。")
		return
	}
	fmt.Fprintf(os.Stderr, "当前平台（%s）暂不支持 SslLink 数据面的虚拟网卡设备层。\n", runtime.GOOS)
	os.Exit(2)
}
