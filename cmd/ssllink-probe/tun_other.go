//go:build !windows

package main

// tun_other.go — 非 Windows 平台 -tun 不可用（tap0901 为 Windows 驱动）。

import (
	"fmt"
	"os"
	"time"
)

func listTAPs() {
	fmt.Fprintln(os.Stderr, "-taplist 仅支持 Windows（tap0901 驱动）")
	os.Exit(2)
}

func runTAPFlow(addr, user, pass, certDir string, insecure bool, timeout time.Duration, loginType uint32, mac, guid string, runFor time.Duration) {
	fmt.Fprintln(os.Stderr, "-tun 仅支持 Windows（tap0901 驱动）")
	os.Exit(2)
}
