package main

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// A bare CLI subprocess must have no console of its own or it will open a browser.
func init() {
	cliProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS}
}
