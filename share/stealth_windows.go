//go:build windows

package share

import (
	"syscall"
	"unsafe"
)

var (
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleTitle = kernel32.NewProc("SetConsoleTitleW")
)

// setProcessNamePlatform modifies the console title via SetConsoleTitleW on Windows
func setProcessNamePlatform(name string) {
	title, _ := syscall.UTF16PtrFromString(name)
	procSetConsoleTitle.Call(uintptr(unsafe.Pointer(title)))
}
