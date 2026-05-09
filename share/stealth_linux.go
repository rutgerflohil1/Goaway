//go:build linux

package share

import (
	"os"
)

// setProcessNamePlatform changes the process name by modifying /proc/self/comm on Linux
func setProcessNamePlatform(name string) {
	procComm, err := os.OpenFile("/proc/self/comm", os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer procComm.Close()
	procComm.WriteString(name)
}
