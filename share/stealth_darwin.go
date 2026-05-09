//go:build darwin

package share

// setProcessNamePlatform process name modification is not supported on macOS
func setProcessNamePlatform(name string) {
}
