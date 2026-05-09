package share

// SetProcessName modifies the current process display name to evade host security product detection
func SetProcessName(name string) {
	if name == "" {
		return
	}
	setProcessNamePlatform(name)
}
