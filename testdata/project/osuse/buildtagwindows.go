//go:build windows

package osuse

import "os"

// WindowsTemp is vetted regardless of build constraints.
func WindowsTemp() string { return os.Getenv("TEMP") }
