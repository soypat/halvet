package unsafeuse

import "unsafe"

// BytesToString aliases b's memory as a string.
func BytesToString(b []byte) string { return unsafe.String(unsafe.SliceData(b), len(b)) }
