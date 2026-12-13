package valid

import "unsafe"

// BytesToString aliases b's memory as a string.
//
//halvet:exception BytesToString allow.pkg=unsafe h=e66ea2ac1061553b58e22aef141a5676
func BytesToString(b []byte) string { return unsafe.String(unsafe.SliceData(b), len(b)) }
