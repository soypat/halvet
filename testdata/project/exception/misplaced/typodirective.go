package misplaced

import "unsafe"

// Typo misspells the annotation directive.
//
//halvet:excepton Typo allow.pkg=unsafe h=00000000000000000000000000000000
func Typo(p *int) uintptr { return uintptr(unsafe.Pointer(p)) }
