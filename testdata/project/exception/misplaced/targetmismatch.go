package misplaced

import "unsafe"

// Mismatch carries an exception naming another decl.
//
//halvet:exception Other allow.pkg=unsafe h=00000000000000000000000000000000
func Mismatch(p *int) uintptr { return uintptr(unsafe.Pointer(p)) }
