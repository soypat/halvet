package misplaced

import "unsafe"

// Duplicated carries its exception twice: the second is misplaced.
//
//halvet:exception Duplicated allow.pkg=unsafe h=a0e2e3a7bc374a25910613c9ecf3354b
//halvet:exception Duplicated allow.pkg=unsafe h=a0e2e3a7bc374a25910613c9ecf3354b
func Duplicated(p *int) uintptr { return uintptr(unsafe.Pointer(p)) }
