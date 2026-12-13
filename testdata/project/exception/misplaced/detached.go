package misplaced

import "unsafe"

//halvet:exception Detached allow.pkg=unsafe h=00000000000000000000000000000000

// Detached has its exception separated from its doc.
func Detached(p *int) uintptr { return uintptr(unsafe.Pointer(p)) }
