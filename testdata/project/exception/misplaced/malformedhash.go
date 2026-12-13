package misplaced

import "unsafe"

// MalformedHash has an unparsable hash.
//
//halvet:exception MalformedHash allow.pkg=unsafe h=zz
func MalformedHash(p *int) uintptr { return uintptr(unsafe.Pointer(p)) }
