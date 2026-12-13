package hash

import "unsafe"

// S is blessed in this layout.
//
//halvet:exception S allow.pkg=unsafe h=af543bf0ed3987d6876fd3cdcda4e932
func S(p *int) uintptr { return uintptr(unsafe.Pointer(p)) }
