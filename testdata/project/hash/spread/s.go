package hash

import "unsafe"

// S is compact's S with comments and line breaks: compact's hash holds.
//
//halvet:exception S allow.pkg=unsafe h=af543bf0ed3987d6876fd3cdcda4e932
func S(p *int) uintptr {
	// Address of p.
	return uintptr(
		unsafe.Pointer(p))
}
