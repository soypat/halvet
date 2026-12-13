package hash

import "unsafe"

// S is compact's S with a code edit: compact's hash is stale.
//
//halvet:exception S allow.pkg=unsafe h=af543bf0ed3987d6876fd3cdcda4e932
func S(p *int) uintptr { return uintptr(unsafe.Pointer(p)) + 1 }
