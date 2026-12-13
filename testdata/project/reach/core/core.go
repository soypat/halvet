package core

import "unsafe"

// S converts a pointer to an address.
//
//halvet:exception S allow.pkg=unsafe h=af543bf0ed3987d6876fd3cdcda4e932
func S(p *int) uintptr { return uintptr(unsafe.Pointer(p)) }

// Conn holds a pointer.
type Conn struct{ p *int }

// Addr is reached through references to Conn.
//
//halvet:exception Conn.Addr allow.pkg=unsafe h=0658e051e386bc3b0dee7ad04646bf18
func (c *Conn) Addr() uintptr { return uintptr(unsafe.Pointer(c.p)) }
