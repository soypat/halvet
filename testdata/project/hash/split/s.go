package hash

import "unsafe"

// S is blessed with g's call as its own statement.
//
//halvet:exception S allow.pkg=unsafe h=2c0f9954f5c8cac615efd521860a8ffa
func S(p *int, f func()) uintptr {
	g := f
	(g)()
	return uintptr(unsafe.Pointer(p))
}
