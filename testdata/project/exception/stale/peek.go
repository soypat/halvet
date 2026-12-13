package stale

import "unsafe"

// Peek changed after its exception was blessed.
//
//halvet:exception Peek allow.pkg=unsafe h=00000000000000000000000000000000
func Peek(addr uintptr) byte { return *(*byte)(unsafe.Pointer(addr)) }
