package scoped

import "unsafe"

// Peek reads arbitrary memory under an exception.
//
//halvet:exception Peek allow.pkg=unsafe h=aa007c014b85af68eb960f02cf949ac9
func Peek(addr uintptr) byte { return *(*byte)(unsafe.Pointer(addr)) }
