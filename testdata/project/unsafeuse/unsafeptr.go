package unsafeuse

import "unsafe"

// Peek reads arbitrary memory.
func Peek(addr uintptr) byte { return *(*byte)(unsafe.Pointer(addr)) }
