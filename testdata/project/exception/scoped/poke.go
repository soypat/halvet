package scoped

import "unsafe"

// Poke writes arbitrary memory: Peek's exception does not cover it.
func Poke(addr uintptr, v byte) { *(*byte)(unsafe.Pointer(addr)) = v }
