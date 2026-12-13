package external

import (
	"example.com/project/hash/compact" // Declares package hash.
	"golang.org/x/sys/unix"
)

// Renamed calls a module package by its declared name.
func Renamed(p *int) uintptr { return hash.S(p) + uintptr(unix.Getpid()) }
