// Package asm excepts its assembly file, which changed after blessing.
//
//halvet:exception file:add_amd64.s allow.file=add_amd64.s h=4f24c262b2e66480c6c0c601f0b78043
package asm

// add is implemented in add_amd64.s.
func add(a, b int) int
