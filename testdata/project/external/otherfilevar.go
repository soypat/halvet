package external

import "golang.org/x/sys/unix"

// Pagesize selects a field of Limits, declared in limits.go: not a package.
func Pagesize() int { return Limits.Max + unix.Getpagesize() }
