package external

import "golang.org/x/sys/unix"

// Pid calls an external module.
func Pid() int { return unix.Getpid() }
