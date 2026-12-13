package osuse

import "os"

var (
	// Plain uses nothing.
	Plain = 1
	// Home is attributed to its own spec.
	Home = os.Getenv("HOME")
)
