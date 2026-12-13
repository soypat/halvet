package osuse

import "os"

// Generated hides behind a line directive; findings must name this file.
//
//line generated.go:100
func Generated() string { return os.Getenv("G") }
