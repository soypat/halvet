package osuse

import "os"

// Args is a real use of os.
var Args = os.Args

// Shadowed declares a local named os: os.Getenv below is a field, not package os.
func Shadowed() int {
	os := struct{ Getenv int }{}
	return os.Getenv
}
