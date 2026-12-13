package osuse

import "os"

// Lookup reads two environment variables: two uses.
func Lookup() string {
	return os.Getenv("A") + os.Getenv("B")
}
