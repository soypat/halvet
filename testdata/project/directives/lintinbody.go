package directives

import "io"

// Close discards c's error with a linter directive in its body.
func Close(c io.Closer) {
	c.Close() //nolint:errcheck
}
