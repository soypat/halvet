package external

import "example.org/evil" // Declares package fine, not evil.

// Fine calls the package by its declared name.
func Fine() string { return fine.Do() }
