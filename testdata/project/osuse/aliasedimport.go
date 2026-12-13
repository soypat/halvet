package osuse

import xos "os"

// AliasedLookup reads the environment through an aliased import.
func AliasedLookup() string { return xos.Getenv("C") }
