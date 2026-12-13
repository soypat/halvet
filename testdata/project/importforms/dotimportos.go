package importforms

import . "os"

// DotLookup calls os.Getenv unqualified.
func DotLookup() string { return Getenv("A") }
