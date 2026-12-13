package osuse

import "os"

// Stdout references os only through a type.
var Stdout *os.File

// Logger holds an os type in a field.
type Logger struct{ out *os.File }
