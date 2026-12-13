package external

import (
	"strings"

	"example.com/project/clean"
)

// Local uses standard library and module packages only.
func Local() string { return strings.ToUpper(clean.ErrClosed.Error()) }
