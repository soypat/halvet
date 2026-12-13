package user

import (
	"testing"

	"example.com/project/reach/core"
)

// TestU reaches core.S, but tests are not vetted.
func TestU(t *testing.T) { core.S(nil) }
