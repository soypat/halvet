package core_test

import (
	"testing"

	"example.com/project/reach/core"
)

// TestS sorts first in core: importers still see package core, not core_test.
func TestS(t *testing.T) { core.S(nil) }
