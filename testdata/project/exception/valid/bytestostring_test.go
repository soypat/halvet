package valid

import (
	"testing"
	"unsafe"
)

// Tests are not vetted unless an apply includes them: this stale exception is
// never checked.
//
//halvet:exception TestBytesToString allow.pkg=unsafe h=00000000000000000000000000000000
func TestBytesToString(t *testing.T) {
	if unsafe.Sizeof(t) == 0 {
		t.Fatal("zero size")
	}
}
