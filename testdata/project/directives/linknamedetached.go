package directives

import _ "unsafe"

//go:linkname cputicks runtime.cputicks

// cputicks is linked by a directive detached from its doc: file scope.
func cputicks() int64
