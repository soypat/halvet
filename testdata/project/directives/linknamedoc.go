package directives

import _ "unsafe"

// nanotime is linked to the runtime by a directive in its doc.
//
//go:linkname nanotime runtime.nanotime
func nanotime() int64
