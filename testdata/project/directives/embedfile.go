package directives

import _ "embed"

// embedded holds embedded.txt.
//
//go:embed embedded.txt
var embedded string
