package clean

import "errors"

// ErrClosed uses only errors.
var ErrClosed = errors.New("closed")
