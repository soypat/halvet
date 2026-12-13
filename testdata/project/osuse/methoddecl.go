package osuse

import "os"

// Conn has a method using os.
type Conn struct{}

// Dial is attributed to Conn.Dial.
func (c *Conn) Dial() string { return os.Getenv("D") }

// Box is generic; its methods are attributed without type parameters.
type Box[T any] struct{}

// Get is attributed to Box.Get.
func (b *Box[T]) Get() string { return os.Getenv("E") }
