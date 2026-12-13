package user

import "example.com/project/reach/core"

// U reaches core.S.
func U(x *int) uintptr { return core.S(x) }

// W reaches core.Conn.Addr through core.Conn.
func W(c *core.Conn) uintptr { return c.Addr() }

// V reaches nothing.
func V() {}

// Shadow declares a local named core: core.S is a field.
func Shadow() int {
	core := struct{ S int }{}
	return core.S
}
