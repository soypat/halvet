package core

// T reaches S in-package.
func T(x *int) uintptr { return S(x) }

// O has a method named like S, which is not a reference to S.
type O struct{}

// S on O does not reach the function S.
func (o *O) S() {}

// Local declares its own S, which is not a reference to S.
func Local() int {
	S := 1
	return S
}

// CallO selects O's method S, which is not a reference to S.
func CallO(o *O) { o.S() }
