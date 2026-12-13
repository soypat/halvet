// Package filetargetmisplaced names a file that does not exist.
//
//halvet:exception file:missing.s allow.file=missing.s h=00000000000000000000000000000000
package filetargetmisplaced

// F carries a file target in a decl doc.
//
//halvet:exception file:target.go allow.pkg=unsafe h=00000000000000000000000000000000
func F() {}
