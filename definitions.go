// Package halvet statically vets what Go packages in a module use: imports,
// package-level symbols, compiler directives and non-Go sources, against
// repository rules (halrules.json) and in-code exceptions.
package halvet

import "fmt"

//go:generate stringer -type=ItemKind,FindKind -linecomment -output stringers.go .

// Schema versions of halrules.json and halvet.json.
const (
	rulesVersion  = 1
	reportVersion = 1
)

// ItemKind classifies a capability a package uses.
type ItemKind uint8

const (
	// ItemPkg is a whole-package use: blank or dot import.
	ItemPkg ItemKind = iota + 1 // pkg
	// ItemSym is a pkg.Name selector.
	ItemSym // sym
	// ItemDirective is a //go:xxx comment.
	ItemDirective // directive
	// ItemFile is a non-Go source file in the package dir.
	ItemFile // file
)

const itemKindLast = ItemFile

// FindKind classifies a vetting failure.
type FindKind uint8

const (
	// FindBanned is a use matching a ban. Never excepted.
	FindBanned FindKind = iota + 1 // banned
	// FindProhibited is a prohibited use with no allow and no covering exception.
	FindProhibited // prohibited
	// FindUncovered is a module package matched by no apply.
	FindUncovered // uncovered
	// FindExceptionStale is an exception whose hash mismatches its target (Want/Got set).
	FindExceptionStale // exception_stale
	// FindExceptionUnused is a grant covering no prohibited use in its target.
	FindExceptionUnused // exception_unused
	// FindExceptionBanned is a grant naming a banned item.
	FindExceptionBanned // exception_banned
	// FindExceptionMalformed is an unparsable annotation.
	FindExceptionMalformed // exception_malformed
	// FindExceptionMisplaced is an annotation not in a decl doc, with a name mismatch, or duplicated.
	FindExceptionMisplaced // exception_misplaced
)

const findKindLast = FindExceptionMisplaced

// MarshalText returns the kind's text form; errors on unknown kind.
func (k ItemKind) MarshalText() ([]byte, error) { return kindText(k, ItemPkg, itemKindLast) }

// UnmarshalText parses a text form produced by MarshalText.
func (k *ItemKind) UnmarshalText(b []byte) error { return parseKind(k, b, ItemPkg, itemKindLast) }

// MarshalText returns the kind's text form; errors on unknown kind.
func (k FindKind) MarshalText() ([]byte, error) { return kindText(k, FindBanned, findKindLast) }

// UnmarshalText parses a text form produced by MarshalText.
func (k *FindKind) UnmarshalText(b []byte) error { return parseKind(k, b, FindBanned, findKindLast) }

type kind interface {
	~uint8
	String() string
}

func kindText[K kind](k, first, last K) ([]byte, error) {
	if k < first || k > last {
		return nil, fmt.Errorf("halvet: invalid %s", k.String())
	}
	return []byte(k.String()), nil
}

func parseKind[K kind](dst *K, b []byte, first, last K) error {
	for k := first; k <= last; k++ {
		if k.String() == string(b) {
			*dst = k
			return nil
		}
	}
	return fmt.Errorf("halvet: unknown %T %q", *dst, b)
}
