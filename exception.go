package halvet

import (
	"encoding/hex"
	"errors"
	"fmt"
	"go/token"
	"path"
	"slices"
	"strings"
	"unicode"
)

// Hash pins an exception to its target's content: SHA-256 truncated to 128
// bits. Text form is lowercase hex.
type Hash [16]byte

// Digest is a full SHA-256. Text form is lowercase hex.
type Digest [32]byte

// Exception is a parsed annotation:
//
//	//halvet:exception <target> allow.<pkg|sym|directive|file>=<value>... h=<hash>
type Exception struct {
	Target string // "DialConn", "Conn.Dial" or "file:tap_amd64.s".
	Grants []Item // Concrete items allowed in Target.
	Hash   Hash
}

const (
	exceptionPrefix = "//halvet:exception"
	grantPrefix     = "allow."
	hashKey         = "h"
	fileTarget      = "file:"
)

// ParseException parses a full "//halvet:exception ..." comment line.
func ParseException(comment string) (Exception, error) {
	rest, ok := strings.CutPrefix(comment, exceptionPrefix)
	if !ok || rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return Exception{}, fmt.Errorf("halvet: not a %s comment", exceptionPrefix)
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return Exception{}, errors.New("halvet: exception: missing target")
	}
	e := Exception{Target: fields[0]}
	if !validTarget(e.Target) {
		return Exception{}, fmt.Errorf("halvet: exception: invalid target %q", e.Target)
	}
	hashed := false
	for _, f := range fields[1:] {
		key, val, ok := strings.Cut(f, "=")
		if !ok || val == "" {
			return Exception{}, fmt.Errorf("halvet: exception %s: %q: want key=value", e.Target, f)
		}
		if key == hashKey {
			if hashed {
				return Exception{}, fmt.Errorf("halvet: exception %s: duplicate hash", e.Target)
			}
			if err := e.Hash.UnmarshalText([]byte(val)); err != nil {
				return Exception{}, fmt.Errorf("halvet: exception %s: %w", e.Target, err)
			}
			hashed = true
			continue
		}
		kindText, ok := strings.CutPrefix(key, grantPrefix)
		if !ok {
			return Exception{}, fmt.Errorf("halvet: exception %s: unknown key %q", e.Target, key)
		}
		var k ItemKind
		if err := k.UnmarshalText([]byte(kindText)); err != nil {
			return Exception{}, fmt.Errorf("halvet: exception %s: %w", e.Target, err)
		}
		it, err := grantItem(k, val)
		if err != nil {
			return Exception{}, fmt.Errorf("halvet: exception %s: %w", e.Target, err)
		}
		if slices.Contains(e.Grants, it) {
			return Exception{}, fmt.Errorf("halvet: exception %s: duplicate grant %s", e.Target, f)
		}
		e.Grants = append(e.Grants, it)
	}
	if len(e.Grants) == 0 {
		return Exception{}, fmt.Errorf("halvet: exception %s: no grants", e.Target)
	}
	if !hashed {
		return Exception{}, fmt.Errorf("halvet: exception %s: missing %s=", e.Target, hashKey)
	}
	return e, nil
}

// AppendText appends e's canonical comment line, which ParseException accepts.
func (e Exception) AppendText(b []byte) ([]byte, error) {
	if !validTarget(e.Target) {
		return b, fmt.Errorf("halvet: exception: invalid target %q", e.Target)
	}
	if len(e.Grants) == 0 {
		return b, fmt.Errorf("halvet: exception %s: no grants", e.Target)
	}
	b = append(b, exceptionPrefix...)
	b = append(b, ' ')
	b = append(b, e.Target...)
	for i, g := range e.Grants {
		val, err := grantText(g)
		if err != nil {
			return b, fmt.Errorf("halvet: exception %s: %w", e.Target, err)
		}
		if slices.Contains(e.Grants[:i], g) {
			return b, fmt.Errorf("halvet: exception %s: duplicate grant %s", e.Target, val)
		}
		b = append(b, ' ')
		b = append(b, grantPrefix...)
		b = append(b, g.Kind.String()...)
		b = append(b, '=')
		b = append(b, val...)
	}
	b = append(b, ' ')
	b = append(b, hashKey...)
	b = append(b, '=')
	return hex.AppendEncode(b, e.Hash[:]), nil
}

// Covers reports whether a grant of e allows it. A pkg grant covers every
// symbol of that package.
func (e Exception) Covers(it Item) bool {
	return slices.ContainsFunc(e.Grants, func(g Item) bool { return grantCovers(g, it) })
}

func grantCovers(g, it Item) bool {
	if g.Kind == ItemPkg && (it.Kind == ItemPkg || it.Kind == ItemSym) {
		return g.Pkg == it.Pkg
	}
	return g == it
}

// grantItem parses the value of an allow.<k>= grant into a concrete item.
func grantItem(k ItemKind, val string) (Item, error) {
	switch k {
	case ItemPkg:
		if validImportPath(val) {
			return Item{Kind: k, Pkg: val}, nil
		}
	case ItemSym:
		if pkg, name, ok := splitSym(val); ok {
			return Item{Kind: k, Pkg: pkg, Name: name}, nil
		}
	case ItemDirective:
		if validDirective(val) {
			return Item{Kind: k, Name: val}, nil
		}
	case ItemFile:
		if validFileName(val) && path.Ext(val) != "" && path.Ext(val) != ".go" {
			return Item{Kind: k, Name: val}, nil
		}
	}
	return Item{}, fmt.Errorf("invalid %s grant %q", k, val)
}

// grantText is the inverse of grantItem; errors on non-canonical items.
func grantText(g Item) (string, error) {
	var val string
	switch g.Kind {
	case ItemPkg:
		val = g.Pkg
	case ItemSym:
		val = g.Pkg + "." + g.Name
	case ItemDirective, ItemFile:
		val = g.Name
	default:
		return "", fmt.Errorf("invalid grant kind %d", g.Kind)
	}
	parsed, err := grantItem(g.Kind, val)
	if err != nil {
		return "", err
	}
	if parsed != g {
		return "", fmt.Errorf("non-canonical %s grant %+v", g.Kind, g)
	}
	return val, nil
}

// validTarget reports whether t is Name, Recv.Name or file:<name>.
func validTarget(t string) bool {
	if name, ok := strings.CutPrefix(t, fileTarget); ok {
		return validFileName(name)
	}
	recv, name, ok := strings.Cut(t, ".")
	if !ok {
		return token.IsIdentifier(t)
	}
	return token.IsIdentifier(recv) && token.IsIdentifier(name)
}

// validFileName reports whether n is a plain file name: no slash, no space,
// no leading dot.
func validFileName(n string) bool {
	return n != "" && n[0] != '.' && !strings.ContainsAny(n, `/\`) &&
		!strings.ContainsFunc(n, unicode.IsSpace)
}

// MarshalText returns lowercase hex.
func (h Hash) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, h[:]), nil }

// UnmarshalText parses hex of exact length.
func (h *Hash) UnmarshalText(b []byte) error { return decodeHex(h[:], b) }

// MarshalText returns lowercase hex.
func (d Digest) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, d[:]), nil }

// UnmarshalText parses hex of exact length.
func (d *Digest) UnmarshalText(b []byte) error { return decodeHex(d[:], b) }

func decodeHex(dst, b []byte) error {
	if len(b) != 2*len(dst) {
		return fmt.Errorf("halvet: hex length %d, want %d", len(b), 2*len(dst))
	}
	_, err := hex.Decode(dst, b)
	return err
}
