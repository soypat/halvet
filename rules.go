package halvet

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/token"
	"io"
	"slices"
	"strings"
)

// Rules is the decoded halrules.json.
type Rules struct {
	Version int     `json:"version"`
	Rules   []Rule  `json:"rules"`
	Apply   []Apply `json:"apply"`
}

// Rule names items a package may not use. Ban is final. Allow lifts Prohibit
// of this rule only; exceptions lift Prohibit per decl.
type Rule struct {
	Name     string `json:"name"`
	Ban      Match  `json:"ban"`
	Prohibit Match  `json:"prohibit"`
	Allow    Match  `json:"allow"`
}

// Match selects items. Zero Match selects nothing.
type Match struct {
	// AnyExternalPackage matches imports outside stdlib, the module and "C".
	AnyExternalPackage bool `json:"any_external_package,omitempty"`
	// Pkg is import paths: exact, "path/..." for path and descendants, or "C".
	Pkg []string `json:"pkg,omitempty"`
	// Sym is package-level symbols as "importpath.Name".
	Sym []string `json:"sym,omitempty"`
	// Directive is directive names, e.g. "go:linkname".
	Directive []string `json:"directive,omitempty"`
	// File is non-Go source extensions, e.g. ".s".
	File []string `json:"file,omitempty"`
}

// Apply binds rules to module-relative dirs: "dir" exact, "dir/..." dir and
// descendants, "..." whole module.
type Apply struct {
	Name         string   `json:"name"`
	Rules        []string `json:"rules"`
	Dir          []string `json:"dir"`
	IncludeTests bool     `json:"include_tests,omitempty"`
}

// ParseRules decodes halrules.json strictly and validates it.
func ParseRules(data []byte) (*Rules, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Rules
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("halvet: rules: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("halvet: rules: data after JSON object")
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Validate checks version, names, references and patterns.
func (r *Rules) Validate() error {
	if r.Version != rulesVersion {
		return fmt.Errorf("halvet: rules version %d, want %d", r.Version, rulesVersion)
	}
	for i := range r.Rules {
		rl := &r.Rules[i]
		if rl.Name == "" {
			return fmt.Errorf("halvet: rule %d: empty name", i)
		}
		if r.ruleIndex(rl.Name) != i {
			return fmt.Errorf("halvet: duplicate rule %q", rl.Name)
		}
		for _, m := range [...]struct {
			field string
			m     *Match
		}{{"ban", &rl.Ban}, {"prohibit", &rl.Prohibit}, {"allow", &rl.Allow}} {
			if err := m.m.validate(); err != nil {
				return fmt.Errorf("halvet: rule %q %s: %w", rl.Name, m.field, err)
			}
		}
	}
	for i := range r.Apply {
		ap := &r.Apply[i]
		if ap.Name == "" {
			return fmt.Errorf("halvet: apply %d: empty name", i)
		}
		if slices.IndexFunc(r.Apply, func(o Apply) bool { return o.Name == ap.Name }) != i {
			return fmt.Errorf("halvet: duplicate apply %q", ap.Name)
		}
		if len(ap.Rules) == 0 {
			return fmt.Errorf("halvet: apply %q: no rules", ap.Name)
		}
		for _, name := range ap.Rules {
			if r.ruleIndex(name) < 0 {
				return fmt.Errorf("halvet: apply %q: unknown rule %q", ap.Name, name)
			}
		}
		if len(ap.Dir) == 0 {
			return fmt.Errorf("halvet: apply %q: no dir", ap.Name)
		}
		for _, d := range ap.Dir {
			if !validDirPattern(d) {
				return fmt.Errorf("halvet: apply %q: invalid dir %q", ap.Name, d)
			}
		}
	}
	return nil
}

// Digest is the SHA-256 of r's canonical JSON encoding.
func (r *Rules) Digest() Digest {
	b, err := json.Marshal(r)
	if err != nil {
		panic(err) // Unreachable: Rules holds only strings, bools and ints.
	}
	return sha256.Sum256(b)
}

func (r *Rules) ruleIndex(name string) int {
	return slices.IndexFunc(r.Rules, func(rl Rule) bool { return rl.Name == name })
}

func (m *Match) validate() error {
	for _, p := range m.Pkg {
		if !validPkgPattern(p) {
			return fmt.Errorf("invalid pkg %q", p)
		}
	}
	for _, s := range m.Sym {
		if _, _, ok := splitSym(s); !ok {
			return fmt.Errorf("invalid sym %q, want importpath.Name", s)
		}
	}
	for _, d := range m.Directive {
		if !validDirective(d) {
			return fmt.Errorf("invalid directive %q", d)
		}
	}
	for _, e := range m.File {
		if !validExt(e) {
			return fmt.Errorf("invalid file extension %q", e)
		}
	}
	return nil
}

// validPath reports whether p is slash-separated elements of [A-Za-z0-9._~+-],
// none empty nor starting or ending with a dot ("..." included).
func validPath(p string) bool {
	if p == "" {
		return false
	}
	for elem := range strings.SplitSeq(p, "/") {
		if elem == "" || elem[0] == '.' || elem[len(elem)-1] == '.' {
			return false
		}
		for i := 0; i < len(elem); i++ {
			if !pathChar(elem[i]) {
				return false
			}
		}
	}
	return true
}

func pathChar(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '.' || c == '_' || c == '~' || c == '+' || c == '-'
}

// validImportPath reports whether p is a concrete import path or "C".
func validImportPath(p string) bool { return p == "C" || validPath(p) }

// validPkgPattern reports whether p is an import path, "path/..." or "C".
func validPkgPattern(p string) bool {
	return validImportPath(strings.TrimSuffix(p, "/..."))
}

// validDirPattern reports whether d is ".", "...", a module-relative dir or "dir/...".
func validDirPattern(d string) bool {
	return d == "." || d == "..." || validPath(strings.TrimSuffix(d, "/..."))
}

// splitSym splits "importpath.Name".
func splitSym(s string) (pkg, name string, ok bool) {
	dot := strings.LastIndexByte(s, '.')
	if dot < 0 || dot < strings.LastIndexByte(s, '/') {
		return "", "", false
	}
	pkg, name = s[:dot], s[dot+1:]
	return pkg, name, validImportPath(pkg) && token.IsIdentifier(name)
}

// validDirective reports whether d is a directive name as go/ast defines
// directives: "line", "extern", "export" or [a-z0-9]+:[a-z0-9] then non-space.
func validDirective(d string) bool {
	switch d {
	case "line", "extern", "export":
		return true
	}
	colon := strings.IndexByte(d, ':')
	if colon <= 0 || colon+1 >= len(d) {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		switch {
		case i == colon:
		case i < colon || i == colon+1:
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9') {
				return false
			}
		case c <= ' ' || c >= 0x7f:
			return false
		}
	}
	return true
}

// validExt reports whether e is a non-Go source extension like ".s".
func validExt(e string) bool {
	if len(e) < 2 || e[0] != '.' || e == ".go" {
		return false
	}
	for i := 1; i < len(e); i++ {
		if e[i] == '.' || !pathChar(e[i]) {
			return false
		}
	}
	return true
}
