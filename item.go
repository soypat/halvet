package halvet

import (
	"path"
	"slices"
	"strings"
)

// Item is one capability use: an import, a package-level symbol, a directive
// or a non-Go source file.
type Item struct {
	Kind ItemKind `json:"kind"`
	Pkg  string   `json:"pkg,omitempty"`  // Import path for ItemPkg/ItemSym.
	Name string   `json:"name,omitempty"` // Symbol, directive or file name.
}

// Matches reports whether m selects it. module is the go.mod module path.
func (m *Match) Matches(it Item, module string) bool {
	switch it.Kind {
	case ItemPkg, ItemSym:
		if m.AnyExternalPackage && isExternal(it.Pkg, module) {
			return true
		}
		for _, p := range m.Pkg {
			if matchPath(p, it.Pkg) {
				return true
			}
		}
		if it.Kind == ItemSym {
			for _, s := range m.Sym {
				if isSym(s, it.Pkg, it.Name) {
					return true
				}
			}
		}
	case ItemDirective:
		return slices.Contains(m.Directive, it.Name)
	case ItemFile:
		ext := path.Ext(it.Name)
		return ext != "" && slices.Contains(m.File, ext)
	}
	return false
}

// matchPath matches p against an exact path or "base/..." (base and descendants).
func matchPath(pattern, p string) bool {
	if base, ok := strings.CutSuffix(pattern, "/..."); ok {
		return p == base || hasPathPrefix(p, base)
	}
	return p == pattern
}

// hasPathPrefix reports whether p is strictly below dir.
func hasPathPrefix(p, dir string) bool {
	return len(p) > len(dir) && p[len(dir)] == '/' && p[:len(dir)] == dir
}

// isExternal reports whether import path p is neither "C", in module, nor
// stdlib (first element has no dot).
func isExternal(p, module string) bool {
	if p == "C" || module != "" && (p == module || hasPathPrefix(p, module)) {
		return false
	}
	first, _, _ := strings.Cut(p, "/")
	return strings.IndexByte(first, '.') >= 0
}

func isSym(s, pkg, name string) bool {
	return len(s) == len(pkg)+1+len(name) && s[len(pkg)] == '.' &&
		strings.HasPrefix(s, pkg) && strings.HasSuffix(s, name)
}
