package halvet

import (
	"go/ast"
	"go/token"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// srcFile is one .go file of a package.
type srcFile struct {
	pkg     *pkgInfo
	path    string // Module-relative.
	name    string // Base name.
	test    bool
	src     []byte
	f       *ast.File // Nil if unparsable.
	imports []importName
	spans   []span
	scope   []string // Sorted package-level names of f's package.
}

// importName binds a file's import name to its path. guessed: name assumed
// from the path of a package halvet cannot read.
type importName struct {
	name, path string
	guessed    bool
}

// span is a top-level decl, or a spec of a grouped decl: what exceptions
// target and uses are attributed to.
type span struct {
	name       string
	node       ast.Node // Hashed and inspected; excludes doc.
	start, end token.Pos
	doc        *ast.CommentGroup
	namePos    token.Pos
	exc        *boundExc
}

// use is one occurrence of an item in a package.
type use struct {
	item     Item
	dot      bool // Dot import: stands for every symbol of item.Pkg.
	pos      Pos
	span     *span  // Nil: file scope.
	fileName string // Base name of the file holding the use.
	test     bool
}

func (u *use) decl() string {
	if u.span == nil {
		return ""
	}
	return u.span.name
}

// index builds sf's import names and spans. Needs every package's name.
func (a *analyzer) index(sf *srcFile) {
	for _, im := range sf.f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			continue // Rejected by the parser.
		}
		switch {
		case im.Name != nil && (im.Name.Name == "_" || im.Name.Name == "."):
		case im.Name != nil:
			sf.imports = append(sf.imports, importName{name: im.Name.Name, path: p})
		case p == "C":
			sf.imports = append(sf.imports, importName{name: "C", path: p})
		default:
			name, guessed := a.importName(p)
			sf.imports = append(sf.imports, importName{name: name, path: p, guessed: guessed})
		}
	}
	for _, d := range sf.f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				name = recvName(d.Recv.List[0].Type) + "." + name
			}
			sf.spans = append(sf.spans, newSpan(name, d, d.Doc, d.Name.Pos()))
		case *ast.GenDecl:
			if d.Tok == token.IMPORT {
				continue
			}
			if !d.Lparen.IsValid() && len(d.Specs) == 1 {
				name, pos := specName(d.Specs[0])
				sf.spans = append(sf.spans, newSpan(name, d, d.Doc, pos))
				continue
			}
			for _, s := range d.Specs {
				name, pos := specName(s)
				sf.spans = append(sf.spans, newSpan(name, s, specDoc(s), pos))
			}
		}
	}
}

func newSpan(name string, n ast.Node, doc *ast.CommentGroup, namePos token.Pos) span {
	s := span{name: name, node: n, start: n.Pos(), end: n.End(), doc: doc, namePos: namePos}
	if doc != nil {
		s.start = doc.Pos()
	}
	return s
}

// importName names import path p: the package clause for module packages,
// else assumed from the path. guessed reports an external package.
func (a *analyzer) importName(p string) (name string, guessed bool) {
	if p == a.module || hasPathPrefix(p, a.module) {
		dir := "."
		if p != a.module {
			dir = p[len(a.module)+1:]
		}
		if i, ok := slices.BinarySearchFunc(a.pkgs, dir, cmpPkgDir); ok && a.pkgs[i].name != "" {
			return a.pkgs[i].name, false
		}
		return assumedName(p), true
	}
	return assumedName(p), isExternal(p, a.module)
}

func cmpPkgDir(p *pkgInfo, dir string) int { return strings.Compare(p.dir, dir) }

// assumedName is the conventional package name of import path p.
func assumedName(p string) string {
	base := path.Base(p)
	if len(base) > 1 && base[0] == 'v' && strings.Trim(base[1:], "0123456789") == "" {
		if d := path.Dir(p); d != "." {
			base = path.Base(d)
		}
	}
	base = strings.TrimPrefix(base, "go-")
	if i := strings.IndexFunc(base, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_'
	}); i >= 0 {
		base = base[:i]
	}
	return base
}

func recvName(t ast.Expr) string {
	for {
		switch e := t.(type) {
		case *ast.StarExpr:
			t = e.X
		case *ast.ParenExpr:
			t = e.X
		case *ast.IndexExpr:
			t = e.X
		case *ast.IndexListExpr:
			t = e.X
		case *ast.Ident:
			return e.Name
		default:
			return "_"
		}
	}
}

func specName(s ast.Spec) (string, token.Pos) {
	switch s := s.(type) {
	case *ast.ValueSpec:
		return s.Names[0].Name, s.Names[0].Pos()
	case *ast.TypeSpec:
		return s.Name.Name, s.Name.Pos()
	}
	return "_", s.Pos()
}

func specDoc(s ast.Spec) *ast.CommentGroup {
	switch s := s.(type) {
	case *ast.ValueSpec:
		return s.Doc
	case *ast.TypeSpec:
		return s.Doc
	}
	return nil
}

// declNames appends f's package-level names.
func declNames(dst []string, f *ast.File) []string {
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil {
				dst = append(dst, d.Name.Name)
			}
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.ValueSpec:
					for _, n := range s.Names {
						dst = append(dst, n.Name)
					}
				case *ast.TypeSpec:
					dst = append(dst, s.Name.Name)
				}
			}
		}
	}
	return dst
}

// resolve returns the import paths selector base x may name: its import, or
// every guessed import when x matches no import nor package-level name.
func (sf *srcFile) resolve(x string) []string {
	for _, im := range sf.imports {
		if im.name == x {
			return []string{im.path}
		}
	}
	if _, ok := slices.BinarySearch(sf.scope, x); ok {
		return nil
	}
	var paths []string
	for _, im := range sf.imports {
		if im.guessed {
			paths = append(paths, im.path)
		}
	}
	return paths
}

func (sf *srcFile) importNameOf(p string) string {
	for _, im := range sf.imports {
		if im.path == p {
			return im.name
		}
	}
	return ""
}

func (sf *srcFile) spanAt(pos token.Pos) *span {
	for i := range sf.spans {
		if sf.spans[i].start <= pos && pos < sf.spans[i].end {
			return &sf.spans[i]
		}
	}
	return nil
}

func (sf *srcFile) spanWithDoc(g *ast.CommentGroup) *span {
	for i := range sf.spans {
		if sf.spans[i].doc == g {
			return &sf.spans[i]
		}
	}
	return nil
}

// fileUses appends sf's uses: blank, dot and cgo imports, selectors on
// imports, and directives.
func (a *analyzer) fileUses(dst []use, sf *srcFile) []use {
	at := func(pos token.Pos, it Item, s *span) use {
		return use{item: it, pos: a.pos(pos), span: s, fileName: sf.name, test: sf.test}
	}
	for _, im := range sf.f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			continue
		}
		dot := im.Name != nil && im.Name.Name == "."
		if p == "C" || dot || im.Name != nil && im.Name.Name == "_" {
			u := at(im.Pos(), Item{Kind: ItemPkg, Pkg: p}, nil)
			u.dot = dot
			dst = append(dst, u)
		}
	}
	for i := range sf.spans {
		s := &sf.spans[i]
		ast.Inspect(s.node, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			x, ok := sel.X.(*ast.Ident)
			if !ok || x.Obj != nil {
				return true // Not a package: local or same-file declaration.
			}
			for _, p := range sf.resolve(x.Name) {
				dst = append(dst, at(x.Pos(), Item{Kind: ItemSym, Pkg: p, Name: sel.Sel.Name}, s))
			}
			return true
		})
	}
	for _, g := range sf.f.Comments {
		for _, c := range g.List {
			if name, ok := directiveName(c.Text); ok {
				dst = append(dst, at(c.Pos(), Item{Kind: ItemDirective, Name: name}, sf.spanAt(c.Pos())))
			}
		}
	}
	return dst
}

// directiveName returns the name of a directive comment as go/ast defines
// directives.
func directiveName(text string) (string, bool) {
	rest, ok := strings.CutPrefix(text, "//")
	if !ok {
		return "", false
	}
	name := rest
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		name = rest[:i]
	}
	switch name {
	case "line", "extern", "export":
		return name, len(name) < len(rest)
	}
	return name, validDirective(name)
}

// refers reports whether s references the package-level name declared at
// declPos: by identifier in-package (importAs empty), else as importAs.name.
func (s *span) refers(name string, declPos token.Pos, importAs string) bool {
	found := false
	var visit func(ast.Node) bool
	visit = func(n ast.Node) bool {
		if found {
			return false
		}
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if importAs != "" {
				x, ok := n.X.(*ast.Ident)
				found = ok && x.Obj == nil && x.Name == importAs && n.Sel.Name == name
				return !found
			}
			ast.Inspect(n.X, visit) // Sel names a field or method, not name.
			return false
		case *ast.Ident:
			found = importAs == "" && n.Name == name && n.Pos() != declPos && n.Pos() != s.namePos &&
				(n.Obj == nil || n.Obj.Pos() == declPos)
		}
		return !found
	}
	ast.Inspect(s.node, visit)
	return found
}
