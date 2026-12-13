package halvet

import (
	"cmp"
	"errors"
	"fmt"
	"go/parser"
	"go/scanner"
	"go/token"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// Vet vets the module rooted at fsys against rules. Pure: same inputs, same
// report. Errors only when the module or rules cannot be read at all.
func Vet(fsys fs.FS, rules *Rules) (*Report, error) {
	if rules == nil {
		return nil, errors.New("halvet: nil rules")
	}
	if err := rules.Validate(); err != nil {
		return nil, err
	}
	modData, err := fs.ReadFile(fsys, "go.mod")
	if err != nil {
		return nil, fmt.Errorf("halvet: %w", err)
	}
	mod, err := parseGoMod(modData)
	if err != nil {
		return nil, err
	}
	a := &analyzer{
		fsys: fsys, rules: rules, module: mod.module, fset: token.NewFileSet(),
		r: &Report{Version: reportVersion, Module: mod.module, Rules: rules.Digest(), Packages: []Package{}},
	}
	for _, req := range mod.dotless {
		a.r.Errors = append(a.r.Errors, Error{
			Pos: Pos{File: "go.mod", Line: req.line, Col: 1},
			Msg: fmt.Sprintf("required module %q has no dot in its first path element and would pass as standard library", req.path),
		})
	}
	if err := a.walk("."); err != nil {
		return nil, fmt.Errorf("halvet: %w", err)
	}
	a.parse()
	for _, p := range a.pkgs {
		a.vetPackage(p)
	}
	a.sort()
	return a.r, nil
}

type analyzer struct {
	fsys   fs.FS
	rules  *Rules
	module string
	fset   *token.FileSet
	pkgs   []*pkgInfo // Sorted by dir.
	r      *Report
}

// pkgInfo is a module dir holding .go files.
type pkgInfo struct {
	dir, path string
	name      string     // Package clause, for importers.
	files     []*srcFile // Sorted by name.
	other     []string   // Non-Go file names, sorted.
	applies   []int      // Indices of covering applies, config order.
	scanTests bool       // Some covering apply includes tests.
	excs      []*boundExc
}

// pair is a rule in force through an apply.
type pair struct {
	rule  *Rule
	apply string
}

// boundExc is an exception attached to its target.
type boundExc struct {
	e      Exception
	file   *srcFile // Holds the annotation.
	pos    Pos
	span   *span  // Decl target.
	target string // File target base name; span is nil.
	counts []int  // Covered uses per grant.
	uses   []UseCount
}

func (b *boundExc) cover(it Item) bool {
	for i, g := range b.e.Grants {
		if !grantCovers(g, it) {
			continue
		}
		b.counts[i]++
		if j := slices.IndexFunc(b.uses, func(u UseCount) bool { return u.Item == it }); j >= 0 {
			b.uses[j].Count++
		} else {
			b.uses = append(b.uses, UseCount{Item: it, Count: 1})
		}
		return true
	}
	return false
}

// walk collects packages, skipping what the go tool ignores: testdata,
// vendor, _ and . prefixed names, and nested modules.
func (a *analyzer) walk(dir string) error {
	ents, err := fs.ReadDir(a.fsys, dir)
	if err != nil {
		return err
	}
	p := &pkgInfo{dir: dir, path: a.module}
	if dir != "." {
		p.path += "/" + dir
	}
	var subdirs []string
	for _, e := range ents {
		name := e.Name()
		full := path.Join(dir, name)
		if name[0] == '.' || name[0] == '_' {
			continue
		}
		if e.IsDir() {
			if name == "testdata" || name == "vendor" {
				continue
			}
			if _, err := fs.Stat(a.fsys, path.Join(full, "go.mod")); err == nil {
				continue
			}
			subdirs = append(subdirs, full)
			continue
		}
		if !e.Type().IsRegular() {
			a.r.Errors = append(a.r.Errors, Error{Pos: Pos{File: full}, Msg: "not a regular file"})
			continue
		}
		if strings.HasSuffix(name, ".go") {
			p.files = append(p.files, &srcFile{pkg: p, path: full, name: name, test: strings.HasSuffix(name, "_test.go")})
		} else {
			p.other = append(p.other, name)
		}
	}
	if len(p.files) > 0 {
		a.pkgs = append(a.pkgs, p)
	}
	for _, sd := range subdirs {
		if err := a.walk(sd); err != nil {
			return err
		}
	}
	return nil
}

// parse parses every file, matches applies, then indexes files once all
// package names are known.
func (a *analyzer) parse() {
	slices.SortFunc(a.pkgs, func(x, y *pkgInfo) int { return strings.Compare(x.dir, y.dir) })
	for _, p := range a.pkgs {
		for _, sf := range p.files {
			a.parseFile(sf)
			if p.name == "" && sf.f != nil && !sf.test {
				p.name = sf.f.Name.Name
			}
		}
		for i := range a.rules.Apply {
			ap := &a.rules.Apply[i]
			if slices.ContainsFunc(ap.Dir, func(d string) bool { return matchDir(d, p.dir) }) {
				p.applies = append(p.applies, i)
				p.scanTests = p.scanTests || ap.IncludeTests
			}
		}
	}
	for _, p := range a.pkgs {
		for _, sf := range p.files {
			if sf.f != nil {
				a.index(sf)
			}
		}
		for _, sf := range p.files {
			if sf.f == nil || sf.scope != nil {
				continue
			}
			var names []string
			for _, o := range p.files {
				if o.f != nil && o.f.Name.Name == sf.f.Name.Name {
					names = declNames(names, o.f)
				}
			}
			slices.Sort(names)
			names = slices.Compact(names)
			for _, o := range p.files {
				if o.f != nil && o.f.Name.Name == sf.f.Name.Name {
					o.scope = names
				}
			}
		}
	}
}

func (a *analyzer) parseFile(sf *srcFile) {
	src, err := fs.ReadFile(a.fsys, sf.path)
	if err != nil {
		a.r.Errors = append(a.r.Errors, Error{Pos: Pos{File: sf.path}, Msg: err.Error()})
		return
	}
	sf.src = src
	f, err := parser.ParseFile(a.fset, sf.path, src, parser.ParseComments)
	if err != nil {
		e := Error{Pos: Pos{File: sf.path}, Msg: err.Error()}
		var el scanner.ErrorList
		if errors.As(err, &el) && len(el) > 0 {
			e = Error{Pos: Pos{File: sf.path, Line: el[0].Pos.Line, Col: el[0].Pos.Column}, Msg: el[0].Msg}
		}
		a.r.Errors = append(a.r.Errors, e)
		return
	}
	sf.f = f
}

func matchDir(pattern, dir string) bool {
	switch pattern {
	case "...":
		return true
	case ".":
		return dir == "."
	}
	return matchPath(pattern, dir)
}

func (a *analyzer) vetPackage(p *pkgInfo) {
	pkg := Package{Dir: p.dir, Path: p.path}
	for _, i := range p.applies {
		pkg.Applies = append(pkg.Applies, a.rules.Apply[i].Name)
	}
	a.r.Packages = append(a.r.Packages, pkg)
	if len(p.applies) == 0 {
		pos := Pos{File: p.files[0].path, Line: 1, Col: 1}
		if f := p.files[0].f; f != nil {
			pos = a.pos(f.Package)
		}
		a.find(Finding{Kind: FindUncovered, Dir: p.dir, Pos: pos})
		return
	}
	var code, test []pair
	for _, i := range p.applies {
		ap := &a.rules.Apply[i]
		for _, name := range ap.Rules {
			pr := pair{rule: &a.rules.Rules[a.rules.ruleIndex(name)], apply: ap.Name}
			code = append(code, pr)
			if ap.IncludeTests {
				test = append(test, pr)
			}
		}
	}
	var uses []use
	for _, sf := range p.files {
		if sf.f == nil || sf.test && !p.scanTests {
			continue
		}
		uses = a.fileUses(uses, sf)
		a.bind(p, sf)
	}
	for _, name := range p.other {
		uses = append(uses, use{
			item: Item{Kind: ItemFile, Name: name}, fileName: name,
			pos: Pos{File: path.Join(p.dir, name), Line: 1, Col: 1},
		})
	}
	for i := range uses {
		u := &uses[i]
		pairs := code
		if u.test {
			pairs = test
		}
		a.evaluate(p, u, pairs)
	}
	for _, b := range p.excs {
		pairs := code
		if b.file.test {
			pairs = test
		}
		a.checkException(p, b, pairs)
	}
}

// evaluate reports u if a ban matches, or a prohibit matches with neither its
// rule's allow nor an exception covering u.
func (a *analyzer) evaluate(p *pkgInfo, u *use, pairs []pair) {
	f := Finding{Dir: p.dir, Decl: u.decl(), Pos: u.pos, Item: &u.item}
	for _, pr := range pairs {
		if a.denies(&pr.rule.Ban, u) {
			f.Kind, f.Rule, f.Apply = FindBanned, pr.rule.Name, pr.apply
			a.find(f)
			return
		}
	}
	for _, pr := range pairs {
		if !a.denies(&pr.rule.Prohibit, u) || pr.rule.Allow.Matches(u.item, a.module) {
			continue
		}
		if b := p.exceptionFor(u); b != nil && b.cover(u.item) {
			return
		}
		f.Kind, f.Rule, f.Apply = FindProhibited, pr.rule.Name, pr.apply
		a.find(f)
		return
	}
}

// denies reports whether deny list m matches u. A dot import stands for every
// symbol of its package, so symbol patterns of that package match it too.
func (a *analyzer) denies(m *Match, u *use) bool {
	if m.Matches(u.item, a.module) {
		return true
	}
	if u.dot {
		for _, s := range m.Sym {
			if pkg, _, ok := splitSym(s); ok && pkg == u.item.Pkg {
				return true
			}
		}
	}
	return false
}

func (p *pkgInfo) exceptionFor(u *use) *boundExc {
	if u.span != nil {
		return u.span.exc
	}
	for _, b := range p.excs {
		if b.span == nil && b.target == u.fileName {
			return b
		}
	}
	return nil
}

// bind attaches sf's annotations to their targets. Annotations that do not
// parse, sit outside a target's doc, name another target, or repeat one are
// findings.
func (a *analyzer) bind(p *pkgInfo, sf *srcFile) {
	for _, g := range sf.f.Comments {
		for _, c := range g.List {
			if !strings.HasPrefix(c.Text, "//halvet:") {
				continue
			}
			pos := a.pos(c.Pos())
			e, err := ParseException(c.Text)
			if err != nil {
				a.find(Finding{Kind: FindExceptionMalformed, Dir: p.dir, Pos: pos})
				continue
			}
			b := &boundExc{e: e, file: sf, pos: pos, counts: make([]int, len(e.Grants))}
			if name, ok := strings.CutPrefix(e.Target, fileTarget); ok {
				if g == sf.f.Doc && p.hasFile(name) && !slices.ContainsFunc(p.excs, func(o *boundExc) bool { return o.span == nil && o.target == name }) {
					b.target = name
					p.excs = append(p.excs, b)
					continue
				}
			} else if s := sf.spanWithDoc(g); s != nil && s.name == e.Target && s.exc == nil {
				b.span, s.exc = s, b
				p.excs = append(p.excs, b)
				continue
			}
			a.find(Finding{Kind: FindExceptionMisplaced, Dir: p.dir, Decl: e.Target, Pos: pos})
		}
	}
}

func (p *pkgInfo) hasFile(name string) bool {
	return slices.Contains(p.other, name) || slices.ContainsFunc(p.files, func(sf *srcFile) bool { return sf.name == name })
}

// checkException reports a stale hash and grants that are banned or cover no
// prohibited use, then inventories b.
func (a *analyzer) checkException(p *pkgInfo, b *boundExc, pairs []pair) {
	if got := a.targetHash(p, b); got != b.e.Hash {
		want := b.e.Hash
		a.find(Finding{Kind: FindExceptionStale, Dir: p.dir, Decl: b.e.Target, Pos: b.pos, Want: &want, Got: &got})
	}
	for i := range b.e.Grants {
		g := &b.e.Grants[i]
		f := Finding{Dir: p.dir, Decl: b.e.Target, Pos: b.pos, Item: g}
		if j := slices.IndexFunc(pairs, func(pr pair) bool { return pr.rule.Ban.Matches(*g, a.module) }); j >= 0 {
			f.Kind, f.Rule, f.Apply = FindExceptionBanned, pairs[j].rule.Name, pairs[j].apply
			a.find(f)
		} else if b.counts[i] == 0 {
			f.Kind = FindExceptionUnused
			a.find(f)
		}
	}
	slices.SortFunc(b.uses, func(x, y UseCount) int { return cmpItem(x.Item, y.Item) })
	a.r.Exceptions = append(a.r.Exceptions, ExceptionRecord{
		Dir: p.dir, File: b.file.path, Target: b.e.Target, Grants: b.e.Grants, Hash: b.e.Hash,
		Uses: b.uses, Reach: a.reach(p, b),
	})
}

// targetHash hashes a decl's tokens, a Go file's tokens or a file's bytes.
func (a *analyzer) targetHash(p *pkgInfo, b *boundExc) Hash {
	if b.span != nil {
		tf := a.fset.File(b.span.node.Pos())
		return hashGo(b.file.src[tf.Offset(b.span.node.Pos()):tf.Offset(b.span.node.End())])
	}
	for _, sf := range p.files {
		if sf.name == b.target {
			return hashGo(sf.src)
		}
	}
	data, err := fs.ReadFile(a.fsys, path.Join(p.dir, b.target))
	if err != nil {
		return Hash{} // Unreadable: never matches a blessed hash.
	}
	return hashBytes(data)
}

// reach lists in-module decls referencing b's decl target, depth 1. A method
// is reached through its receiver type.
func (a *analyzer) reach(p *pkgInfo, b *boundExc) []Ref {
	if b.span == nil {
		return nil
	}
	name, declPos := b.e.Target, b.span.namePos
	if recv, _, ok := strings.Cut(b.e.Target, "."); ok {
		name, declPos = recv, token.NoPos
		for _, sf := range p.files {
			for i := range sf.spans {
				if sf.spans[i].name == recv {
					declPos = sf.spans[i].namePos
				}
			}
		}
	}
	var refs []Ref
	for _, q := range a.pkgs {
		for _, sf := range q.files {
			if sf.f == nil || sf.test && !q.scanTests {
				continue
			}
			importAs := ""
			if q != p {
				if importAs = sf.importNameOf(p.path); importAs == "" {
					continue
				}
			}
			for i := range sf.spans {
				s := &sf.spans[i]
				if s != b.span && s.refers(name, declPos, importAs) {
					refs = append(refs, Ref{Dir: q.dir, File: sf.path, Decl: s.name})
				}
			}
		}
	}
	slices.SortFunc(refs, func(x, y Ref) int {
		return cmp.Or(strings.Compare(x.Dir, y.Dir), strings.Compare(x.File, y.File), strings.Compare(x.Decl, y.Decl))
	})
	return slices.Compact(refs)
}

// pos ignores //line directives: positions name the vetted file.
func (a *analyzer) pos(p token.Pos) Pos {
	pp := a.fset.PositionFor(p, false)
	return Pos{File: pp.Filename, Line: pp.Line, Col: pp.Column}
}

func (a *analyzer) find(f Finding) {
	if f.Item != nil {
		it := *f.Item
		f.Item = &it
	}
	a.r.Findings = append(a.r.Findings, f)
}

func (a *analyzer) sort() {
	slices.SortFunc(a.r.Findings, func(x, y Finding) int {
		c := cmp.Or(cmpPos(x.Pos, y.Pos), cmp.Compare(x.Kind, y.Kind), strings.Compare(x.Decl, y.Decl))
		if c != 0 || x.Item == nil || y.Item == nil {
			return c
		}
		return cmpItem(*x.Item, *y.Item)
	})
	slices.SortFunc(a.r.Errors, func(x, y Error) int {
		return cmp.Or(cmpPos(x.Pos, y.Pos), strings.Compare(x.Msg, y.Msg))
	})
	slices.SortFunc(a.r.Exceptions, func(x, y ExceptionRecord) int {
		return cmp.Or(strings.Compare(x.Dir, y.Dir), strings.Compare(x.File, y.File), strings.Compare(x.Target, y.Target))
	})
}

func cmpPos(x, y Pos) int {
	return cmp.Or(strings.Compare(x.File, y.File), cmp.Compare(x.Line, y.Line), cmp.Compare(x.Col, y.Col))
}

func cmpItem(x, y Item) int {
	return cmp.Or(cmp.Compare(x.Kind, y.Kind), strings.Compare(x.Pkg, y.Pkg), strings.Compare(x.Name, y.Name))
}
