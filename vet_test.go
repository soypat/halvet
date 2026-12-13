package halvet_test

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/soypat/halvet"
)

// finding is the position-free identity of a halvet.Finding.
type finding struct {
	Kind halvet.FindKind
	File string
	Decl string
	Item halvet.Item
}

func (f finding) String() string {
	return fmt.Sprintf("%s %s decl=%q item=%v", f.Kind, f.File, f.Decl, f.Item)
}

func banned(file, decl string, it halvet.Item) finding {
	return finding{Kind: halvet.FindBanned, File: file, Decl: decl, Item: it}
}

func prohibited(file, decl string, it halvet.Item) finding {
	return finding{Kind: halvet.FindProhibited, File: file, Decl: decl, Item: it}
}

func uncovered(file string) finding { return finding{Kind: halvet.FindUncovered, File: file} }

func stale(file, target string) finding {
	return finding{Kind: halvet.FindExceptionStale, File: file, Decl: target}
}

func unusedGrant(file, target string, grant halvet.Item) finding {
	return finding{Kind: halvet.FindExceptionUnused, File: file, Decl: target, Item: grant}
}

func bannedGrant(file, target string, grant halvet.Item) finding {
	return finding{Kind: halvet.FindExceptionBanned, File: file, Decl: target, Item: grant}
}

func misplaced(file, target string) finding {
	return finding{Kind: halvet.FindExceptionMisplaced, File: file, Decl: target}
}

func malformed(file string) finding { return finding{Kind: halvet.FindExceptionMalformed, File: file} }

// excInv is the part of a halvet.ExceptionRecord rows assert on.
type excInv struct {
	Target string
	Uses   []halvet.UseCount
	Reach  []halvet.Ref
}

func uses(it halvet.Item, n int) halvet.UseCount { return halvet.UseCount{Item: it, Count: n} }

func ref(dir, file, decl string) halvet.Ref { return halvet.Ref{Dir: dir, File: file, Decl: decl} }

// vetCase vets a testdata module and checks the report entries under dir.
type vetCase struct {
	name    string
	root    string         // Module under testdata; "" is "project".
	mem     fstest.MapFS   // Module in memory instead, for sources gofmt rejects.
	dir     string         // Report filter: "x", "x/..." or "...".
	rules   []halvet.Rule  // Applied to the whole module.
	tests   bool           // The whole-module apply includes _test.go files.
	applies []halvet.Apply // Replace the whole-module apply.

	want       []finding        // Findings under dir in any order; nil means none.
	wantSrcErr []string         // Files under dir with Report.Errors; nil means none.
	wantExc    []excInv         // Exceptions under dir in report order; nil skips the check.
	wantPkgs   []halvet.Package // Packages under dir in report order; nil skips the check.
	wantErr    bool             // Vet itself fails.
}

func TestVet(t *testing.T) {
	var (
		osGetenv       = itemSym("os", "Getenv")
		osExit         = itemSym("os", "Exit")
		unsafePointer  = itemSym("unsafe", "Pointer")
		unsafeString   = itemSym("unsafe", "String")
		unsafeSlice    = itemSym("unsafe", "SliceData")
		banOS          = rule("r", pkgs("os"), none, none)
		prohibitUnsafe = rule("r", none, pkgs("unsafe"), none)
		anyExternal    = halvet.Match{AnyExternalPackage: true}
		project        = func(dir string) string { return "example.com/project/" + dir }
	)
	// osuseCode is every use of os in osuse's non-test files.
	osuseCode := []finding{
		banned("osuse/aliasedimport.go", "AliasedLookup", osGetenv),
		banned("osuse/buildtagwindows.go", "WindowsTemp", osGetenv),
		banned("osuse/exit.go", "Quit", osExit),
		banned("osuse/getenvtwice.go", "Lookup", osGetenv),
		banned("osuse/getenvtwice.go", "Lookup", osGetenv),
		banned("osuse/groupedvar.go", "Home", osGetenv),
		banned("osuse/linedirective.go", "Generated", osGetenv),
		banned("osuse/methoddecl.go", "Conn.Dial", osGetenv),
		banned("osuse/methoddecl.go", "Box.Get", osGetenv),
		banned("osuse/shadowedimport.go", "Args", itemSym("os", "Args")),
		banned("osuse/typereference.go", "Stdout", itemSym("os", "File")),
		banned("osuse/typereference.go", "Logger", itemSym("os", "File")),
	}
	// unsafeuse is every use of unsafe in package unsafeuse, reported by kind.
	unsafeuse := func(kind func(file, decl string, it halvet.Item) finding) []finding {
		return []finding{
			kind("unsafeuse/unsafeimportunderscore.go", "", itemPkg("unsafe")),
			kind("unsafeuse/unsafeptr.go", "Peek", unsafePointer),
			kind("unsafeuse/unsafestring.go", "BytesToString", unsafeString),
			kind("unsafeuse/unsafestring.go", "BytesToString", unsafeSlice),
		}
	}
	tests := []vetCase{
		// Use detection and attribution.
		{
			name:  "clean",
			dir:   "clean",
			rules: []halvet.Rule{banOS},
		},
		{
			name:  "uses attributed to decls",
			dir:   "osuse",
			rules: []halvet.Rule{banOS},
			want:  osuseCode,
		},
		{
			name:  "include tests",
			dir:   "osuse",
			rules: []halvet.Rule{banOS},
			tests: true,
			want:  append(slices.Clone(osuseCode), banned("osuse/testonly_test.go", "TestMain", osExit)),
		},
		{
			name: "include tests per apply",
			dir:  "osuse",
			rules: []halvet.Rule{
				rule("noexit", syms("os.Exit"), none, none),
				rule("nonet", pkgs("net"), none, none),
			},
			applies: []halvet.Apply{testsToo(apply("tests", "...", "nonet")), apply("code", "...", "noexit")},
			want: []finding{
				banned("osuse/exit.go", "Quit", osExit),
				banned("osuse/testonly_test.go", "TestDial", itemSym("net", "Dial")),
			},
		},
		{
			name:  "blank import",
			dir:   "importforms",
			rules: []halvet.Rule{rule("r", pkgs("net/http/..."), none, none)},
			want:  []finding{banned("importforms/blankimportpprof.go", "", itemPkg("net/http/pprof"))},
		},
		{
			name:  "dot import matches sym rule",
			dir:   "importforms",
			rules: []halvet.Rule{rule("r", syms("os.Getenv"), none, none)},
			want:  []finding{banned("importforms/dotimportos.go", "", itemPkg("os"))},
		},
		{
			name:  "cgo import and use",
			dir:   "importforms",
			rules: []halvet.Rule{rule("r", pkgs("C"), none, none)},
			want: []finding{
				banned("importforms/cgoimport.go", "", itemPkg("C")),
				banned("importforms/cgoimport.go", "Free", itemSym("C", "free")),
			},
		},
		{
			name:  "directive in decl doc or detached",
			dir:   "directives",
			rules: []halvet.Rule{rule("r", directives("go:linkname"), none, none)},
			want: []finding{
				banned("directives/linknamedoc.go", "nanotime", itemDirective("go:linkname")),
				banned("directives/linknamedetached.go", "", itemDirective("go:linkname")),
			},
		},
		{
			name:  "directive on var",
			dir:   "directives",
			rules: []halvet.Rule{rule("r", directives("go:embed"), none, none)},
			want:  []finding{banned("directives/embedfile.go", "embedded", itemDirective("go:embed"))},
		},
		{
			name:  "directive in body",
			dir:   "directives",
			rules: []halvet.Rule{rule("r", directives("nolint:errcheck"), none, none)},
			want:  []finding{banned("directives/lintinbody.go", "Close", itemDirective("nolint:errcheck"))},
		},
		{
			name:  "line directive",
			dir:   "osuse",
			rules: []halvet.Rule{rule("r", directives("line"), none, none)},
			want:  []finding{banned("osuse/linedirective.go", "Generated", itemDirective("line"))},
		},
		{
			name:  "non-Go file",
			dir:   "asm",
			rules: []halvet.Rule{rule("r", exts(".s"), none, none)},
			want:  []finding{banned("asm/add_amd64.s", "", itemFile("add_amd64.s"))},
		},
		{
			name:  "any external package",
			dir:   "external",
			rules: []halvet.Rule{rule("r", anyExternal, none, none)},
			want: []finding{
				banned("external/unixgetpid.go", "Pid", itemSym("golang.org/x/sys/unix", "Getpid")),
				// Package example.org/evil declares package fine.
				banned("external/renamedpackage.go", "Fine", itemSym("example.org/evil", "Do")),
				// Module package hash/compact declares package hash.
				banned("external/modulerenamed.go", "Renamed", itemSym("golang.org/x/sys/unix", "Getpid")),
				// Limits is a package-level var of another file, not a package.
				banned("external/otherfilevar.go", "Pagesize", itemSym("golang.org/x/sys/unix", "Getpagesize")),
			},
		},

		// Rule evaluation. exception/scoped excepts its own Peek, not unsafeuse's.
		{
			name:  "prohibited without exception",
			dir:   "unsafeuse",
			rules: []halvet.Rule{prohibitUnsafe},
			want:  unsafeuse(prohibited),
		},
		{
			name:  "allow lifts prohibit of same rule",
			dir:   "unsafeuse",
			rules: []halvet.Rule{rule("r", none, pkgs("unsafe"), syms("unsafe.String"))},
			want: []finding{
				prohibited("unsafeuse/unsafeimportunderscore.go", "", itemPkg("unsafe")),
				prohibited("unsafeuse/unsafeptr.go", "Peek", unsafePointer),
				prohibited("unsafeuse/unsafestring.go", "BytesToString", unsafeSlice),
			},
		},
		{
			name:  "allow does not lift other rule",
			dir:   "unsafeuse",
			rules: []halvet.Rule{rule("strict", none, pkgs("unsafe"), none), rule("lax", none, pkgs("unsafe"), pkgs("unsafe"))},
			want:  unsafeuse(prohibited),
		},
		{
			name:  "allow does not lift ban",
			dir:   "unsafeuse",
			rules: []halvet.Rule{rule("r", pkgs("unsafe"), none, pkgs("unsafe"))},
			want:  unsafeuse(banned),
		},
		{
			name:  "ban beats prohibit",
			dir:   "unsafeuse",
			rules: []halvet.Rule{rule("soft", none, pkgs("unsafe"), none), rule("hard", pkgs("unsafe"), none, none)},
			want:  unsafeuse(banned),
		},

		// Coverage.
		{
			name:    "exact dir does not cover subdirs",
			dir:     "coverage/...",
			rules:   []halvet.Rule{banOS},
			applies: []halvet.Apply{apply("exact", "coverage/covered", "r")},
			want: []finding{
				uncovered("coverage/covered/sub/sub.go"),
				uncovered("coverage/uncovered/uncovered.go"),
			},
			wantPkgs: []halvet.Package{
				{Dir: "coverage/covered", Path: project("coverage/covered"), Applies: []string{"exact"}},
				{Dir: "coverage/covered/sub", Path: project("coverage/covered/sub")},
				{Dir: "coverage/uncovered", Path: project("coverage/uncovered")},
			},
		},
		{
			name:    "applies by dir in config order",
			dir:     "coverage/...",
			rules:   []halvet.Rule{banOS},
			applies: []halvet.Apply{apply("all", "...", "r"), apply("tree", "coverage/covered/...", "r")},
			wantPkgs: []halvet.Package{
				{Dir: "coverage/covered", Path: project("coverage/covered"), Applies: []string{"all", "tree"}},
				{Dir: "coverage/covered/sub", Path: project("coverage/covered/sub"), Applies: []string{"all", "tree"}},
				{Dir: "coverage/uncovered", Path: project("coverage/uncovered"), Applies: []string{"all"}},
			},
		},
		{
			name:     "skipped dirs",
			dir:      "skipped/...",
			rules:    []halvet.Rule{banOS},
			wantPkgs: []halvet.Package{{Dir: "skipped", Path: project("skipped"), Applies: []string{"all"}}},
		},

		// Exceptions. Fixture hashes were blessed from Vet's output.
		{
			// The stale annotation in bytestostring_test.go is not vetted.
			name:  "exception covers prohibited uses",
			dir:   "exception/valid",
			rules: []halvet.Rule{prohibitUnsafe},
			wantExc: []excInv{{Target: "BytesToString", Uses: []halvet.UseCount{
				uses(unsafeSlice, 1),
				uses(unsafeString, 1),
			}}},
		},
		{
			name:  "exception stale",
			dir:   "exception/stale",
			rules: []halvet.Rule{prohibitUnsafe},
			want:  []finding{stale("exception/stale/peek.go", "Peek")},
		},
		{
			name:  "exception scoped to its decl",
			dir:   "exception/scoped",
			rules: []halvet.Rule{prohibitUnsafe},
			want:  []finding{prohibited("exception/scoped/poke.go", "Poke", unsafePointer)},
		},
		{
			name:  "exception on one init only",
			dir:   "exception/inits",
			rules: []halvet.Rule{prohibitUnsafe},
			want:  []finding{prohibited("exception/inits/inits.go", "init", itemSym("unsafe", "Alignof"))},
		},
		{
			name:  "exception on grouped spec",
			dir:   "exception/groupedspec",
			rules: []halvet.Rule{rule("r", none, pkgs("os"), none)},
			want:  []finding{prohibited("exception/groupedspec/env.go", "User", osGetenv)},
		},
		{
			name:  "exception unused grants",
			dir:   "exception/unusedgrants",
			rules: []halvet.Rule{prohibitUnsafe},
			want: []finding{
				unusedGrant("exception/unusedgrants/upper.go", "Upper", itemPkg("os")),
				unusedGrant("exception/unusedgrants/upper.go", "Upper", itemSym("strings", "ToUpper")),
			},
		},
		{
			name:  "exception cannot lift ban",
			dir:   "exception/bannedgrant",
			rules: []halvet.Rule{banOS},
			want: []finding{
				banned("exception/bannedgrant/getenv.go", "Lookup", osGetenv),
				bannedGrant("exception/bannedgrant/getenv.go", "Lookup", osGetenv),
			},
		},
		{
			name:  "exception misplaced or malformed",
			dir:   "exception/misplaced",
			rules: []halvet.Rule{prohibitUnsafe},
			want: []finding{
				misplaced("exception/misplaced/detached.go", "Detached"),
				prohibited("exception/misplaced/detached.go", "Detached", unsafePointer),
				misplaced("exception/misplaced/duplicated.go", "Duplicated"),
				malformed("exception/misplaced/malformedhash.go"),
				prohibited("exception/misplaced/malformedhash.go", "MalformedHash", unsafePointer),
				misplaced("exception/misplaced/targetmismatch.go", "Other"),
				prohibited("exception/misplaced/targetmismatch.go", "Mismatch", unsafePointer),
				malformed("exception/misplaced/typodirective.go"),
				prohibited("exception/misplaced/typodirective.go", "Typo", unsafePointer),
			},
		},
		{
			name:  "exception file target",
			dir:   "exception/filetarget",
			rules: []halvet.Rule{rule("r", none, halvet.Match{Pkg: []string{"unsafe"}, Directive: []string{"go:linkname"}}, none)},
			want:  []finding{prohibited("exception/filetarget/unexcepted.go", "", itemPkg("unsafe"))},
			wantExc: []excInv{
				{Target: "UseNetdev", Uses: []halvet.UseCount{uses(itemDirective("go:linkname"), 1)}},
				{Target: "file:netdev.go", Uses: []halvet.UseCount{uses(itemPkg("unsafe"), 1)}},
			},
		},
		{
			name:  "exception file target stale on Go edit",
			dir:   "exception/filetargetedited",
			rules: []halvet.Rule{rule("r", none, halvet.Match{Pkg: []string{"unsafe"}, Directive: []string{"go:linkname"}}, none)},
			want:  []finding{stale("exception/filetargetedited/netdev.go", "file:netdev.go")},
		},
		{
			name:  "exception file target for non-Go file",
			dir:   "exception/filetargetasm",
			rules: []halvet.Rule{rule("r", none, exts(".s"), none)},
			wantExc: []excInv{
				{Target: "file:add_amd64.s", Uses: []halvet.UseCount{uses(itemFile("add_amd64.s"), 1)}},
			},
		},
		{
			name:  "exception file target stale on bytes",
			dir:   "exception/filetargetasmedited",
			rules: []halvet.Rule{rule("r", none, exts(".s"), none)},
			want:  []finding{stale("exception/filetargetasmedited/add.go", "file:add_amd64.s")},
		},
		{
			name:  "exception file target misplaced",
			dir:   "exception/filetargetmisplaced",
			rules: []halvet.Rule{prohibitUnsafe},
			want: []finding{
				misplaced("exception/filetargetmisplaced/duplicated.go", "file:duplicated.go"),
				misplaced("exception/filetargetmisplaced/target.go", "file:missing.s"),
				misplaced("exception/filetargetmisplaced/target.go", "file:target.go"),
			},
		},
		{
			// compact and split are blessed; spread, edited and merged carry
			// their hashes.
			name:  "hash ignores layout, not code or statements",
			dir:   "hash/...",
			rules: []halvet.Rule{prohibitUnsafe},
			want: []finding{
				stale("hash/edited/s.go", "S"),
				stale("hash/merged/s.go", "S"),
			},
		},
		{
			name:  "reach",
			dir:   "reach/...",
			rules: []halvet.Rule{prohibitUnsafe},
			wantExc: []excInv{
				{
					Target: "Conn.Addr",
					Uses:   []halvet.UseCount{uses(unsafePointer, 1)},
					Reach:  []halvet.Ref{ref("reach/user", "reach/user/user.go", "W")},
				},
				{
					Target: "S",
					Uses:   []halvet.UseCount{uses(unsafePointer, 1)},
					Reach:  []halvet.Ref{ref("reach/core", "reach/core/caller.go", "T"), ref("reach/user", "reach/user/user.go", "U")},
				},
			},
		},

		// Fail closed.
		{
			name: "parse error",
			mem: fstest.MapFS{
				"go.mod":    {Data: []byte("module example.com/m\n\ngo 1.24\n")},
				"a/bad.go":  {Data: []byte("package a\n\nfunc {\n")},
				"a/good.go": {Data: []byte("package a\n\nimport \"os\"\n\nfunc F() string { return os.Getenv(\"A\") }\n")},
			},
			dir:        "...",
			rules:      []halvet.Rule{banOS},
			want:       []finding{banned("a/good.go", "F", osGetenv)},
			wantSrcErr: []string{"a/bad.go"},
		},
		{
			// evil passes for standard library, so the external rule misses it.
			name:       "dotless required module",
			root:       "dotlessrequire",
			dir:        "...",
			rules:      []halvet.Rule{rule("r", anyExternal, none, none)},
			wantSrcErr: []string{"go.mod", "go.mod"},
		},
		{
			name:    "no go.mod",
			root:    "nogomod",
			dir:     "...",
			rules:   []halvet.Rule{banOS},
			wantErr: true,
		},
		{
			name:    "invalid rules",
			dir:     "...",
			rules:   []halvet.Rule{banOS, banOS},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// policy applies all rules to the whole module unless tc.applies is set.
func (tc vetCase) policy() *halvet.Rules {
	applies := tc.applies
	if applies == nil {
		names := make([]string, len(tc.rules))
		for i := range tc.rules {
			names[i] = tc.rules[i].Name
		}
		a := apply("all", "...", names...)
		a.IncludeTests = tc.tests
		applies = []halvet.Apply{a}
	}
	return policy(applies, tc.rules...)
}

// run vets the module twice and checks the report.
func (tc vetCase) run() error {
	var fsys fs.FS = tc.mem
	if tc.mem == nil {
		fsys = os.DirFS(path.Join("testdata", cmp.Or(tc.root, "project")))
	}
	rules := tc.policy()
	r, err := halvet.Vet(fsys, rules)
	if tc.wantErr {
		if err == nil {
			return errors.New("want Vet error, got nil")
		}
		return nil
	} else if err != nil {
		return err
	}
	again, err := halvet.Vet(fsys, rules)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(r, again) {
		return errors.New("Vet not deterministic")
	}
	module, err := modulePath(fsys)
	if err != nil {
		return err
	}
	if r.Version != 1 || r.Module != module || r.Rules != rules.Digest() {
		return fmt.Errorf("header: version=%d module=%q rules digest match=%v", r.Version, r.Module, r.Rules == rules.Digest())
	}
	return tc.check(fsys, r)
}

// check verifies report invariants over all of r, then compares entries under tc.dir.
func (tc vetCase) check(fsys fs.FS, r *halvet.Report) error {
	var got []finding
	for i, f := range r.Findings {
		if _, err := fs.Stat(fsys, f.Pos.File); err != nil || f.Pos.Line < 1 || f.Pos.Col < 1 || path.Dir(f.Pos.File) != f.Dir {
			return fmt.Errorf("finding %v %q at %+v in dir %q", f.Kind, f.Decl, f.Pos, f.Dir)
		}
		if i > 0 && posLess(f.Pos, r.Findings[i-1].Pos) {
			return fmt.Errorf("findings not sorted: %+v after %+v", f.Pos, r.Findings[i-1].Pos)
		}
		if !inDir(tc.dir, f.Dir) {
			continue
		}
		var it halvet.Item
		if f.Item != nil {
			it = *f.Item
		}
		got = append(got, finding{Kind: f.Kind, File: f.Pos.File, Decl: f.Decl, Item: it})
	}
	if err := sameSorted("findings", got, tc.want); err != nil {
		return err
	}
	var srcErrs []string
	for _, e := range r.Errors {
		if _, err := fs.Stat(fsys, e.Pos.File); err != nil || e.Pos.Line < 1 {
			return fmt.Errorf("error %q at %+v", e.Msg, e.Pos)
		}
		if inDir(tc.dir, path.Dir(e.Pos.File)) {
			srcErrs = append(srcErrs, e.Pos.File)
		}
	}
	if err := sameSorted("source errors", srcErrs, tc.wantSrcErr); err != nil {
		return err
	}
	if tc.wantExc != nil {
		var exc []excInv
		for _, e := range r.Exceptions {
			if _, err := fs.Stat(fsys, e.File); err != nil || path.Dir(e.File) != e.Dir {
				return fmt.Errorf("exception %q in %q of dir %q", e.Target, e.File, e.Dir)
			}
			if inDir(tc.dir, e.Dir) {
				exc = append(exc, excInv{Target: e.Target, Uses: nilIfEmpty(e.Uses), Reach: nilIfEmpty(e.Reach)})
			}
		}
		if !reflect.DeepEqual(exc, tc.wantExc) {
			return fmt.Errorf("exceptions:\ngot  %+v\nwant %+v", exc, tc.wantExc)
		}
	}
	if tc.wantPkgs != nil {
		var pkgs []halvet.Package
		for _, p := range r.Packages {
			if inDir(tc.dir, p.Dir) {
				pkgs = append(pkgs, p)
			}
		}
		if !reflect.DeepEqual(pkgs, tc.wantPkgs) {
			return fmt.Errorf("packages:\ngot  %+v\nwant %+v", pkgs, tc.wantPkgs)
		}
	}
	return nil
}

// inDir reports whether dir matches an apply-style dir pattern.
func inDir(pattern, dir string) bool {
	if pattern == "..." {
		return true
	}
	if base, ok := strings.CutSuffix(pattern, "/..."); ok {
		return dir == base || strings.HasPrefix(dir, base+"/")
	}
	return dir == pattern
}

// modulePath is the module directive of go.mod in fsys.
func modulePath(fsys fs.FS) (string, error) {
	f, err := fsys.Open("go.mod")
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if m, ok := strings.CutPrefix(sc.Text(), "module "); ok {
			return m, nil
		}
	}
	return "", errors.New("go.mod: no module directive")
}

func posLess(a, b halvet.Pos) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return a.Col < b.Col
}

// sameSorted compares got and want as multisets of their text forms.
func sameSorted[T any](what string, got, want []T) error {
	g, w := texts(got), texts(want)
	if slices.Equal(g, w) {
		return nil
	}
	return fmt.Errorf("%s:\ngot:\n\t%s\nwant:\n\t%s", what, strings.Join(g, "\n\t"), strings.Join(w, "\n\t"))
}

func texts[T any](v []T) []string {
	s := make([]string, len(v))
	for i := range v {
		s[i] = fmt.Sprint(v[i])
	}
	slices.Sort(s)
	return s
}

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}
