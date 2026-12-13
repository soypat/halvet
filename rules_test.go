package halvet_test

import (
	"strings"
	"testing"

	"github.com/soypat/halvet"
)

const validRules = `{
  "version": 1,
  "rules": [
    {"name": "base",
     "ban":      {"any_external_package": true, "pkg": ["C", "plugin", "os/exec"], "file": [".syso"]},
     "prohibit": {"pkg": ["unsafe", "syscall", "os", "reflect"], "directive": ["go:linkname"], "file": [".s", ".c"]}},
    {"name": "abstract",
     "ban":      {"pkg": ["os", "net", "syscall", "golang.org/x/sys/..."], "sym": ["time.Now"]},
     "prohibit": {"pkg": ["unsafe"], "directive": ["export"]},
     "allow":    {"sym": ["unsafe.String"]}}
  ],
  "apply": [
    {"name": "all",      "rules": ["base"],     "dir": ["..."]},
    {"name": "abstract", "rules": ["abstract"], "dir": ["udp/...", "tcp/...", "dhcp/..."]},
    {"name": "strict",   "rules": ["base", "abstract"], "dir": ["x/xnet", "."], "include_tests": true}
  ]
}`

// rulesWith returns a valid rules document with one rule's match fields and
// one apply's dirs replaced, to probe a single pattern.
func rulesWith(match, dir string) string {
	return `{"version":1,"rules":[{"name":"r","ban":{` + match + `}}],"apply":[{"name":"a","rules":["r"],"dir":[` + dir + `]}]}`
}

func TestParseRules(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		wantErr bool
	}{
		{name: "valid", data: validRules},
		{name: "valid minimal", data: rulesWith(`"pkg":["os"]`, `"..."`)},
		{name: "valid empty match", data: rulesWith(``, `"x"`)},
		{name: "version missing", data: `{"rules":[{"name":"r"}],"apply":[{"name":"a","rules":["r"],"dir":["..."]}]}`, wantErr: true},
		{name: "version 2", data: `{"version":2,"rules":[{"name":"r"}],"apply":[{"name":"a","rules":["r"],"dir":["..."]}]}`, wantErr: true},
		{name: "unknown top field", data: `{"version":1,"rulez":[],"rules":[{"name":"r"}],"apply":[{"name":"a","rules":["r"],"dir":["..."]}]}`, wantErr: true},
		{name: "unknown match field", data: rulesWith(`"pkgs":["os"]`, `"..."`), wantErr: true},
		{name: "unknown apply field", data: `{"version":1,"rules":[{"name":"r"}],"apply":[{"name":"a","rules":["r"],"pkg":["..."]}]}`, wantErr: true},
		{name: "trailing data", data: rulesWith(`"pkg":["os"]`, `"..."`) + `{}`, wantErr: true},
		{name: "not json", data: `version: 1`, wantErr: true},
		{name: "empty rule name", data: `{"version":1,"rules":[{"name":""}],"apply":[{"name":"a","rules":[""],"dir":["..."]}]}`, wantErr: true},
		{name: "dup rule name", data: `{"version":1,"rules":[{"name":"r"},{"name":"r"}],"apply":[{"name":"a","rules":["r"],"dir":["..."]}]}`, wantErr: true},
		{name: "empty apply name", data: `{"version":1,"rules":[{"name":"r"}],"apply":[{"name":"","rules":["r"],"dir":["..."]}]}`, wantErr: true},
		{name: "dup apply name", data: `{"version":1,"rules":[{"name":"r"}],"apply":[{"name":"a","rules":["r"],"dir":["x"]},{"name":"a","rules":["r"],"dir":["y"]}]}`, wantErr: true},
		{name: "unknown rule ref", data: `{"version":1,"rules":[{"name":"r"}],"apply":[{"name":"a","rules":["q"],"dir":["..."]}]}`, wantErr: true},
		{name: "apply no rules", data: `{"version":1,"rules":[{"name":"r"}],"apply":[{"name":"a","rules":[],"dir":["..."]}]}`, wantErr: true},
		{name: "apply no dir", data: `{"version":1,"rules":[{"name":"r"}],"apply":[{"name":"a","rules":["r"],"dir":[]}]}`, wantErr: true},
		// Dir patterns.
		{name: "dir root", data: rulesWith(``, `"."`)},
		{name: "dir nested wildcard", data: rulesWith(``, `"a/b/..."`)},
		{name: "dir empty", data: rulesWith(``, `""`), wantErr: true},
		{name: "dir absolute", data: rulesWith(``, `"/a"`), wantErr: true},
		{name: "dir parent", data: rulesWith(``, `"../a"`), wantErr: true},
		{name: "dir dot prefix", data: rulesWith(``, `"./a"`), wantErr: true},
		{name: "dir dot wildcard", data: rulesWith(``, `"./..."`), wantErr: true},
		{name: "dir mid wildcard", data: rulesWith(``, `"a/.../b"`), wantErr: true},
		{name: "dir glob star", data: rulesWith(``, `"a/*"`), wantErr: true},
		{name: "dir trailing slash", data: rulesWith(``, `"a/"`), wantErr: true},
		{name: "dir double slash", data: rulesWith(``, `"a//b"`), wantErr: true},
		// Pkg patterns.
		{name: "pkg C", data: rulesWith(`"pkg":["C"]`, `"..."`)},
		{name: "pkg wildcard", data: rulesWith(`"pkg":["golang.org/x/..."]`, `"..."`)},
		{name: "pkg empty", data: rulesWith(`"pkg":[""]`, `"..."`), wantErr: true},
		{name: "pkg bare wildcard", data: rulesWith(`"pkg":["..."]`, `"..."`), wantErr: true},
		{name: "pkg mid wildcard", data: rulesWith(`"pkg":["a/.../b"]`, `"..."`), wantErr: true},
		{name: "pkg leading slash", data: rulesWith(`"pkg":["/os"]`, `"..."`), wantErr: true},
		{name: "pkg trailing slash", data: rulesWith(`"pkg":["os/"]`, `"..."`), wantErr: true},
		{name: "pkg dot elem", data: rulesWith(`"pkg":["a/./b"]`, `"..."`), wantErr: true},
		{name: "pkg token", data: rulesWith(`"pkg":["<external>"]`, `"..."`), wantErr: true},
		{name: "pkg space", data: rulesWith(`"pkg":["o s"]`, `"..."`), wantErr: true},
		// Sym patterns.
		{name: "sym path", data: rulesWith(`"sym":["golang.org/x/sys/unix.Syscall"]`, `"..."`)},
		{name: "sym no dot", data: rulesWith(`"sym":["os"]`, `"..."`), wantErr: true},
		{name: "sym empty name", data: rulesWith(`"sym":["os."]`, `"..."`), wantErr: true},
		{name: "sym bad ident", data: rulesWith(`"sym":["os.Get-env"]`, `"..."`), wantErr: true},
		{name: "sym wildcard", data: rulesWith(`"sym":["os/....Getenv"]`, `"..."`), wantErr: true},
		{name: "sym dot in last elem", data: rulesWith(`"sym":["a.b/c"]`, `"..."`), wantErr: true},
		// Directive patterns.
		{name: "directive export", data: rulesWith(`"directive":["export"]`, `"..."`)},
		{name: "directive empty", data: rulesWith(`"directive":[""]`, `"..."`), wantErr: true},
		{name: "directive no name", data: rulesWith(`"directive":["go:"]`, `"..."`), wantErr: true},
		{name: "directive slashes", data: rulesWith(`"directive":["//go:linkname"]`, `"..."`), wantErr: true},
		{name: "directive space", data: rulesWith(`"directive":["go: linkname"]`, `"..."`), wantErr: true},
		{name: "directive no namespace", data: rulesWith(`"directive":["linkname"]`, `"..."`), wantErr: true},
		// File patterns.
		{name: "file no dot", data: rulesWith(`"file":["s"]`, `"..."`), wantErr: true},
		{name: "file go", data: rulesWith(`"file":[".go"]`, `"..."`), wantErr: true},
		{name: "file dot only", data: rulesWith(`"file":["."]`, `"..."`), wantErr: true},
		{name: "file name", data: rulesWith(`"file":["a.s"]`, `"..."`), wantErr: true},
		{name: "file slash", data: rulesWith(`"file":["./s"]`, `"..."`), wantErr: true},
		// Patterns are validated in every match of a rule.
		{name: "bad prohibit", data: `{"version":1,"rules":[{"name":"r","prohibit":{"pkg":["a/"]}}],"apply":[{"name":"a","rules":["r"],"dir":["..."]}]}`, wantErr: true},
		{name: "bad allow", data: `{"version":1,"rules":[{"name":"r","allow":{"sym":["x"]}}],"apply":[{"name":"a","rules":["r"],"dir":["..."]}]}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := halvet.ParseRules([]byte(tt.data))
			if tt.wantErr {
				if err == nil {
					t.Fatal("want error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r == nil {
				t.Fatal("nil rules without error")
			}
			if err := r.Validate(); err != nil {
				t.Fatalf("parsed rules do not validate: %v", err)
			}
		})
	}
}

func TestParseRulesDecodes(t *testing.T) {
	r, err := halvet.ParseRules([]byte(validRules))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Rules) != 2 || len(r.Apply) != 3 {
		t.Fatalf("got %d rules, %d applies; want 2, 3", len(r.Rules), len(r.Apply))
	}
	if !r.Rules[0].Ban.AnyExternalPackage || r.Rules[1].Ban.AnyExternalPackage {
		t.Error("any_external_package decoded wrong")
	}
	if got := r.Rules[1].Allow.Sym; len(got) != 1 || got[0] != "unsafe.String" {
		t.Errorf("allow.sym = %q", got)
	}
	if !r.Apply[2].IncludeTests || r.Apply[0].IncludeTests {
		t.Error("include_tests decoded wrong")
	}
}

func TestRulesDigest(t *testing.T) {
	a, err := halvet.ParseRules([]byte(validRules))
	if err != nil {
		t.Fatal(err)
	}
	// Same rules, different formatting.
	compact := strings.Join(strings.Fields(validRules), "")
	b, err := halvet.ParseRules([]byte(compact))
	if err != nil {
		t.Fatal(err)
	}
	c, err := halvet.ParseRules([]byte(strings.Replace(validRules, `"reflect"`, `"reflect", "plugin"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest() == (halvet.Digest{}) {
		t.Fatal("zero digest")
	}
	if a.Digest() != b.Digest() {
		t.Error("formatting changed digest")
	}
	if a.Digest() == c.Digest() {
		t.Error("rule change kept digest")
	}
}

func TestMatchMatches(t *testing.T) {
	const mod = "github.com/soypat/lneto"
	pkg, sym, dir, file := itemPkg, itemSym, itemDirective, itemFile
	ext := halvet.Match{AnyExternalPackage: true}
	tests := []struct {
		name   string
		m      halvet.Match
		it     halvet.Item
		module string
		want   bool
	}{
		{name: "zero match", m: halvet.Match{}, it: pkg("os")},
		{name: "pkg exact", m: halvet.Match{Pkg: []string{"os"}}, it: pkg("os"), want: true},
		{name: "pkg exact sym", m: halvet.Match{Pkg: []string{"os"}}, it: sym("os", "Getenv"), want: true},
		{name: "pkg exact not child", m: halvet.Match{Pkg: []string{"os"}}, it: pkg("os/exec")},
		{name: "pkg exact not prefix", m: halvet.Match{Pkg: []string{"os"}}, it: pkg("osx")},
		{name: "pkg wildcard self", m: halvet.Match{Pkg: []string{"golang.org/x/sys/..."}}, it: pkg("golang.org/x/sys"), want: true},
		{name: "pkg wildcard child", m: halvet.Match{Pkg: []string{"golang.org/x/sys/..."}}, it: sym("golang.org/x/sys/unix", "Syscall"), want: true},
		{name: "pkg wildcard not sibling", m: halvet.Match{Pkg: []string{"golang.org/x/sys/..."}}, it: pkg("golang.org/x/sysfoo")},
		{name: "pkg C", m: halvet.Match{Pkg: []string{"C"}}, it: sym("C", "malloc"), want: true},
		{name: "pkg ignores directive", m: halvet.Match{Pkg: []string{"os"}}, it: dir("go:linkname")},
		{name: "pkg ignores file", m: halvet.Match{Pkg: []string{"os"}}, it: file("os.s")},
		{name: "external", m: ext, it: pkg("golang.org/x/crypto/chacha20"), module: mod, want: true},
		{name: "external sym", m: ext, it: sym("github.com/other/mod", "F"), module: mod, want: true},
		{name: "external not stdlib", m: ext, it: sym("net/netip", "Addr"), module: mod},
		{name: "external not module", m: ext, it: pkg("github.com/soypat/lneto/tcp"), module: mod},
		{name: "external not module root", m: ext, it: pkg(mod), module: mod},
		{name: "external module prefix sibling", m: ext, it: pkg("github.com/soypat/lneto2"), module: mod, want: true},
		{name: "external not C", m: ext, it: pkg("C"), module: mod},
		{name: "external dotless module", m: ext, it: pkg("example/foo"), module: "example"},
		{name: "external no module", m: ext, it: pkg("github.com/soypat/lneto/tcp"), want: true},
		{name: "external ignores directive", m: ext, it: dir("go:linkname"), module: mod},
		{name: "sym exact", m: halvet.Match{Sym: []string{"os.Getenv"}}, it: sym("os", "Getenv"), want: true},
		{name: "sym other name", m: halvet.Match{Sym: []string{"os.Getenv"}}, it: sym("os", "Getpid")},
		{name: "sym other pkg", m: halvet.Match{Sym: []string{"os.Getenv"}}, it: sym("x/os", "Getenv")},
		{name: "sym path", m: halvet.Match{Sym: []string{"golang.org/x/sys/unix.Syscall"}}, it: sym("golang.org/x/sys/unix", "Syscall"), want: true},
		{name: "sym not whole pkg", m: halvet.Match{Sym: []string{"os.Getenv"}}, it: pkg("os")},
		{name: "directive exact", m: halvet.Match{Directive: []string{"go:linkname"}}, it: dir("go:linkname"), want: true},
		{name: "directive other", m: halvet.Match{Directive: []string{"go:linkname"}}, it: dir("go:embed")},
		{name: "file ext", m: halvet.Match{File: []string{".s"}}, it: file("tap_amd64.s"), want: true},
		{name: "file ext case", m: halvet.Match{File: []string{".s"}}, it: file("tap_amd64.S")},
		{name: "file ext last only", m: halvet.Match{File: []string{".c"}}, it: file("x.c.syso")},
		{name: "file ext not suffix", m: halvet.Match{File: []string{".s"}}, it: file("x.cs")},
		{name: "file ignores pkg", m: halvet.Match{File: []string{".s"}}, it: pkg("x.s")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.m.Matches(tt.it, tt.module); got != tt.want {
				t.Errorf("Matches(%+v, %q) = %v, want %v", tt.it, tt.module, got, tt.want)
			}
		})
	}
}
