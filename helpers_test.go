package halvet_test

import "github.com/soypat/halvet"

func itemPkg(p string) halvet.Item { return halvet.Item{Kind: halvet.ItemPkg, Pkg: p} }

func itemSym(p, name string) halvet.Item {
	return halvet.Item{Kind: halvet.ItemSym, Pkg: p, Name: name}
}

func itemDirective(name string) halvet.Item {
	return halvet.Item{Kind: halvet.ItemDirective, Name: name}
}

func itemFile(name string) halvet.Item { return halvet.Item{Kind: halvet.ItemFile, Name: name} }

func exception(target string, h halvet.Hash, grants ...halvet.Item) halvet.Exception {
	return halvet.Exception{Target: target, Grants: grants, Hash: h}
}

var none halvet.Match

func pkgs(p ...string) halvet.Match       { return halvet.Match{Pkg: p} }
func syms(s ...string) halvet.Match       { return halvet.Match{Sym: s} }
func directives(d ...string) halvet.Match { return halvet.Match{Directive: d} }
func exts(e ...string) halvet.Match       { return halvet.Match{File: e} }

func rule(name string, ban, prohibit, allow halvet.Match) halvet.Rule {
	return halvet.Rule{Name: name, Ban: ban, Prohibit: prohibit, Allow: allow}
}

func apply(name, dir string, rules ...string) halvet.Apply {
	return halvet.Apply{Name: name, Rules: rules, Dir: []string{dir}}
}

func testsToo(a halvet.Apply) halvet.Apply { a.IncludeTests = true; return a }

func policy(applies []halvet.Apply, rs ...halvet.Rule) *halvet.Rules {
	return &halvet.Rules{Version: 1, Rules: rs, Apply: applies}
}
