package halvet_test

import (
	"reflect"
	"testing"

	"github.com/soypat/halvet"
)

const (
	hexA = "9f86d081884c7d659a2feaa0c55ad015"
	hexB = "00112233445566778899aabbccddeeff"
)

var hashA = halvet.Hash{0x9f, 0x86, 0xd0, 0x81, 0x88, 0x4c, 0x7d, 0x65, 0x9a, 0x2f, 0xea, 0xa0, 0xc5, 0x5a, 0xd0, 0x15}

func TestParseException(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		want    halvet.Exception
		wantErr bool
	}{
		{
			name: "func pkg",
			line: "//halvet:exception StringExchange allow.pkg=unsafe h=" + hexA,
			want: exception("StringExchange", hashA, itemPkg("unsafe")),
		},
		{
			name: "method all kinds",
			line: "//halvet:exception Conn.Dial allow.sym=golang.org/x/sys/unix.Syscall allow.directive=go:linkname allow.file=tap_amd64.s allow.pkg=C h=" + hexA,
			want: exception("Conn.Dial", hashA,
				itemSym("golang.org/x/sys/unix", "Syscall"), itemDirective("go:linkname"), itemFile("tap_amd64.s"), itemPkg("C")),
		},
		{
			name: "file target repeated key",
			line: "//halvet:exception file:gonet-tinygo.go allow.pkg=unsafe allow.pkg=syscall h=" + hexA,
			want: exception("file:gonet-tinygo.go", hashA, itemPkg("unsafe"), itemPkg("syscall")),
		},
		{
			name: "hash first extra spaces",
			line: "//halvet:exception  init  h=" + hexA + "   allow.pkg=os ",
			want: exception("init", hashA, itemPkg("os")),
		},
		{name: "space after slashes", line: "// halvet:exception F allow.pkg=os h=" + hexA, wantErr: true},
		{name: "other directive", line: "//halvet:exceptions F allow.pkg=os h=" + hexA, wantErr: true},
		{name: "no target", line: "//halvet:exception", wantErr: true},
		{name: "no grant", line: "//halvet:exception F h=" + hexA, wantErr: true},
		{name: "no hash", line: "//halvet:exception F allow.pkg=os", wantErr: true},
		{name: "two hashes", line: "//halvet:exception F allow.pkg=os h=" + hexA + " h=" + hexB, wantErr: true},
		{name: "short hash", line: "//halvet:exception F allow.pkg=os h=" + hexA[:30], wantErr: true},
		{name: "long hash", line: "//halvet:exception F allow.pkg=os h=" + hexA + "00", wantErr: true},
		{name: "non hex", line: "//halvet:exception F allow.pkg=os h=" + hexA[:31] + "z", wantErr: true},
		{name: "unknown key", line: "//halvet:exception F deny.pkg=os h=" + hexA, wantErr: true},
		{name: "unknown kind", line: "//halvet:exception F allow.mod=os h=" + hexA, wantErr: true},
		{name: "no value", line: "//halvet:exception F allow.pkg= h=" + hexA, wantErr: true},
		{name: "no equals", line: "//halvet:exception F allow.pkg h=" + hexA, wantErr: true},
		{name: "duplicate grant", line: "//halvet:exception F allow.pkg=os allow.pkg=os h=" + hexA, wantErr: true},
		{name: "wildcard pkg", line: "//halvet:exception F allow.pkg=golang.org/x/... h=" + hexA, wantErr: true},
		{name: "token pkg", line: "//halvet:exception F allow.pkg=<external> h=" + hexA, wantErr: true},
		{name: "bad sym", line: "//halvet:exception F allow.sym=os h=" + hexA, wantErr: true},
		{name: "bad directive", line: "//halvet:exception F allow.directive=linkname h=" + hexA, wantErr: true},
		{name: "file ext only", line: "//halvet:exception F allow.file=.s h=" + hexA, wantErr: true},
		{name: "file path", line: "//halvet:exception F allow.file=a/b.s h=" + hexA, wantErr: true},
		{name: "file go", line: "//halvet:exception F allow.file=a.go h=" + hexA, wantErr: true},
		{name: "bad target", line: "//halvet:exception (*Conn).Dial allow.pkg=os h=" + hexA, wantErr: true},
		{name: "target three parts", line: "//halvet:exception a.b.c allow.pkg=os h=" + hexA, wantErr: true},
		{name: "target keyword", line: "//halvet:exception func allow.pkg=os h=" + hexA, wantErr: true},
		{name: "file target empty", line: "//halvet:exception file: allow.pkg=os h=" + hexA, wantErr: true},
		{name: "file target path", line: "//halvet:exception file:a/b.go allow.pkg=os h=" + hexA, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := halvet.ParseException(tt.line)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("want error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", got, tt.want)
			}
			// Canonical text parses back to the same exception and is a fixed point.
			text, err := got.AppendText(nil)
			if err != nil {
				t.Fatal(err)
			}
			again, err := halvet.ParseException(string(text))
			if err != nil {
				t.Fatalf("canonical %q: %v", text, err)
			}
			if !reflect.DeepEqual(again, got) {
				t.Fatalf("roundtrip %q\ngot  %+v\nwant %+v", text, again, got)
			}
			text2, _ := again.AppendText(nil)
			if string(text2) != string(text) {
				t.Fatalf("canonical not fixed point: %q != %q", text2, text)
			}
		})
	}
}

// AppendText must refuse exceptions ParseException would reject, so tooling
// can never write a wildcard or malformed grant.
func TestExceptionAppendTextInvalid(t *testing.T) {
	tests := []struct {
		name string
		e    halvet.Exception
	}{
		{name: "no target", e: exception("", hashA, itemPkg("os"))},
		{name: "bad target", e: exception("a b", hashA, itemPkg("os"))},
		{name: "no grants", e: exception("F", hashA)},
		{name: "zero kind", e: exception("F", hashA, halvet.Item{Pkg: "os"})},
		{name: "pkg with name", e: exception("F", hashA, halvet.Item{Kind: halvet.ItemPkg, Pkg: "os", Name: "Getenv"})},
		{name: "sym no name", e: exception("F", hashA, itemSym("os", ""))},
		{name: "directive with pkg", e: exception("F", hashA, halvet.Item{Kind: halvet.ItemDirective, Pkg: "os", Name: "go:linkname"})},
		{name: "wildcard", e: exception("F", hashA, itemPkg("os/..."))},
		{name: "duplicate", e: exception("F", hashA, itemPkg("os"), itemPkg("os"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := tt.e.AppendText(nil); err == nil {
				t.Fatalf("want error, got %q", got)
			}
		})
	}
}

func TestExceptionCovers(t *testing.T) {
	e := exception("F", hashA, itemPkg("unsafe"), itemSym("os", "Getenv"), itemDirective("go:linkname"), itemFile("tap_amd64.s"))
	tests := []struct {
		name string
		it   halvet.Item
		want bool
	}{
		{name: "pkg covers pkg", it: itemPkg("unsafe"), want: true},
		{name: "pkg covers sym", it: itemSym("unsafe", "String"), want: true},
		{name: "pkg not child", it: itemSym("unsafe/x", "String")},
		{name: "sym exact", it: itemSym("os", "Getenv"), want: true},
		{name: "sym other", it: itemSym("os", "Setenv")},
		{name: "sym not whole pkg", it: itemPkg("os")},
		{name: "directive exact", it: itemDirective("go:linkname"), want: true},
		{name: "directive other", it: itemDirective("go:embed")},
		{name: "file exact", it: itemFile("tap_amd64.s"), want: true},
		{name: "file other", it: itemFile("tap_arm64.s")},
		{name: "kind mismatch", it: itemFile("go:linkname")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := e.Covers(tt.it); got != tt.want {
				t.Errorf("Covers(%+v) = %v, want %v", tt.it, got, tt.want)
			}
		})
	}
}
