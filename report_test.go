package halvet_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"testing"

	"github.com/soypat/halvet"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata")

// TestReportJSON pins the halvet.json schema until Vet tests cover it.
func TestReportJSON(t *testing.T) {
	sym := itemSym("os", "Getenv")
	r := &halvet.Report{
		Version: 1,
		Module:  "github.com/soypat/lneto",
		Packages: []halvet.Package{
			{Dir: ".", Path: "github.com/soypat/lneto", Applies: []string{"all"}},
			{Dir: "newdir", Path: "github.com/soypat/lneto/newdir"},
			{Dir: "tcp", Path: "github.com/soypat/lneto/tcp", Applies: []string{"abstract", "all"}},
		},
		Exceptions: []halvet.ExceptionRecord{{
			Dir: "tcp", File: "tcp/definitions.go", Target: "StringExchange",
			Grants: []halvet.Item{itemPkg("unsafe")},
			Hash:   hashA,
			Uses: []halvet.UseCount{
				{Item: itemSym("unsafe", "SliceData"), Count: 1},
				{Item: itemSym("unsafe", "String"), Count: 1},
			},
			Reach: []halvet.Ref{{Dir: "tcp", File: "tcp/conn.go", Decl: "Conn.String"}},
		}},
		Findings: []halvet.Finding{
			{Kind: halvet.FindUncovered, Dir: "newdir", Pos: halvet.Pos{File: "newdir/a.go", Line: 1, Col: 1}},
			{
				Kind: halvet.FindBanned, Dir: "tcp", Decl: "Conn.Dial", Pos: halvet.Pos{File: "tcp/conn.go", Line: 40, Col: 2},
				Item: &sym, Rule: "abstract", Apply: "abstract",
			},
			{
				Kind: halvet.FindExceptionStale, Dir: "tcp", Decl: "StringExchange", Pos: halvet.Pos{File: "tcp/definitions.go", Line: 110, Col: 1},
				Want: &hashA, Got: &halvet.Hash{},
			},
		},
		Errors: []halvet.Error{{Pos: halvet.Pos{File: "udp/bad.go", Line: 3, Col: 7}, Msg: "expected ';', found x"}},
	}
	got, err := json.MarshalIndent(r, "", "\t")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	const golden = "testdata/report.golden.json"
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("report encoding differs from %s (run with -update after review):\n%s", golden, got)
	}
	var back halvet.Report
	if err := json.Unmarshal(want, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(&back, r) {
		t.Fatalf("decode mismatch:\ngot  %+v\nwant %+v", back, *r)
	}
}
