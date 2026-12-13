# halvet

Static, deterministic vetting of what Go packages in a module use: imports,
package-level symbols, compiler directives and non-Go sources. A repository
states its policy in `halrules.json`; halvet is a pure function

    (halrules.json, module tree) → halvet.json

Analysis is syntactic (`go/parser` only): every `.go` file is read regardless
of build constraints, so nothing hides behind `//go:build windows`, and the
result does not depend on the host GOOS, toolchain or downloaded dependencies.

Status: `Vet` implemented as a library; no command yet.

Detection is by name, not type: a selector `x.Name` whose base resolves to an
import is a use of that package. Methods called on values of foreign types are
not seen. An external package whose real name differs from its import path is
still caught: unmatched selector bases are attributed to every external import.

## halrules.json

```json
{
  "version": 1,
  "rules": [
    {"name": "base",
     "ban":      {"any_external_package": true, "pkg": ["C", "plugin", "os/exec"], "file": [".syso"]},
     "prohibit": {"pkg": ["unsafe", "syscall", "os", "reflect"], "directive": ["go:linkname"], "file": [".s", ".c"]}},
    {"name": "abstract",
     "ban":      {"pkg": ["os", "net", "syscall", "golang.org/x/sys/..."]},
     "prohibit": {"pkg": ["unsafe"]}}
  ],
  "apply": [
    {"name": "all",      "rules": ["base"],     "dir": ["..."]},
    {"name": "abstract", "rules": ["abstract"], "dir": ["udp/...", "tcp/...", "dhcp/..."]},
    {"name": "strict",   "rules": ["base"],     "dir": ["x/xnet"], "include_tests": true}
  ]
}
```

- **ban** is final: no `allow`, no exception lifts it.
- **prohibit** needs an `allow` in the same rule or an in-code exception.
- **allow** subtracts from `prohibit` of its own rule only, so one rule cannot
  loosen another rule's guarantee.
- Match fields:
  - `any_external_package`: imports outside stdlib, the module and `C`.
  - `pkg`: exact import path, `path/...` (path and descendants) or `C`.
  - `sym`: `importpath.Name`, package-level.
  - `directive`: directive name, e.g. `go:linkname`, `export`.
  - `file`: non-Go source extension in the package dir, e.g. `.s`.
- `apply.dir`: module-relative dirs; `.` root, `dir/...` dir and descendants,
  `...` whole module. Rules of all matching applies combine. A module package
  matched by no apply is a finding. Test files are checked only by applies
  with `include_tests`.
- Unknown fields, duplicate names, unknown rule references and malformed
  patterns are errors.

## Exceptions

Placed in the doc comment of the declaration they cover:

```go
// StringExchange ...
//
//halvet:exception StringExchange allow.pkg=unsafe h=9f86d081884c7d659a2feaa0c55ad015
func StringExchange(seg Segment, A, B State, invertDir bool) string {
```

    //halvet:exception <target> allow.<pkg|sym|directive|file>=<value>... h=<hash>

- `target`: `Name`, `Recv.Name`, or `file:<name>` (in a package clause doc;
  covers file-scope uses such as blank imports, and non-Go files).
- Grants are concrete: no `...`, no external-wide grant. `allow.pkg` covers
  every symbol of that package.
- `h`: 128-bit SHA-256 prefix of the target's token stream (comments
  excluded). Any code change in the target stales the exception, forcing the
  annotation line to change in the same diff.
- An exception covers one declaration of one package. A grant that covers no
  prohibited use, or names a banned item, is a finding.

## halvet.json

Sorted, timestamp-free. Inventory (`packages`, `exceptions` with their uses
and in-module reach) carries no line numbers, so reports of two revisions
differ only where something relevant changed. `findings` and `errors` carry
positions; a clean trunk has none.

## CI

Generate both reports in a trusted job with a pinned halvet and **trunk's**
`halrules.json`; a PR controls its own tree, rules and workflows, so a report
produced by a PR job proves nothing. halvet only parses source, never builds
or runs it, so reading PR source as data in the trusted job is safe.
