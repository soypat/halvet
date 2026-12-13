package halvet

import "strconv"

// Report is halvet.json. Inventory (Packages, Exceptions) is position-free so
// reports of two revisions diff only on real changes.
type Report struct {
	Version    int               `json:"version"`
	Module     string            `json:"module"`
	Rules      Digest            `json:"rules"`
	Packages   []Package         `json:"packages"`             // Every module package, sorted by Dir.
	Exceptions []ExceptionRecord `json:"exceptions,omitempty"` // Sorted by Dir, File, Target.
	Findings   []Finding         `json:"findings,omitempty"`   // Failures, sorted by Pos.
	Errors     []Error           `json:"errors,omitempty"`     // Unanalyzable sources; fail closed.
}

// OK reports whether r has no findings and no errors.
func (r *Report) OK() bool { return len(r.Findings) == 0 && len(r.Errors) == 0 }

// Package is a module package and the applies covering it.
type Package struct {
	Dir     string   `json:"dir"`               // Module-relative, "." for root.
	Path    string   `json:"path"`              // Import path.
	Applies []string `json:"applies,omitempty"` // Empty: uncovered.
}

// ExceptionRecord inventories one exception, what it covers and who reaches it.
type ExceptionRecord struct {
	Dir    string     `json:"dir"`
	File   string     `json:"file"`
	Target string     `json:"target"`
	Grants []Item     `json:"grants"`
	Hash   Hash       `json:"hash"`
	Uses   []UseCount `json:"uses,omitempty"`  // Prohibited uses the grants cover.
	Reach  []Ref      `json:"reach,omitempty"` // In-module decls referencing Target, depth 1.
}

// UseCount is how many times Target uses Item.
type UseCount struct {
	Item  Item `json:"item"`
	Count int  `json:"count"`
}

// Ref names a decl in the module.
type Ref struct {
	Dir  string `json:"dir"`
	File string `json:"file"`
	Decl string `json:"decl"`
}

// Finding is one vetting failure.
type Finding struct {
	Kind  FindKind `json:"kind"`
	Dir   string   `json:"dir"`
	Decl  string   `json:"decl,omitempty"` // Empty: file scope.
	Pos   Pos      `json:"pos"`
	Item  *Item    `json:"item,omitempty"`
	Rule  string   `json:"rule,omitempty"` // First matching rule in config order.
	Apply string   `json:"apply,omitempty"`
	Want  *Hash    `json:"want,omitempty"`
	Got   *Hash    `json:"got,omitempty"`
}

// Pos is a source position. File is module-relative with slashes.
type Pos struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Col  int    `json:"col"`
}

// Error is a source halvet could not analyze.
type Error struct {
	Pos Pos    `json:"pos"`
	Msg string `json:"msg"`
}

func (e *Error) Error() string {
	return e.Pos.File + ":" + strconv.Itoa(e.Pos.Line) + ":" + strconv.Itoa(e.Pos.Col) + ": " + e.Msg
}
