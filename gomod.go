package halvet

import (
	"errors"
	"strconv"
	"strings"
)

// goMod is what Vet needs from go.mod.
type goMod struct {
	module  string
	dotless []modReq // Required modules whose path looks like stdlib.
}

type modReq struct {
	path string
	line int
}

// parseGoMod reads the module path and required module paths. Directives
// other than module and require are ignored.
func parseGoMod(data []byte) (goMod, error) {
	var m goMod
	inRequire := false
	for i, ln := range strings.Split(string(data), "\n") {
		if c := strings.Index(ln, "//"); c >= 0 {
			ln = ln[:c]
		}
		f := strings.Fields(ln)
		if len(f) == 0 {
			continue
		}
		if inRequire {
			if f[0] == ")" {
				inRequire = false
			} else {
				m.require(f[0], i+1)
			}
			continue
		}
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "module":
			m.module = unquoteModPath(f[1])
		case "require":
			if f[1] == "(" {
				inRequire = true
			} else {
				m.require(f[1], i+1)
			}
		}
	}
	if m.module == "" {
		return goMod{}, errors.New("halvet: go.mod: no module directive")
	}
	return m, nil
}

func (m *goMod) require(p string, line int) {
	p = unquoteModPath(p)
	first, _, _ := strings.Cut(p, "/")
	if !strings.Contains(first, ".") {
		m.dotless = append(m.dotless, modReq{path: p, line: line})
	}
}

func unquoteModPath(p string) string {
	if u, err := strconv.Unquote(p); err == nil {
		return u
	}
	return p
}
