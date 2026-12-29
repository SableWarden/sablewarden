package attck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// Every signal must be mapped, or be left out on purpose with an empty entry.
func TestEverySignalIsCovered(t *testing.T) {
	pkgs, n := token.NewFileSet(), 0
	for _, name := range []string{"detect.go", "behaviour.go", "numbers.go"} {
		f, err := parser.ParseFile(pkgs, "../detect/"+name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(x ast.Node) bool {
			v, ok := x.(*ast.ValueSpec)
			if ok && strings.HasPrefix(v.Names[0].Name, "Sig") && len(v.Values) == 1 {
				s, _ := strconv.Unquote(v.Values[0].(*ast.BasicLit).Value)
				if n++; !Known(s) {
					t.Errorf("%s has no entry", s)
				}
			}
			return true
		})
	}
	if n != len(table) {
		t.Errorf("found %d signals, the table has %d", n, len(table))
	}
	if got := All([]string{"decoy_touched", "planted_credential_used"}); len(got) != 2 || got[0].URL() != "https://attack.mitre.org/techniques/T1552/001/" {
		t.Errorf("got %v", got)
	}
}
