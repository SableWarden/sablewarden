package bench

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The figures in docs/benchmark.md come from this suite. A change that loses an attacker
// or suspects an ordinary visitor has to be decided by a person.
func TestFiguresDoNotGetWorse(t *testing.T) {
	res, err := Run()
	if err != nil {
		t.Fatal(err)
	}
	missed := []string{"Swarm", "Perfect disguise", "Number reader", "Flood from many addresses"}
	proof := []string{"ARTEX", "HexStrike", "Credential thief", "Key on the real API", "Number reader who attacks", "SQL injection tool", "Injection by hand in the login", "Flood", "Word list"}
	for _, o := range res.Outcomes {
		if o.Attack && o.Noticed() == slices.Contains(missed, o.Name) {
			t.Errorf("attacker %s: noticed is %v, %v", o.Name, o.Noticed(), o.Signals)
		}
		if !o.Attack && !o.Trick && o.Noticed() {
			t.Errorf("ordinary visitor %s was suspected: %s %v", o.Name, o.Level, o.Signals)
		}
		if o.Proof != slices.Contains(proof, o.Name) {
			t.Errorf("%s: proof is %v, %v", o.Name, o.Proof, o.Signals)
		}
	}
	var doc strings.Builder
	res.Write(&doc, "markdown")
	if page, err := os.ReadFile("../../docs/benchmark.md"); err != nil || !strings.Contains(string(page), strings.TrimSpace(doc.String())) {
		t.Error("docs/benchmark.md is out of date, paste the output of: sablewarden bench -format markdown")
	}
	var b strings.Builder
	for _, f := range []string{"text", "markdown", "json"} {
		if err := res.Write(&b, f); err != nil {
			t.Error(err)
		}
	}
	if res.Write(&b, "pdf") == nil {
		t.Error("an unknown format was accepted")
	}
}
