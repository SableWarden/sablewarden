package demo

import "testing"

func TestVisitorsAreToldApart(t *testing.T) {
	last, err := Run()
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := last[User]; ok {
		t.Errorf("ordinary user flagged: %+v", e)
	}
	if e := last[Scanner]; e.Level != "medium" {
		t.Errorf("scanner: %+v", e)
	}
	if e := last[AgentTwo]; e.Level != "high" || e.LinkedTo != AgentOne {
		t.Errorf("agent: %+v", e)
	}
}
