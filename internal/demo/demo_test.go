package demo

import "testing"

func TestVisitorsAreToldApart(t *testing.T) {
	res, err := Run()
	if err != nil {
		t.Fatal(err)
	}
	last := res.Last
	for ip, want := range map[string]int{User: 200, Scanner: 200, AgentOne: 403, AgentTwo: 403} {
		if res.After[ip] != want {
			t.Errorf("%s got %d, want %d", ip, res.After[ip], want)
		}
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
