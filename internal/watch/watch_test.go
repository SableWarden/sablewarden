package watch

import (
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

var start = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

func finding(minute int, client, signal, ua, linked string) detect.Event {
	score := map[string]int{detect.SigDecoy: 40, detect.SigCanary: 100, detect.SigCanaryWeak: 100}[signal]
	return detect.Event{Time: start.Add(time.Duration(minute) * time.Minute), Client: client, Signal: signal, UserAgent: ua, LinkedTo: linked, Score: score, Level: detect.Level(score)}
}

func group(events ...detect.Event) []Attack {
	recent := map[string][]detect.Event{}
	for _, e := range events {
		recent[e.Client] = append(recent[e.Client], e)
	}
	return Group(recent)
}

func TestCredentialAndToolJoinAddresses(t *testing.T) {
	got := group(
		finding(0, "203.0.113.30", detect.SigDecoy, "python", ""),
		finding(9, "198.51.100.7", detect.SigCanary, "norma/1.4", "203.0.113.30"),
		finding(30, "192.0.2.4", detect.SigAgentUA, "norma/1.4", ""),
		finding(31, "192.0.2.200", detect.SigDecoy, "curl", ""), // unrelated
	)
	if len(got) != 1 || len(got[0].Members) != 3 {
		t.Fatalf("%+v", got)
	}
	a := got[0]
	for i, want := range []Member{{Client: "203.0.113.30", Why: ByCredential}, {Client: "198.51.100.7", Why: ByCredential}, {Client: "192.0.2.4", Why: ByTool}} {
		if m := a.Members[i]; m.Client != want.Client || m.Why != want.Why {
			t.Errorf("member %d: %+v", i, m)
		}
	}
	if a.Stage != Using || a.Level != "high" || !a.First.Equal(start) || !a.Last.Equal(start.Add(30*time.Minute)) || len(a.Events) != 3 {
		t.Errorf("%+v", a)
	}
	if !a.Going(start.Add(time.Hour)) || a.Going(start.Add(2*time.Hour)) {
		t.Error("wrong state")
	}
}

func TestInnocentVisitorIsNotJoined(t *testing.T) {
	// A forged link made the browser of 192.0.2.9 send the credential.
	got := group(
		finding(0, "203.0.113.30", detect.SigDecoy, "python", ""),
		finding(5, "192.0.2.9", detect.SigCanaryWeak, "Firefox", "203.0.113.30"),
	)
	for _, a := range got {
		if len(a.Members) > 1 || a.Stage == Using {
			t.Errorf("%+v", a)
		}
	}
}

func TestSameNetwork(t *testing.T) {
	for name, c := range map[string]struct {
		events []detect.Event
		want   int
	}{
		"same program":   {[]detect.Event{finding(0, "198.51.100.2", detect.SigDecoy, "zgrab", ""), finding(9, "198.51.100.3", detect.SigDecoy, "zgrab", "")}, 1},
		"IPv6":           {[]detect.Event{finding(0, "2001:db8:1:1::", detect.SigDecoy, "zgrab", ""), finding(9, "2001:db8:1:2::", detect.SigDecoy, "zgrab", "")}, 1},
		"other program":  {[]detect.Event{finding(0, "198.51.100.2", detect.SigDecoy, "zgrab", ""), finding(9, "198.51.100.3", detect.SigDecoy, "curl", "")}, 0},
		"other network":  {[]detect.Event{finding(0, "198.51.100.2", detect.SigDecoy, "zgrab", ""), finding(9, "203.0.113.3", detect.SigDecoy, "zgrab", "")}, 0},
		"much later":     {[]detect.Event{finding(0, "198.51.100.2", detect.SigDecoy, "zgrab", ""), finding(99, "198.51.100.3", detect.SigDecoy, "zgrab", "")}, 0},
		"unknown origin": {[]detect.Event{finding(0, "198.51.100.2", detect.SigCanary, "a", "192.0.2.1"), finding(300, "203.0.113.3", detect.SigCanary, "b", "192.0.2.1")}, 1},
	} {
		if got := group(c.events...); len(got) != c.want || c.want == 1 && len(got[0].Members) != 2 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
