package export

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

var start = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func finding(min int, client, signal string, score int, linked, tool string) detect.Event {
	return detect.Event{Time: start.Add(time.Duration(min) * time.Minute), Client: client, Signal: signal, Score: score, Level: detect.Level(score),
		Signals: []string{signal}, LinkedTo: linked, Tool: tool, Method: "GET", Path: "/x\"]", UserAgent: "' OR '", Detail: "d"}
}

func events() []detect.Event {
	return []detect.Event{
		finding(0, "203.0.113.5", detect.SigDecoy, 40, "", ""),
		finding(5, "203.0.113.9", detect.SigCanary, 100, "203.0.113.5", ""),
		finding(6, "2001:db8:1:2::", detect.SigAgentUA, 50, "", "ARTEX"),
		finding(7, "2001:db8:1:2::", detect.SigDecoy, 90, "", "ARTEX"),
		finding(8, "198.51.100.1", detect.SigCanaryWeak, 100, "", ""), // maybe a victim
		finding(9, "198.51.100.2", detect.SigDecoy, 55, "", ""),       // no proof
		finding(10, "10.0.0.5", detect.SigCanary, 100, "", ""),        // not an address for others
	}
}

func write(t *testing.T, format string, secret string) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, format, events(), []byte(secret), "test"); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestOnlyProvenAddressesAreShared(t *testing.T) {
	for _, f := range []string{"stix", "csv"} {
		text := write(t, f, "a")
		for _, want := range []string{"203.0.113.5", "203.0.113.9", "2001:db8:1:2::/64"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s misses %s", f, want)
			}
		}
		for _, bad := range []string{"198.51.100.", "10.0.0.5", "OR '"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s holds %s", f, bad)
			}
		}
	}
}

func TestIdentifiersAreStable(t *testing.T) {
	if write(t, "stix", "a") != write(t, "stix", "a") {
		t.Error("the same export differs")
	}
	if write(t, "stix", "a") == write(t, "stix", "b") {
		t.Error("two installations share identifiers")
	}
}

func TestBundleReferencesExist(t *testing.T) {
	var b struct{ Objects []map[string]any }
	if err := json.Unmarshal([]byte(write(t, "stix", "a")), &b); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, o := range b.Objects {
		id := o["id"].(string)
		if ids[id] {
			t.Errorf("%s stands twice", id)
		}
		ids[id] = true
	}
	for _, o := range b.Objects {
		for _, k := range []string{"source_ref", "target_ref", "created_by_ref"} {
			if v, ok := o[k].(string); ok && !ids[v] {
				t.Errorf("%s points to nothing", v)
			}
		}
	}
}

func TestECS(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(write(t, "ecs", "a")), "\n")
	if len(lines) != len(events()) {
		t.Fatalf("%d lines", len(lines))
	}
	var e struct {
		Time   string `json:"@timestamp"`
		Source struct{ IP string }
		Threat struct{ Technique struct{ ID []string } }
	}
	if err := json.Unmarshal([]byte(lines[1]), &e); err != nil {
		t.Fatal(err)
	}
	if e.Time != "2026-12-01T09:05:00.000Z" || e.Source.IP != "203.0.113.9" || e.Threat.Technique.ID[0] != "T1078" {
		t.Errorf("got %+v", e)
	}
	if Write(&bytes.Buffer{}, "xml", nil, nil, "") == nil {
		t.Error("an unknown format was accepted")
	}
}
