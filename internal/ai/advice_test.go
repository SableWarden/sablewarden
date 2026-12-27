package ai

import "testing"

func TestParsePicks(t *testing.T) {
	allowed := []string{"/a", "/b"}
	if d, err := parsePicks(`{"summary":"ok","picks":[{"path":"/a","why":"x"}]}`, allowed); err != nil || len(d.Picks) != 1 {
		t.Error(err)
	}
	for _, bad := range []string{
		`{"summary":"ok","picks":[{"path":"/index.html","why":"x"}]}`,
		`{"summary":"ok","picks":[{"path":"/a","why":"x"},{"path":"/a","why":"x"}]}`,
		`{"summary":"","picks":[]}`,
		`{"summary":"ok","picks":[],"run":"rm"}`,
		`no`,
	} {
		if _, err := parsePicks(bad, allowed); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
