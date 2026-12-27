package ai

import (
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/watch"
)

func TestDescribeAttackHidesAddresses(t *testing.T) {
	at := time.Unix(1000, 0)
	attacks := watch.Group(map[string][]detect.Event{
		"203.0.113.30": {{Time: at, Client: "203.0.113.30", Level: "low", Signal: detect.SigDecoy, Path: "/reset/anna@example.com"}},
		"198.51.100.7": {{Time: at.Add(time.Minute), Client: "198.51.100.7", Level: "high", Score: 100, Signal: detect.SigCanary, LinkedTo: "203.0.113.30", Detail: "used a planted api_key that was given to 203.0.113.30"}},
	})
	text, back := DescribeAttack(attacks[0], map[string]bool{"198.51.100.7": true}, true, false)
	for _, secret := range []string{"203.0.113", "198.51.100", "anna"} {
		if strings.Contains(text, secret) {
			t.Errorf("%s in %s", secret, text)
		}
	}
	if !strings.Contains(text, `"stage": "using"`) {
		t.Error(text)
	}
	f, err := parseForecast(`{"summary":"visitor_A gave it to visitor_B","next":"stop","why":"","prepare":["block visitor_B"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if f.Restore(back); f.Summary != "203.0.113.30 gave it to 198.51.100.7" || f.Prepare[0] != "block 198.51.100.7" {
		t.Errorf("%+v", f)
	}
}

func TestParseForecastRejects(t *testing.T) {
	for _, bad := range []string{
		`{"summary":"x","next":"hack_back","why":"","prepare":[]}`,
		`{"summary":"","next":"stop","why":"","prepare":[]}`,
		`{"summary":"x","next":"stop","why":"","prepare":[],"block":"all"}`,
	} {
		if _, err := parseForecast(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
