package report

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/eventlog"
)

func TestReport(t *testing.T) {
	dir, now := t.TempDir(), time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	l, err := eventlog.Open(filepath.Join(dir, "events.jsonl"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []detect.Event{
		{Time: now, Client: "203.0.113.5", Level: "low", Score: 40, Signal: detect.SigDecoy, Path: "/.env", Method: "GET", UserAgent: "a|b` [x](http://evil.example)\n# hi"},
		{Time: now.Add(time.Minute), Client: "203.0.113.9", Level: "high", Score: 100, Signal: detect.SigCanary, LinkedTo: "203.0.113.5", Action: "blocked", Tool: "ARTEX"},
		{Time: now, Client: "192.0.2.1", Level: "low", Score: 10, Signal: detect.SigRate},
	} {
		l.Write(e)
	}
	l.Close()
	for lang, want := range map[string][]string{
		"en": {"# Incident report", "high 100/100", "proof of an attack", "T1078", "TLP:AMBER", "blocked an address", "ARTEX", "`events.jsonl`", "What this report does not say"},
		"pl": {"# Raport o incydencie", "wysoki 100/100", "dowód ataku", "użycie podłożonych danych", "incydent.cert.pl"},
	} {
		var b bytes.Buffer
		if err := Write(&b, dir, "203.0.113.5", lang, "test", now); err != nil {
			t.Fatal(err)
		}
		text := b.String()
		for _, w := range append(want, "203.0.113.9", "`a\\|b' [x](http://evil.example)?# hi`") {
			if !strings.Contains(text, w) {
				t.Errorf("%s misses %q in\n%s", lang, w, text)
			}
		}
		if strings.Contains(text, "192.0.2.1") {
			t.Error("a stranger is in the report")
		}
	}
	if err := Write(&bytes.Buffer{}, dir, "192.0.2.77", "en", "test", now); !errors.Is(err, ErrNone) {
		t.Errorf("got %v", err)
	}
}
