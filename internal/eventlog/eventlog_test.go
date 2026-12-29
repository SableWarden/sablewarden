package eventlog

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SableWarden/sablewarden/internal/detect"
)

func TestRotationAndRead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "events.jsonl")
	l, err := Open(p, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		if err := l.Write(detect.Event{Client: "192.0.2.1", Score: i}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	files, _ := os.ReadDir(dir)
	if len(files) != Keep+1 {
		t.Fatalf("%d files", len(files))
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("{broken\n")
	f.Close()
	prev, n := -1, 0
	bad, err := Read(p, func(e detect.Event) {
		if e.Score <= prev {
			t.Fatalf("order: %d after %d", e.Score, prev)
		}
		prev = e.Score
		n++
	})
	if err != nil || bad != 1 || prev != 199 || n == 0 {
		t.Fatal(err, bad, prev, n)
	}
	if _, err := Read[detect.Event](filepath.Join(dir, "none"), nil); err == nil {
		t.Error("missing log must be an error, not an empty report")
	}
}

// A full disk or a power cut can leave half a line. It must not swallow what comes next.
func TestHalfALineLosesOnlyItself(t *testing.T) {
	for name, half := range map[string]string{"half a line": `{"client":"192.0.2.1","sco`, "a whole line": "{\"score\":1}\n", "empty": ""} {
		p := filepath.Join(t.TempDir(), "events.jsonl")
		if err := os.WriteFile(p, []byte(half), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := Open(p, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			if err := l.Write(detect.Event{Score: 7 + i}); err != nil {
				t.Fatal(err)
			}
		}
		l.Close()
		var got []int
		bad, err := Read(p, func(e detect.Event) { got = append(got, e.Score) })
		if n := len(got); err != nil || n < 3 || got[n-3] != 7 || (bad == 1) != (name == "half a line") {
			t.Errorf("%s: %v, %d bad, %v", name, got, bad, err)
		}
	}
}
