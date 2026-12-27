package block

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

var (
	ip    = netip.MustParseAddr
	start = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
)

func list(t *testing.T, file string, auto bool, max int) (*List, *time.Time, *[]Action) {
	t.Helper()
	var acts []Action
	l, err := Open(Options{File: file, Auto: auto, For: 15 * time.Minute, Max: max,
		Trusted: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28")},
		Audit:   func(a Action) { acts = append(acts, a) }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	now := start
	l.now = func() time.Time { return now }
	return l, &now, &acts
}

func ev(a string) detect.Evidence { return detect.Evidence{Client: ip(a), Reason: "x"} }

func TestBlockEndsByItself(t *testing.T) {
	l, now, acts := list(t, "", true, 5)
	if r := l.Enforce(ev("198.51.100.1")); r != "blocked" {
		t.Fatal(r)
	}
	if l.Check(ip("198.51.100.1")) != 15*time.Minute || l.Check(ip("198.51.100.2")) != 0 {
		t.Fatal("wrong visitors blocked")
	}
	*now = now.Add(5 * time.Minute)
	l.Enforce(ev("198.51.100.1")) // must not extend or repeat
	*now = now.Add(10 * time.Minute)
	if l.Check(ip("198.51.100.1")) != 0 || len(*acts) != 1 {
		t.Fatal("block did not end", *acts)
	}
}

func TestSafetyLimits(t *testing.T) {
	l, _, _ := list(t, "", true, 3)
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "fd00::1", "203.0.113.3", "104.16.1.1", "2606:4700:10::"} {
		if r := l.Enforce(ev(a)); r != "protected" {
			t.Errorf("%s: %s", a, r)
		}
		if l.Add(ip(a), time.Hour) == nil {
			t.Errorf("%s was blocked by hand", a)
		}
	}
	for i := range 5 {
		want := "blocked"
		if i >= 3 {
			want = "limit_reached"
		}
		if r := l.Enforce(ev(fmt.Sprintf("198.51.100.%d", i+1))); r != want {
			t.Errorf("%d: %s", i, r)
		}
	}
	off, _, _ := list(t, "", false, 3)
	if r := off.Enforce(ev("198.51.100.1")); r != "would_block" || off.Check(ip("198.51.100.1")) != 0 {
		t.Error("blocked although it is off", r)
	}
	if err := off.Add(ip("198.51.100.1"), time.Hour); err != nil || off.Check(ip("198.51.100.1")) == 0 {
		t.Error("a person must still be able to block", err)
	}
	if l.Add(ip("198.51.100.99"), 30*24*time.Hour) == nil {
		t.Error("endless block accepted")
	}
}

func TestUndoAndExceptions(t *testing.T) {
	l, now, _ := list(t, "", true, 5)
	a := ip("198.51.100.1")
	l.Enforce(ev(a.String()))
	l.Undo(a)
	if l.Check(a) != 0 || l.Enforce(ev(a.String())) != "exception" {
		t.Fatal("undone block came back")
	}
	*now = now.Add(UndoGrace)
	if r := l.Enforce(ev(a.String())); r != "blocked" {
		t.Fatal(r)
	}
	if err := l.Except(netip.MustParsePrefix("198.51.100.0/24"), 0); err != nil || l.Check(a) != 0 {
		t.Fatal("exception did not end the block", err)
	}
	l.Unexcept(netip.MustParsePrefix("198.51.100.0/24"))
	l.Except(netip.MustParsePrefix("2001:db8:1:2::9/128"), 0)
	if r := l.Enforce(ev("2001:db8:1:2::")); r != "exception" {
		t.Fatal("one IPv6 address must cover its /64:", r)
	}
	l.Enforce(ev(a.String()))
	l.UndoAll()
	if b, _ := l.Snapshot(); len(b) != 0 {
		t.Fatal(b)
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	f := filepath.Join(t.TempDir(), "blocks.json")
	l, _, _ := list(t, f, true, 5)
	l.Enforce(ev("198.51.100.1"))
	l.Add(ip("198.51.100.2"), time.Hour)
	l.Except(netip.MustParsePrefix("192.0.2.0/24"), 0)

	again, _, _ := list(t, f, true, 5)
	if b, x := again.Snapshot(); len(b) != 2 || len(x) != 1 {
		t.Fatal(b, x)
	}
	off, _, _ := list(t, f, false, 5)
	if b, _ := off.Snapshot(); len(b) != 1 || b[0].By != "panel" {
		t.Fatal("switching off must drop automatic blocks only", b)
	}
	os.WriteFile(f, []byte("{"), 0o600)
	if _, err := Open(Options{File: f}); err == nil {
		t.Fatal("damaged state was ignored silently")
	}
}

func TestTimedException(t *testing.T) {
	l, _ := Open(Options{Auto: true, For: time.Hour, Max: 10, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	now := time.Now()
	l.now = func() time.Time { return now }
	p := netip.MustParsePrefix("198.51.100.7/32")
	e := detect.Evidence{Client: p.Addr()}
	if l.Except(p, time.Second) == nil || l.Except(p, 30*24*time.Hour) == nil {
		t.Error("accepted a wrong duration")
	}
	l.Except(p, 24*time.Hour)
	if got := l.Enforce(e); got != "exception" {
		t.Error(got)
	}
	now = now.Add(25 * time.Hour)
	if got := l.Enforce(e); got != "blocked" {
		t.Error("the exception did not end:", got)
	}
	l.Except(p, 0)
	l.Except(p, time.Hour) // must not shorten a lasting exception
	if _, x := l.Snapshot(); len(x) != 1 || !x[0].Until.IsZero() {
		t.Error(x)
	}
}
