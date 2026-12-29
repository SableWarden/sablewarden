package eventlog

import (
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// The disk fills up while the program runs, and later there is space again.
func TestAFullDiskLosesOnlyWhatDidNotFit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.jsonl")
	l, err := Open(p, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Skip(err)
	}
	if err := l.Write(detect.Event{Score: 1}); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(l.size) + 20, Max: old.Max}); err != nil {
		t.Skip(err)
	}
	full := l.Write(detect.Event{Score: 2})
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if full == nil {
		t.Fatal("the disk was not full")
	}
	if err := l.Write(detect.Event{Score: 3}); err != nil {
		t.Fatal(err)
	}
	var got []int
	if bad, err := Read(p, func(e detect.Event) { got = append(got, e.Score) }); err != nil || bad != 1 || !slices.Equal(got, []int{1, 3}) {
		t.Errorf("%v, %d bad, %v", got, bad, err)
	}
}
