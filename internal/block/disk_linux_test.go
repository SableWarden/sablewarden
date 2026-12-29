package block

import (
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Opening a pipe for writing waits until somebody reads it, just as a disk that hangs.
func TestAHangingDiskHoldsUpNobody(t *testing.T) {
	file := filepath.Join(t.TempDir(), "blocks.json")
	if err := syscall.Mkfifo(file+".tmp", 0o600); err != nil {
		t.Skip(err)
	}
	written := make(chan Action, 2*maxActions)
	l, err := Open(Options{File: file, Auto: true, For: time.Hour, Max: 10000, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Audit: func(a Action) { written <- a }})
	if err != nil {
		t.Fatal(err)
	}
	thief := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{20, byte(i >> 8), byte(i), 9}) }
	// The first block has to reach the pipe before the others come, or they would all be
	// written into it and lost.
	enforce := func(i int) {
		if got := l.Enforce(detect.Evidence{Client: thief(i), Address: thief(i), Reason: detect.SigCanary}); got != "blocked" {
			t.Errorf("%d: %s", i, got)
		}
	}
	enforce(0)
	for stuck := false; !stuck; time.Sleep(time.Millisecond) {
		l.mu.RLock()
		stuck = !l.changed
		l.mu.RUnlock()
	}
	done := make(chan bool)
	go func() {
		for i := range maxActions + 499 {
			enforce(i + 1)
		}
		if l.Check(thief(3)) <= 0 || l.Check(netip.MustParseAddr("198.51.100.7")) != 0 {
			t.Error("wrong answer while the disk hangs")
		}
		l.Snapshot()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("visitors wait for the disk")
	}

	// A person in the panel gets an answer too, and a stop of the program does not hang.
	if l.Flush(20 * time.Millisecond) {
		t.Error("stored on a disk that hangs")
	}

	// The disk works again. The first text went into the pipe, so it is thrown away.
	pipe, err := os.Open(file + ".tmp")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, pipe)
	pipe.Close()
	if !l.Flush(10 * time.Second) {
		t.Fatal("the disk works, but nothing was stored")
	}
	again, err := Open(l.opt)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := again.Snapshot(); len(b) != maxActions+500 {
		t.Errorf("%d blocks after a restart", len(b))
	}
}
