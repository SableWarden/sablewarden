// Package eventlog writes findings as JSON lines and keeps the files small.
package eventlog

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Keep is the number of rotated files kept beside the current one.
const Keep = 4

// Log is an append only file with rotation by size.
type Log struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

// Open opens or creates the log.
func Open(path string, max int64) (*Log, error) {
	l := &Log{path: path, max: max}
	return l, l.open()
}

func (l *Log) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, st.Size()
	return nil
}

// Write appends one record as a JSON line.
func (l *Log) Write(e any) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil { // an earlier rotation failed: try again
		if err := l.open(); err != nil {
			return err
		}
	}
	if l.size > 0 && l.size+int64(len(b)) > l.max {
		l.f.Close()
		l.f = nil
		for i := Keep - 1; i >= 1; i-- {
			if err := os.Rename(rotated(l.path, i), rotated(l.path, i+1)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		if err := os.Rename(l.path, rotated(l.path, 1)); err != nil {
			return err
		}
		if err := l.open(); err != nil {
			return err
		}
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	return err
}

func rotated(p string, i int) string { return fmt.Sprintf("%s.%d", p, i) }

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	return l.f.Close()
}

// Read calls fn for each stored event, oldest first. Damaged lines are counted.
func Read(path string, fn func(detect.Event)) (bad int, err error) {
	files := []string{}
	for i := Keep; i >= 1; i-- {
		files = append(files, rotated(path, i))
	}
	found := false
	for _, name := range append(files, path) {
		f, err := os.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return bad, err
		}
		found = true
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var e detect.Event
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				bad++
				continue
			}
			fn(e)
		}
		err = sc.Err()
		f.Close()
		if err != nil {
			return bad, err
		}
	}
	if !found {
		return 0, fmt.Errorf("no event log at %s", path)
	}
	return bad, nil
}
