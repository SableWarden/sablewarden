package logs

import (
	"bufio"
	"encoding/csv"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const maxListed = 1000000

// Listed is an address or a range on a list that somebody published.
type Listed struct {
	Range      netip.Prefix
	Note       string    // what the list says about it
	Confidence string    // in the words of the list
	Until      time.Time // the day by which the publisher wanted to look at it again
}

// List holds the addresses to look for.
type List struct {
	one    map[netip.Addr]Listed
	ranges []Listed // the narrowest first
}

// Len is the number of different addresses and ranges.
func (l *List) Len() int { return len(l.one) + len(l.ranges) }

func (l *List) find(a netip.Addr) (Listed, bool) {
	if e, ok := l.one[a]; ok {
		return e, true
	}
	for _, e := range l.ranges {
		if e.Range.Contains(a) {
			return e, true
		}
	}
	return Listed{}, false
}

func (l *List) add(e Listed) error {
	if e.Range.IsSingleIP() {
		if _, ok := l.one[e.Range.Addr()]; !ok {
			l.one[e.Range.Addr()] = e
		}
	} else if !slices.ContainsFunc(l.ranges, func(o Listed) bool { return o.Range == e.Range }) {
		l.ranges = append(l.ranges, e)
	}
	if len(l.one) > maxListed || len(l.ranges) > 10000 {
		return errors.New("the list is too long: at most 1000000 addresses and 10000 ranges")
	}
	return nil
}

// ReadList reads one address or range a line, or a CSV file with a column named value, ip
// or address. Lines without an address are left out, because such lists also name files
// and domains.
func ReadList(r io.Reader) (*List, error) {
	l := &List{one: map[netip.Addr]Listed{}}
	in := bufio.NewReaderSize(r, 64<<10)
	if bom, _ := in.Peek(3); string(bom) == "\ufeff" {
		in.Discard(3)
	}
	start, _ := in.Peek(4096)
	head, _, _ := strings.Cut(string(start), "\n")
	columns := map[string]int{}
	for i, name := range strings.Split(head, ",") {
		columns[strings.ToLower(strings.Trim(strings.TrimSpace(name), `"`))] = i
	}
	column := -1
	for _, name := range []string{"value", "ip", "address"} {
		if i, ok := columns[name]; ok {
			column = i
			break
		}
	}
	var err error
	if column >= 0 {
		err = l.readCSV(in, columns, column)
	} else {
		err = l.readLines(in)
	}
	if err != nil {
		return nil, err
	}
	if l.Len() == 0 {
		return nil, errors.New("the list has no address in it. It needs one address a line, or a CSV file with a column named value, ip or address")
	}
	slices.SortStableFunc(l.ranges, func(a, b Listed) int { return b.Range.Bits() - a.Range.Bits() })
	return l, nil
}

func (l *List) readLines(r io.Reader) error {
	s := bufio.NewScanner(r)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		f := strings.FieldsFunc(s.Text(), func(c rune) bool { return strings.ContainsRune(" \t\r,;", c) })
		if len(f) == 0 {
			continue
		}
		if p, ok := parseRange(f[0]); ok {
			if err := l.add(Listed{Range: p}); err != nil {
				return err
			}
		}
	}
	return s.Err()
}

func (l *List) readCSV(r io.Reader, columns map[string]int, column int) error {
	s := bufio.NewScanner(r)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		// Every line on its own, so that one open quote cannot swallow the rest of the list.
		c := csv.NewReader(strings.NewReader(s.Text()))
		c.LazyQuotes = true
		row, err := c.Read()
		if err != nil {
			continue // an empty line
		}
		get := func(names ...string) string {
			for _, n := range names {
				if i, ok := columns[n]; ok && i < len(row) && row[i] != "" {
					return row[i]
				}
			}
			return ""
		}
		if column >= len(row) {
			continue
		}
		p, ok := parseRange(row[column])
		if !ok {
			continue
		}
		e := Listed{Range: p, Confidence: get("confidence")}
		var note []string
		for _, s := range []string{get("context", "description", "note"), get("source")} {
			if s != "" {
				note = append(note, s)
			}
		}
		e.Note = strings.Join(note, ", from ")
		e.Until, _ = time.Parse(time.DateOnly, get("review_by"))
		if err := l.add(e); err != nil {
			return err
		}
	}
	return s.Err()
}

// parseRange also reads addresses such as 203.0.113[.]7, as reports write them.
func parseRange(s string) (netip.Prefix, bool) {
	s = strings.NewReplacer("[.]", ".", "[:]", ":").Replace(strings.TrimSpace(s))
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), p.Bits() > 0
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), true
}
