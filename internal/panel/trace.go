package panel

import (
	"math"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// The trace shows the findings of the last day, one bar for each quarter of an hour.
const (
	slot      = 15 * time.Minute
	slots     = 96
	barHeight = 60
)

type quarter struct {
	count int
	level string // the worst
}

type bar struct {
	X, Y, Height int
	Level        string
}

type traceView struct {
	Bars     []bar
	Findings int
	From     time.Time
}

func slotOf(t time.Time) int64 { return t.Unix() / int64(slot/time.Second) }

// note counts a finding. p.mu must be held.
func (p *Panel) note(e detect.Event, now time.Time) {
	oldest := slotOf(now) - slots + 1
	for k := range p.quarters {
		if k < oldest {
			delete(p.quarters, k)
		}
	}
	k := slotOf(e.Time)
	if k < oldest || k > slotOf(now) {
		return
	}
	q := p.quarters[k]
	q.count++
	if detect.Rank(e.Level) > detect.Rank(q.level) {
		q.level = e.Level
	}
	p.quarters[k] = q
}

// trace draws the bars. p.mu must be held.
func (p *Panel) trace(now time.Time) traceView {
	first := slotOf(now) - slots + 1
	v := traceView{From: time.Unix(first*int64(slot/time.Second), 0)}
	for i := range slots {
		b := bar{X: i * 10, Height: 2}
		if q := p.quarters[first+int64(i)]; q.count > 0 {
			v.Findings += q.count
			// A logarithm keeps a single finding visible next to a flood.
			b.Height = min(barHeight, 10+int(12*math.Log2(float64(q.count))))
			b.Level = q.level
		}
		b.Y = barHeight - b.Height
		v.Bars = append(v.Bars, b)
	}
	return v
}
