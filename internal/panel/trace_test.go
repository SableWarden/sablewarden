package panel

import (
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

func TestTrace(t *testing.T) {
	p, now := &Panel{quarters: map[int64]quarter{}}, time.Date(2026, 12, 27, 18, 7, 0, 0, time.UTC)
	for _, e := range []struct {
		ago   time.Duration
		level string
	}{{0, "low"}, {time.Minute, "high"}, {2 * time.Minute, "medium"}, {time.Hour, "low"}, {25 * time.Hour, "high"}, {-time.Hour, "high"}} {
		p.note(detect.Event{Time: now.Add(-e.ago), Level: e.level}, now)
	}
	v := p.trace(now)
	last, hour := v.Bars[slots-1], v.Bars[slots-5]
	if v.Findings != 4 || len(v.Bars) != slots || last.Level != "high" || hour.Level != "low" || last.Height <= hour.Height || last.Y+last.Height != barHeight {
		t.Errorf("%d findings, last %+v, an hour ago %+v", v.Findings, last, hour)
	}
	p.note(detect.Event{Time: now.Add(30 * time.Hour), Level: "low"}, now.Add(30*time.Hour))
	if len(p.quarters) != 1 {
		t.Error("old quarters are kept")
	}
}
