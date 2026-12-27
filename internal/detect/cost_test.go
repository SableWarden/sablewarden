package detect

import (
	"strings"
	"testing"
	"time"
)

// A request made to be expensive must not take the processor away from the site.
func TestHostileTextIsCheap(t *testing.T) {
	for name, s := range map[string]string{
		"words of SQL": strings.Repeat("select or 1 case when ' /*", 2400), "comments": strings.Repeat("/*", 32000),
		"half patterns": strings.Repeat("' or 1 = <img ;curl -a ", 2700), "encoded": strings.Repeat("%2527", 12000),
	} {
		best := time.Hour
		for range 5 {
			start := time.Now()
			Attacks(Decode(s), false)
			best = min(best, time.Since(start))
		}
		t.Log(name, best)
		if best > time.Second { // generous, because test machines differ
			t.Errorf("%s took %v", name, best)
		}
	}
}
