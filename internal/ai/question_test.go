package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/block"
	"github.com/SableWarden/sablewarden/internal/detect"
)

func TestHistoryCountsAndHidesAddresses(t *testing.T) {
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	h := NewHistory("What did 203.0.113.200 and 192.0.2.99 do?", 7, now)
	h.Event(detect.Event{Client: "203.0.113.1", Time: now.AddDate(0, 0, -20)}) // too old
	add := func(c string, score int, level string) {
		h.Event(detect.Event{Client: c, Time: now.Add(-time.Hour), Score: score, Level: level, Signal: detect.SigDecoy, LinkedTo: "203.0.113.200", Path: "/.env"})
	}
	add("203.0.113.200", 100, "high")
	for i := range 2000 { // a flood must not hide the worst visitor or grow the text
		add(fmt.Sprintf("198.51.%d.%d", 100+i/250, i%250), 40, "low")
	}
	h.Action(block.Action{Time: now, Action: "except", Target: "203.0.113.200/32", By: "panel"})
	h.Action(block.Action{Time: now, Action: "except", Target: "10.20.0.0/16", By: "panel"})
	h.Action(block.Action{Time: now, Action: "ai_request", Target: "203.0.113.200"})
	s, back := h.Text([]block.Block{{Client: netip.MustParseAddr("203.0.113.200"), Reason: "manual"}}, nil, true, false)

	var f facts
	if err := json.Unmarshal([]byte(s), &f); err != nil {
		t.Fatal(err)
	}
	if f.Totals.Findings != 2001 || f.Totals.Visitors != 2001 || f.Totals.ByRisk["high"] != 1 || f.Totals.Actions["ai_request"] != 0 {
		t.Errorf("%+v", f.Totals)
	}
	if len(f.Named) != 2 || f.Named[0].Findings+f.Named[1].Findings != 1 || len(f.NamedFindings) != 1 {
		t.Errorf("%+v", f.Named)
	}
	who := f.Top[0].Visitor
	if f.Top[0].Score != 100 || f.Blocks[0].Target != who || f.Actions[0].Target != who || !strings.Contains(f.Question, who) || !strings.HasPrefix(f.Actions[1].Target, "network_") {
		t.Errorf("labels differ: %s %+v %+v %q", who, f.Blocks, f.Actions, f.Question)
	}
	for _, leak := range []string{"203.0.113", "198.51.", "192.0.2", "10.20."} {
		if strings.Contains(s, leak) {
			t.Errorf("%s leaked", leak)
		}
	}
	if len(s) > 40000 {
		t.Error("too long", len(s))
	}
	last := f.Latest[len(f.Latest)-1].Visitor // a label with a number
	r := Reply{Answer: who + " and " + last}
	r.Restore(back)
	if r.Answer != "203.0.113.200 and 198.51.107.249" {
		t.Error(last, r.Answer)
	}
	if s, _ := h.Text(nil, nil, true, true); !strings.Contains(s, "203.0.113.200") {
		t.Error("share_addresses has no effect")
	}
}

func TestAsk(t *testing.T) {
	text := `{"answer":"One.\n\n<b>Two</b>","enough_data":true}`
	a, _ := service(t, "anthropic", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			System       string
			OutputConfig struct {
				Format struct {
					Schema struct{ Required []string }
				}
			} `json:"output_config"`
		}
		json.NewDecoder(r.Body).Decode(&b)
		if !strings.Contains(b.System, "enough_data") || len(b.OutputConfig.Format.Schema.Required) != 2 {
			t.Errorf("%+v", b)
		}
		reply(w, map[string]any{"stop_reason": "end_turn", "content": []any{map[string]any{"type": "text", "text": text}}})
	})
	x, err := a.Ask(context.Background(), "{}")
	if err != nil || len(x.Paragraphs()) != 2 || !x.Enough {
		t.Fatal(x, err)
	}
	for _, text = range []string{`{"answer":" ","enough_data":true}`, `{"answer":"x","enough_data":true,"run":"undo-all"}`, "no"} {
		if _, err := a.Ask(context.Background(), "{}"); !errors.Is(err, ErrBadAnswer) {
			t.Errorf("%s: %v", text, err)
		}
	}
}
