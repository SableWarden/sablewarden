package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func setup(max int) (*Engine, *[]Event, *time.Time) {
	var got []Event
	now := time.Unix(1_800_000_000, 0)
	e := New(max, nil, func(ev Event) { got = append(got, ev) })
	e.now = func() time.Time { return now }
	return e, &got, &now
}

func req(ip, path, ua string) Request {
	return Request{Client: netip.MustParseAddr(ip), Method: "GET", Path: path, UserAgent: ua}
}

func last(ev []Event) Event { return ev[len(ev)-1] }

func TestWeakSignalsNeverReachHigh(t *testing.T) {
	e, got, _ := setup(10)
	for i := range 400 {
		r := req("192.0.2.1", fmt.Sprintf("/p%d", i), "nuclei/3")
		e.Seen(r)
		e.Status(r, 404)
	}
	for _, d := range []string{"/a", "/b", "/c", "/d", "/e"} {
		e.Decoy(req("192.0.2.1", d, "nuclei/3"), d)
	}
	if l := last(*got); l.Level != "medium" || l.Score != weakCeiling {
		t.Fatalf("got %s %d", l.Level, l.Score)
	}
}

func TestAgentUserAgent(t *testing.T) {
	e, got, _ := setup(10)
	e.Seen(req("192.0.2.1", "/", "artex-enrich/1.0"))
	if l := last(*got); l.Level != "medium" {
		t.Fatalf("a spoofable header alone gave %s", l.Level)
	}
	e.Decoy(req("192.0.2.1", "/.env", "artex-enrich/1.0"), "/.env")
	if l := last(*got); l.Level != "high" {
		t.Fatalf("got %s", l.Level)
	}
}

func TestCanaryLinksAddresses(t *testing.T) {
	e, got, _ := setup(10)
	e.Canary(req("192.0.2.2", "/", ""), "api_key", netip.MustParseAddr("192.0.2.1"), true)
	if l := last(*got); l.Level != "high" || l.LinkedTo != "192.0.2.1" {
		t.Fatalf("%+v", l)
	}
	e.Canary(req("192.0.2.3", "/", ""), "api_key", netip.MustParseAddr("192.0.2.3"), true)
	if l := last(*got); l.Level != "high" || l.LinkedTo != "" {
		t.Fatalf("%+v", l)
	}
}

func TestSlowBrowsingAndAssetsAreQuiet(t *testing.T) {
	e, got, now := setup(10)
	for i := range slowErrors - 1 {
		r := req("192.0.2.1", fmt.Sprintf("/page-%d", i), "Mozilla/5.0")
		e.Seen(r)
		e.Status(r, 404)
		a := req("192.0.2.1", fmt.Sprintf("/img/%d.png", i), "Mozilla/5.0")
		e.Seen(a)
		e.Status(a, 404)
		*now = now.Add(4 * time.Second)
	}
	if len(*got) != 0 {
		t.Fatalf("%+v", *got)
	}
}

func TestRepeatsAreQuietAndExpire(t *testing.T) {
	e, got, now := setup(10)
	r := req("192.0.2.1", "/.env", "")
	for range 50 {
		e.Decoy(r, "/.env")
	}
	if len(*got) != 1 {
		t.Fatalf("%d events", len(*got))
	}
	*now = now.Add(signalTTL)
	e.Decoy(r, "/.env")
	if len(*got) != 2 {
		t.Fatalf("%d events after expiry", len(*got))
	}
}

func TestMemoryIsBounded(t *testing.T) {
	e, _, _ := setup(100)
	e.Decoy(req("192.0.2.1", "/.env", ""), "/.env")
	for i := range 5000 {
		e.Seen(req(fmt.Sprintf("10.0.%d.%d", i/256, i%256), "/", ""))
	}
	if len(e.clients) > 100 {
		t.Fatalf("%d clients", len(e.clients))
	}
	if e.clients[netip.MustParseAddr("192.0.2.1")] == nil {
		t.Fatal("a flagged visitor was dropped before unremarkable ones")
	}
	for i := range 5000 { // also when every visitor is flagged
		e.Decoy(req(fmt.Sprintf("10.1.%d.%d", i/256, i%256), "/.env", ""), "/.env")
	}
	if len(e.clients) > 100 {
		t.Fatalf("%d flagged clients", len(e.clients))
	}
}

func TestKeyAndClean(t *testing.T) {
	if k := Key(netip.MustParseAddr("2001:db8:1:2:3::4")); k.String() != "2001:db8:1:2::" {
		t.Error(k)
	}
	if k := Key(netip.MustParseAddr("::ffff:192.0.2.1")); k.String() != "192.0.2.1" {
		t.Error(k)
	}
	if s := Clean("a\x1b[31m\nb\u202e"+strings.Repeat("x", 50), 10); s != "a?[31m?b?x..." {
		t.Errorf("%q", s)
	}
}

func TestEvidence(t *testing.T) {
	var got []Evidence
	now := time.Unix(1_800_000_000, 0)
	e := New(10, func(p Evidence) string { got = append(got, p); return "blocked" }, func(Event) {})
	e.now = func() time.Time { now = now.Add(time.Second); return now }
	origin := netip.MustParseAddr("192.0.2.1")

	victim := req("192.0.2.9", "/", "Mozilla/5.0")
	e.Canary(victim, "api_key", origin, false)
	for _, d := range []string{"/a", "/b", "/c", "/d"} {
		e.Decoy(victim, d)
	}
	if len(got) != 0 {
		t.Fatalf("a forged link was taken as proof: %+v", got)
	}
	e.Canary(req("192.0.2.2", "/", ""), "api_key", origin, true)
	e.Canary(req("192.0.2.2", "/", ""), "api_key", origin, true)
	if len(got) != 2 || got[0].Origin != origin {
		t.Fatalf("repeated proof must count each time: %+v", got)
	}
	e.Seen(req("192.0.2.2", "/", "")) // an ordinary request afterwards is not new proof
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	e.Seen(req("192.0.2.3", "/", "artex"))
	if len(got) != 2 {
		t.Fatal("a user agent alone was taken as proof")
	}
	e.Decoy(req("192.0.2.3", "/.env", "artex"), "/.env")
	e.Seen(req("192.0.2.3", "/", "artex"))
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
}

func TestOneNetworkCannotFillTheLog(t *testing.T) {
	e, got, now := setup(5000)
	for i := range 3000 {
		e.Decoy(req(fmt.Sprintf("2001:db8:7:%x::1", i), "/.env", "x"), "/.env")
	}
	if len(*got) != maxFindings || !strings.Contains(last(*got).Detail, "2001:db8:7::/48") {
		t.Fatal(len(*got), last(*got).Detail)
	}
	e.Decoy(req("2001:db8:8::1", "/.env", "x"), "/.env")
	if len(*got) != maxFindings+1 {
		t.Error("another network was silenced")
	}
	*now = now.Add(time.Hour)
	e.Decoy(req("2001:db8:7:ffff::1", "/.env", "x"), "/.env")
	if len(*got) != maxFindings+2 {
		t.Error("the network stays silent after an hour")
	}
}
