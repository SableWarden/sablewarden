package logs

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestListsAreRead(t *testing.T) {
	const csv = "type,value,confidence,context,source,review_by\n" +
		"domain,example.com,high,x,y,\n" +
		"ipv4,203.0.113.7,medium,\"VPN exit, seen once\",Example Labs,2026-11-01\n" +
		"ipv4,198.51.100.0/24,low,a range,,\n"
	l, err := ReadList(strings.NewReader("\ufeff" + csv))
	if err != nil || l.Len() != 2 {
		t.Fatal(l, err)
	}
	e, ok := l.find(mustAddr("203.0.113.7"))
	if !ok || e.Note != "VPN exit, seen once, from Example Labs" || e.Confidence != "medium" || e.Until.Format(time.DateOnly) != "2026-11-01" {
		t.Errorf("%v %+v", ok, e)
	}
	if _, ok := l.find(mustAddr("198.51.100.99")); !ok {
		t.Error("the range was not found")
	}
	l, err = ReadList(strings.NewReader("# attackers\n\n203.0.113[.]7\r\n203.0.113.7\n::ffff:192.0.2.1 seen\n2001:db8::/32;x\nnot an address\n0.0.0.0/0\n"))
	if err != nil || l.Len() != 3 {
		t.Fatal(l, err)
	}
	for a, want := range map[string]bool{"203.0.113.7": true, "192.0.2.1": true, "2001:db8::5": true, "192.0.2.2": false} {
		if _, ok := l.find(mustAddr(a)); ok != want {
			t.Errorf("%s: %v", a, ok)
		}
	}
	l, err = ReadList(strings.NewReader("name,ip,context\r\n\"a, b\",203.0.113.7,\"open quote\r\n\r\nc,203.0.113.8,x\r\n"))
	if err != nil || l.Len() != 2 {
		t.Error("one open quote swallowed the rest of the list:", l, err)
	}
	for _, s := range []string{"", "hello\n", "type,value\ndomain,example.com\n"} {
		if _, err := ReadList(strings.NewReader(s)); err == nil {
			t.Errorf("%q was taken for a list", s)
		}
	}
}

func TestAMatchIsOnlyAHint(t *testing.T) {
	list, err := ReadList(strings.NewReader("203.0.113.5\n203.0.113.6\n203.0.113.7\n"))
	if err != nil {
		t.Fatal(err)
	}
	log := entry(0, "203.0.113.5", "GET /", 200, 900, "-", browser) + entry(time.Minute, "192.0.2.10", "GET /", 200, 900, "-", browser)
	for i, p := range []string{"/.env", "/.git/config", "/backup.zip", "/.aws/credentials"} {
		log += entry(time.Hour+time.Duration(i)*time.Second, "203.0.113.6", "GET "+p, 404, 10, "-", "python-requests/2")
	}
	r, err := Check(list, strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Found) != 2 || r.Found[0].Client != mustAddr("203.0.113.6") || !r.Found[0].Attacked || r.Found[0].Requests != 4 || r.Found[1].Attacked {
		t.Errorf("%+v", r.Found)
	}
	for _, b := range r.Block() {
		if b.Contains(mustAddr("203.0.113.5")) {
			t.Error("a match alone put a visitor on the block list")
		}
	}
}

var mustAddr = netip.MustParseAddr
