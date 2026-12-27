package canary

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func minter(t *testing.T, seed string) *Minter {
	t.Helper()
	m, err := New([]byte(strings.Repeat(seed, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRoundTrip(t *testing.T) {
	m := minter(t, "a")
	seen := map[string]bool{}
	for _, ip := range []string{"203.0.113.9", "203.0.113.10", "2001:db8::"} {
		for _, k := range Kinds {
			tok := m.Token(k, netip.MustParseAddr(ip))
			if seen[tok] || len(tok) != tokenLen {
				t.Fatalf("bad token %q", tok)
			}
			seen[tok] = true
			h, ok := m.Find("x=1&password=" + tok + "&y=2")
			if !ok || h.Kind != k || h.Origin.String() != ip {
				t.Fatalf("got %v %v for %s %s", h, ok, k, ip)
			}
		}
	}
}

func TestRejects(t *testing.T) {
	m := minter(t, "a")
	tok := m.Token("api_key", netip.MustParseAddr("203.0.113.9"))
	flipped := "0" + tok[1:]
	if tok[0] == '0' {
		flipped = "1" + tok[1:]
	}
	for _, s := range []string{"", flipped, tok[1:], tok + "0", strings.Repeat("ab", 24), strings.Repeat("f", 1<<16)} {
		if _, ok := m.Find(s); ok {
			t.Errorf("accepted %.60q", s)
		}
	}
	if _, ok := minter(t, "b").Find(tok); ok {
		t.Error("accepted a token of another installation")
	}
}

func TestSecretIsKeptAndPrivate(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadSecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadSecret(dir)
	if err != nil || string(a) != string(b) {
		t.Fatal("secret changed after a restart", err)
	}
	st, _ := os.Stat(filepath.Join(dir, "canary.key"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
}
