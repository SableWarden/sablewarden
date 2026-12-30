package canary

import (
	"encoding/hex"
	"fmt"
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
			if seen[tok] {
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
	tok := m.Token("db_password", netip.MustParseAddr("203.0.113.9")) // the kind without a prefix
	last := "0"
	if tok[len(tok)-1] == '0' {
		last = "1"
	}
	flipped := tok[:len(tok)-1] + last
	for _, s := range []string{"", flipped, tok[1:], tok + "0", strings.Repeat("ab", 24), strings.Repeat("a", len(tok)), strings.Repeat("0", len(tok)), strings.Repeat("f", 1<<16)} {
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

// Whoever reads this repository must not be able to filter the credentials.
func TestShapesDifferBetweenInstallations(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.9")
	lengths, prefixes, oldLook := map[int]int{}, map[string]int{}, 0
	const sites = 400
	for i := range sites {
		m, err := New(derive([]byte("test"), fmt.Sprint(i)))
		if err != nil {
			t.Fatal(err)
		}
		own := map[int]bool{}
		for _, k := range m.kinds {
			if k.was != "" && k.set == k.was {
				continue // never handed out
			}
			tok := m.Token(k.name, addr)
			if h, ok := m.Find("x " + tok); !ok || h.Kind != k.name || h.Origin != addr {
				t.Fatalf("site %d does not know its own %s %q", i, k.name, tok)
			}
			lengths[k.length]++
			own[k.length] = true
			prefixes[k.prefix]++
			if len(tok) == oldLen && strings.Trim(tok, hexSet) == "" {
				oldLook++
			}
		}
		if len(own) != len(Kinds) {
			t.Fatalf("site %d has two kinds of one length", i)
		}
	}
	for n, count := range lengths {
		if count > sites*len(Kinds)/4 {
			t.Errorf("%d of all credentials have %d characters", count, n)
		}
	}
	if len(lengths) < 8 || len(prefixes) < 4 || oldLook > 0 {
		t.Errorf("lengths %v, prefixes %v, old look %d", lengths, prefixes, oldLook)
	}
}

func TestFoundInEveryEncoding(t *testing.T) {
	addr := netip.MustParseAddr("203.0.113.9")
	for i := range 50 {
		m, _ := New(derive([]byte("test"), fmt.Sprint(i)))
		for _, k := range Kinds {
			tok := m.Token(k, addr)
			for _, f := range []string{"%s", "Bearer %s", "administrator:%s", "/x/%s/y", `{"password":"%s"}`, `"line\n%s\n"`, `\u0022%s\u0022`, "p=%%22%s%%22", "a=%%3D%s&b=1", "'%s'", "\x00%s\xff"} {
				if _, ok := m.Find(fmt.Sprintf(f, tok)); !ok {
					t.Errorf("not found: %q with %s", f, tok)
				}
			}
		}
	}
	m := minter(t, "a")
	for _, s := range []string{`\`, `\u`, `\u00`, "%", "%2", "%22"} {
		m.Find(s) // must not run past the end
	}
}

// Attackers may still hold credentials that version 0.8 handed out.
func TestOldCredentialsStillLeadBack(t *testing.T) {
	m := minter(t, "a")
	for _, k := range m.kinds {
		addr := netip.MustParseAddr("203.0.113.9")
		ip := addr.As16()
		raw := make([]byte, 16)
		k.block.Encrypt(raw, ip[:])
		old := hex.EncodeToString(append(raw, derive(k.mac, string(raw))[:oldMac]...))
		if h, ok := m.Find("password=" + old); !ok || h.Kind != k.name || h.Origin != addr {
			t.Errorf("%s: %v %v", k.name, h, ok)
		}
	}
}

// Whoever stole a password from version 0.12 can still be caught with it.
func TestKnowsPasswordsThatLookedLikeHashes(t *testing.T) {
	m, err := New([]byte(strings.Repeat("\x01", 32)))
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("203.0.113.9")
	h, ok := m.Find("password=4097712db9238603e0a6a14d56a1b3b7")
	if !ok || h.Kind != "admin_password" || h.Origin != addr {
		t.Errorf("old password: %v %v", h, ok)
	}
	if now := m.Token("admin_password", addr); len(now) != 32 || strings.Trim(now, hexSet) == "" {
		t.Errorf("%q still looks like a hash", now)
	}
}
