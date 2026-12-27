package junkmail

import (
	"os"
	"path/filepath"
	"testing"
)

func TestList(t *testing.T) {
	if n := len(builtIn()); n < 10000 {
		t.Fatalf("only %d domains", n)
	}
	l, err := New("", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Ordinary mailboxes, and services that hide an address but belong to one person.
	for _, d := range []string{"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com", "aol.com",
		"proton.me", "protonmail.com", "pm.me", "tuta.com", "tutanota.com", "fastmail.com", "hey.com", "zoho.com", "gmx.de", "gmx.net", "web.de", "t-online.de",
		"mail.ru", "yandex.ru", "qq.com", "163.com", "orange.fr", "free.fr", "libero.it", "seznam.cz",
		"wp.pl", "onet.pl", "op.pl", "o2.pl", "interia.pl", "interia.eu", "gazeta.pl", "tlen.pl", "poczta.fm", "vp.pl",
		"privaterelay.appleid.com", "mozmail.com", "duck.com", "simplelogin.com"} {
		if got := l.Match("anna@" + d); got != "" {
			t.Errorf("%s would lose customers", d)
		}
	}
	for in, want := range map[string]string{
		"x@mailinator.com": "mailinator.com", "X@Sub.MAILINATOR.com.": "mailinator.com", "mailinator.com": "mailinator.com",
		"x@notmailinator.com.example": "", "nothing": "", "": "", "x@com": "",
	} {
		if got := l.Match(in); got != want {
			t.Errorf("%q gave %q", in, got)
		}
	}
}

func TestOwnerDecides(t *testing.T) {
	f := filepath.Join(t.TempDir(), "more.txt")
	os.WriteFile(f, []byte("# mine\nJunk.Example # seen in May\n\n"), 0o600)
	l, err := New(f, []string{"mailinator.com"})
	if err != nil || l.Match("a@junk.example") == "" || l.Match("a@mailinator.com") != "" {
		t.Error(err)
	}
	if _, err := New(f+"x", nil); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestFind(t *testing.T) {
	l, _ := New("", nil)
	for _, c := range []struct{ kind, body, want string }{
		{"application/x-www-form-urlencoded", "name=a&email=bob%2B1%40mailinator.com&x=%zz", ""}, // the application cannot read it either
		{"application/x-www-form-urlencoded; charset=utf-8", "name=a&email=bob%2B1%40mailinator.com", "mailinator.com"},
		{"application/json", `{"user":{"email":"bob@mailinator.com"}}`, "mailinator.com"},
		{"application/json", `{"email":"bob\u0040mail\u0069nator.com"}`, "mailinator.com"},
		{"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nbob@mailinator.com\r\n--x--", "mailinator.com"},
		{"application/json", `{"email":"anna@gmail.com","note":"mailinator.com is bad"}`, ""},
	} {
		if got := l.Find(c.kind, c.body); got != c.want {
			t.Errorf("%s gave %q", c.body, got)
		}
	}
	for p, want := range map[string]bool{"/register": true, "/api/Users/": true, "/auth/sign-up": true, "/signup": true, "/users/12/orders": false, "/login": false, "/contact": false} {
		if SignUp(p) != want {
			t.Error(p)
		}
	}
}
