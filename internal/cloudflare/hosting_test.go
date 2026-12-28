package cloudflare

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../hosting/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The files for other hosting providers repeat our lists, so they must not fall behind.
func TestNetlifyFilesHaveTheSameLists(t *testing.T) {
	word := regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	for file, want := range map[string][]string{"sablewarden-tools.js": tools, "sablewarden-requests.js": texts} {
		_, list, _ := strings.Cut(read(t, "netlify/"+file), "= [\n")
		list, _, _ = strings.Cut(list, "\n];")
		var got []string
		for _, m := range word.FindAllStringSubmatch(list, -1) {
			got = append(got, m[1])
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s has another list:\n%q\n%q", file, got, want)
		}
	}
}

func TestVercelRules(t *testing.T) {
	rules := map[string]*regexp.Regexp{}
	for _, m := range regexp.MustCompile(`--condition '(.*)'`).FindAllStringSubmatch(read(t, "vercel.sh"), -1) {
		var c struct{ Type, Op, Value string }
		if err := json.Unmarshal([]byte(m[1]), &c); err != nil {
			t.Fatalf("%v in %s", err, m[1])
		}
		if c.Op == "re" {
			rules[c.Type] = regexp.MustCompile(c.Value)
		}
	}
	ua, path := rules["user_agent"], rules["raw_path"]
	if ua == nil || path == nil {
		t.Fatal("a rule is missing")
	}
	for _, name := range append([]string{"WPScan v3.8", "Mozilla/5.00 (Nikto/2.1.6)", "Fuzz Faster U Fool v2.1"}, tools...) {
		if !ua.MatchString(name) {
			t.Errorf("%q gets through", name)
		}
	}
	for _, name := range []string{"", "Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0", "Googlebot/2.1", "curl/8.5.0", "Stripe/1.0"} {
		if ua.MatchString(name) {
			t.Errorf("%q is stopped", name)
		}
	}
	for _, p := range []string{"/.env", "//.env.local", "/.git/config", "/wp-login.php", "/actuator/env"} {
		if !path.MatchString(p) {
			t.Errorf("%s gets through", p)
		}
	}
	for _, p := range []string{"/", "/.well-known/security.txt", "/blog/wp-admin-tips", "/api/env", "/environment"} {
		if path.MatchString(p) {
			t.Errorf("%s is stopped", p)
		}
	}
}
