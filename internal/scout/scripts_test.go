package scout

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestScripts(t *testing.T) {
	t.Parallel()
	claims := func(role string) string {
		return "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(`{"role":"`+role+`","iss":"x"}`)) + ".c2lnbmF0dXJlMTIz"
	}
	stripe := "sk_" + "live_" + strings.Repeat("a1", 12)
	o, hits := site(t, true, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<script src="/js/app.js?v=1"></script><link rel="modulepreload" href="/js/lib.js"><script src="https://cdn.example/x.js"></script>`)
		case "/js/app.js":
			io.WriteString(w, `const a="`+stripe+`",b="pk_live_`+strings.Repeat("b2", 12)+`",c="`+claims("service_role")+`"`+"\n//# sourceMappingURL=app.js.map")
		case "/js/lib.js":
			io.WriteString(w, `const anon="`+claims("anon")+`"`)
		case "/js/app.js.map":
			io.WriteString(w, `{"version":3,"sources":["a.ts"]}`)
		case "/openapi.json":
			io.WriteString(w, `{"openapi": "3.1.0"}`)
		case "/.mcp.json":
			io.WriteString(w, `{"mcpServers": {}}`)
		case "/swagger.json":
			io.WriteString(w, `<html>"swagger": "2.0"`)
		default:
			http.NotFound(w, r)
		}
	})
	r, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	got := ids(r.Findings)
	for _, want := range []string{"secret_in_script JavaScript", "source_map JavaScript", "api_docs /openapi.json", "config_file /.mcp.json"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	if slices.Contains(got, "api_docs /swagger.json") {
		t.Error("an HTML page was taken for an API description")
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), stripe) || !strings.Contains(string(b), "Stripe secret key, Supabase service_role key in /js/app.js") {
		t.Errorf("report: %s", b)
	}
	for _, h := range *hits {
		if !strings.HasPrefix(h, "GET ") {
			t.Errorf("the Scout sent %s", h)
		}
	}
}

func TestPublicKeysAreFine(t *testing.T) {
	if got := secretsIn([]byte("pk_live_" + strings.Repeat("b2", 12) + ` "-----BEGIN PRIVATE KEY-----" AIza` + strings.Repeat("x", 35))); len(got) > 0 {
		t.Errorf("false alarm %v", got)
	}
}
