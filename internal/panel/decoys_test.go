package panel

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/plan"
	"github.com/SableWarden/sablewarden/internal/scout"
)

func TestDecoyPage(t *testing.T) {
	p, _, base, c, calls, sent, _ := withModel(t, `{"summary":"Two fit.","picks":[{"path":"/wp-config.php.old","why":"<b>WordPress</b>"},{"path":"/dump.sql","why":"Common."}]}`)
	m, _ := canary.New([]byte(strings.Repeat("k", 32)))
	d, _ := decoy.New(m, "/fake-admin", nil)
	used := map[string]bool{"/credentials.txt": true}
	p.Plan(d, func(_ context.Context, paths []string) (*plan.Look, error) {
		l := &plan.Look{Tech: []string{"wordpress", "php"}, Free: map[string]bool{}}
		for _, x := range paths {
			l.Free[x] = !used[x]
		}
		return l, nil
	})
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		resp, err := c.PostForm(base+path, form)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, get(t, c, base+"/decoys")
	}
	if post("/decoys/add", url.Values{"path": {"/dump.sql"}}); d.Match("/dump.sql") != "" {
		t.Fatal("changed without a password")
	}
	c.PostForm(base+"/login", url.Values{"password": {pass}})
	_, body := post("/decoys/look", nil)
	if !strings.Contains(body, `value="/wp-config.php.old"`) || strings.Contains(body, `value="/credentials.txt"`) {
		t.Fatal(body)
	}
	if calls.Load() != 0 {
		t.Fatal("the model was asked without consent")
	}

	// The site starts to use a path after the look.
	used["/dump.sql"] = true
	if code, _ := post("/decoys/add", url.Values{"path": {"/dump.sql"}}); code != http.StatusConflict || d.Match("/dump.sql") != "" {
		t.Errorf("a decoy hides a real page, status %d", code)
	}
	if code, _ := post("/decoys/add", url.Values{"path": {"/index.html"}}); code != http.StatusBadRequest {
		t.Errorf("unknown path gave %d", code)
	}
	used["/dump.sql"] = false
	_, body = post("/decoys/look", nil)

	if code, _ := post("/decoys/ai", url.Values{"digest": {"wrong"}}); code != http.StatusConflict || calls.Load() != 0 {
		t.Error("an unseen text was sent")
	}
	post("/decoys/ai", url.Values{"digest": {digest.FindStringSubmatch(body)[1]}})
	body = waitFor(t, c, base+"/decoys", "Two fit.")
	if strings.Contains(body, "<b>") || strings.Contains(sent.Load().(string), "/credentials.txt") {
		t.Error("the answer is not escaped, or a used path was offered to the model")
	}
	if d.Match("/dump.sql") != "" {
		t.Error("the model turned on a decoy by itself")
	}
	_, body = post("/decoys/add", url.Values{"path": {"/dump.sql"}})
	if d.Match("/dump.sql") == "" || !strings.Contains(body, "Added by you") || !strings.Contains(body, "Two fit.") {
		t.Error("not added")
	}
	if post("/decoys/remove", url.Values{"path": {"/dump.sql"}}); d.Match("/dump.sql") != "" {
		t.Error("not removed")
	}
}

func TestScoutAdvice(t *testing.T) {
	p, _, base, c, calls, sent, dir := withModel(t, `{"answer":"Start with HTTPS.","enough_data":true}`)
	u, _ := url.Parse("http://shop.example")
	p.LetScout(u, "proof", nil, nil)
	(&scout.Report{Site: u.String(), Findings: []scout.Finding{{ID: "no_https", Severity: "high", Where: "shop.example"}}}).Save(dir)
	c.PostForm(base+"/login", url.Values{"password": {pass}})
	body := get(t, c, base+"/scout")
	if calls.Load() != 0 {
		t.Fatal("sent without consent")
	}
	c.PostForm(base+"/scout/ai", url.Values{"digest": {digest.FindStringSubmatch(body)[1]}})
	waitFor(t, c, base+"/scout", "Start with HTTPS.")
	if s := sent.Load().(string); strings.Contains(s, "shop.example") || !strings.Contains(s, "the_site") {
		t.Error(s)
	}
}
