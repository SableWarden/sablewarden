package proxy

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Many applications do not answer a wrong password with status 401. They show the form
// again, send the browser back to it or put the error into JSON. This file recognises
// such answers. Only the result is counted: no password and no answer is stored.

// answer holds what the application said to one request with a body.
type answer struct {
	status   int
	location string
	kind     string // "html", "json" or "" when the body was not copied
	encoding string
	body     *spyBody
}

type answerKey struct{}

// note keeps what is needed to judge the answer. The answer itself streams on unchanged.
func (a *answer) note(r *http.Response) {
	a.status = r.StatusCode
	switch {
	case r.StatusCode >= 300 && r.StatusCode < 400:
		a.location = r.Header.Get("Location")
	case r.StatusCode == http.StatusOK && r.Request.Method == http.MethodPost:
		media := strings.ToLower(r.Header.Get("Content-Type"))
		switch {
		case strings.HasPrefix(media, "text/html") && loginPage.MatchString(r.Request.URL.Path):
			a.kind = "html"
		case strings.HasPrefix(media, "application/") && strings.Contains(media, "json"):
			a.kind = "json"
		default:
			return
		}
		a.encoding = r.Header.Get("Content-Encoding")
		a.body = &spyBody{ReadCloser: r.Body}
		r.Body = a.body
	}
}

var (
	// A field for a password in a form, in JSON, in GraphQL or in a form with files.
	passwordField = regexp.MustCompile(`(?i)(?:passw\w*|passphrase|pwd|haslo|(?:^|[^a-z])pass)(?:\]|\\?["'])?\s*[=:]|\bname="?[\w\[.-]*(?:passw\w*|pwd|pass|haslo)\]?"`)
	loginPage     = regexp.MustCompile(`(?i)log-?in|sign-?in|logon|session`)
	loginEnd      = regexp.MustCompile(`(?i)(?:^|/)(?:[\w-]*log-?in|sign-?in|logon)(?:\.\w+)?/?$`)
	// Forms where a password is chosen, not guessed.
	chosen       = regexp.MustCompile(`(?i)regist|sign-?up|reset|forgot|recover|(?:^|[/_-])(?:join|change)`)
	passwordForm = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']?password\b`)
	errorQuery   = regexp.MustCompile(`(?i)^(?:login_?|auth_?)?(?:errors?|fail(?:ed|ure)?|invalid)$`)
	wrongText    = regexp.MustCompile(`(?i)\b(?:invalid|incorrect|wrong|bad)\s+(?:user ?name|user|e-?mail|login|password|credentials)|(?:password|credentials|login)\s+(?:is|are|was)\s+(?:invalid|incorrect|wrong|not correct)|(?:nieprawidłow|niepoprawn|błędn)\pL*\s+(?:login|hasło|has[łl]a|dane|e-?mail|nazwa)`)
)

// refusedLogin reports whether the application refused a password without saying 401.
func (a *answer) refusedLogin(q detect.Request, sent string) bool {
	return asksLogin(q, sent) && a.refused(q)
}

// asksLogin reports whether a request tries a password.
func asksLogin(q detect.Request, sent string) bool {
	return q.Method == http.MethodPost && !chosen.MatchString(q.Path) && passwordField.MatchString(sent)
}

func (a *answer) refused(q detect.Request) bool {
	switch {
	case a.status == 400 || a.status == 403 || a.status == 422 || a.status == 429:
		return true
	case a.location != "":
		return sentBack(q.Path, a.location)
	case a.body == nil:
		return false
	}
	text := a.body.text(a.encoding)
	if a.kind == "html" {
		return passwordForm.MatchString(text)
	}
	return jsonRefusal(text)
}

// sentBack looks at a redirect. A correct password can also lead to a page below the
// form, for example the one for a second step, so the target has to be a form itself.
func sentBack(path, location string) bool {
	u, err := url.Parse(location)
	if err != nil {
		return false
	}
	for k, v := range u.Query() {
		if errorQuery.MatchString(k) && !empty(v[0]) || k == "login" && strings.HasPrefix(v[0], "fail") {
			return true
		}
	}
	if u.RawQuery == "error" || strings.HasPrefix(u.RawQuery, "error&") { // Spring
		return true
	}
	return loginPage.MatchString(path) && (loginEnd.MatchString(u.Path) || strings.TrimRight(u.Path, "/") == strings.TrimRight(path, "/"))
}

// jsonRefusal reads the first level of a short JSON answer.
func jsonRefusal(text string) bool {
	var m map[string]any
	if json.Unmarshal([]byte(text), &m) != nil {
		return false
	}
	for k, v := range m {
		switch strings.ToLower(k) {
		case "success", "ok", "authenticated", "logged_in", "loggedin":
			if v == false || v == 0.0 || v == "false" {
				return true
			}
		case "error", "errors", "err":
			if !empty(v) {
				return true
			}
		case "status", "result", "code":
			switch s := v.(type) {
			case string:
				switch strings.ToLower(s) {
				case "error", "fail", "failed", "failure", "unauthorized", "invalid", "denied":
					return true
				}
			case float64:
				if s == 400 || s == 401 || s == 403 || s == 422 {
					return true
				}
			}
		case "message", "msg", "detail":
			if s, ok := v.(string); ok && wrongText.MatchString(s) {
				return true
			}
		}
	}
	return false
}

// empty reports whether a field for errors says that there is none.
func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case bool:
		return !v
	case float64:
		return v == 0
	case string:
		return v == "" || v == "0" || v == "false" || v == "null" || v == "none"
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}
