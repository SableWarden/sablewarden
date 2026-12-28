package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SableWarden/sablewarden/internal/detect"
)

func TestRefusedLoginsWithout401(t *testing.T) {
	const form, page = "username=anna&password=guess", `<form><input name=u><input class="x" type="password"></form>`
	const jsonType = "application/json; charset=utf-8"
	for name, c := range map[string]struct {
		path, body     string
		status         int
		location, kind string
		answer         string
		want           bool
	}{
		"401":                   {"/login", form, 401, "", "", "", true},
		"400":                   {"/api/auth", `{"email":"a","password":"b"}`, 400, "", jsonType, "{}", true},
		"422 in rails":          {"/users/sign_in", "user%5Bemail%5D=a&user%5Bpassword%5D=b", 422, "", "text/html", page, true},
		"wordpress":             {"/wp-login.php", "log=admin&pwd=x", 200, "", "text/html; charset=UTF-8", page, true},
		"laravel":               {"/login", form, 302, "http://shop.example/login", "", "", true},
		"spring":                {"/login", form, 302, "/login?error", "", "", true},
		"error in the address":  {"/auth", form, 303, "/?error=credentials", "", "", true},
		"success false":         {"/api/auth", `{"password":"b"}`, 200, "", jsonType, `{"success":false}`, true},
		"json message":          {"/api/auth", `{"password":"b"}`, 200, "", jsonType, `{"message":"Invalid credentials"}`, true},
		"polish message":        {"/api/auth", `{"haslo":"b"}`, 200, "", jsonType, `{"message":"Nieprawid\u0142owe has\u0142o"}`, true},
		"graphql":               {"/graphql", `{"query":"mutation{login(password:\"b\"){token}}"}`, 200, "", jsonType, `{"data":null,"errors":[{"message":"no"}]}`, true},
		"form with files":       {"/login", "--x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nb\r\n--x--", 200, "", "text/html", page, true},
		"right password":        {"/login", form, 302, "/account", "", "", false},
		"second step":           {"/login", form, 302, "/login/verify", "", "", false},
		"right password, json":  {"/api/login", `{"password":"b"}`, 200, "", jsonType, `{"success":true,"error":null,"errors":[],"token":"x"}`, false},
		"right password, page":  {"/login", form, 200, "", "text/html", "<h1>Welcome</h1>", false},
		"new account":           {"/register", form, 422, "", "text/html", page, false},
		"account made":          {"/signup", form, 302, "/login", "", "", false},
		"password reset":        {"/password/reset", form, 302, "/login", "", "", false},
		"other form":            {"/contact", "message=hello&passenger=2", 400, "", "", "", false},
		"part of a word":        {"/tools", "compass=north", 400, "", "", "", false},
		"exchange":              {"/exchange/login", form, 302, "/exchange/login", "", "", true},
		"other json":            {"/api/cart", `{"item":5}`, 200, "", jsonType, `{"success":false}`, false},
		"application is broken": {"/login", form, 500, "", "", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
				io.Copy(io.Discard, q.Body)
				if c.location != "" {
					w.Header().Set("Location", c.location)
				}
				w.Header().Set("Content-Type", c.kind)
				w.WriteHeader(c.status)
				io.WriteString(w, c.answer)
			}, nil)
			kind := "application/x-www-form-urlencoded"
			if c.body[0] == '{' {
				kind = "application/json"
			} else if c.body[0] == '-' {
				kind = "multipart/form-data; boundary=x"
			}
			for range 20 {
				req, _ := http.NewRequest("POST", r.front.URL+c.path, strings.NewReader(c.body))
				req.Header.Set("Content-Type", kind)
				resp, err := client.Transport.RoundTrip(req) // follows no redirects
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if string(b) != c.answer || resp.StatusCode != c.status {
					t.Fatalf("the answer changed: %d %q", resp.StatusCode, b)
				}
			}
			if got := r.saw(detect.SigLogins, c.want); got != c.want {
				t.Errorf("counted %v, want %v", got, c.want)
			}
		})
	}
}

// saw waits for a signal, because bodies are checked after the answer has left.
func (r *rig) saw(signal string, wait bool) bool {
	for i := 0; ; i++ {
		r.mu.Lock()
		found := slices.ContainsFunc(r.events, func(e detect.Event) bool { return e.Signal == signal })
		r.mu.Unlock()
		if found || !wait && i == 5 || i == 200 {
			return found
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCompressedAnswerIsReadAndUnchanged(t *testing.T) {
	var zipped bytes.Buffer
	z := gzip.NewWriter(&zipped)
	io.WriteString(z, `{"ok":false}`)
	z.Close()
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(zipped.Bytes())
	}, nil)
	for range 20 {
		if _, b := send(t, "POST", r.front.URL+"/api/auth", `{"password":"x"}`, http.Header{"Accept-Encoding": {"gzip"}}); b != zipped.String() {
			t.Fatal("the answer changed")
		}
	}
	if !r.saw(detect.SigLogins, true) {
		t.Error("not counted")
	}
}

// An answer must not wait until the application has finished it.
func TestAnswerStillStreams(t *testing.T) {
	finish := make(chan struct{})
	r := newRig(t, func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"a":`)
		w.(http.Flusher).Flush()
		<-finish
	}, nil)
	defer close(finish)
	got := make(chan string, 1)
	go func() {
		resp, err := client.Post(r.front.URL+"/api/login", "application/json", strings.NewReader(`{"password":"x"}`))
		if err != nil {
			got <- err.Error()
			return
		}
		b := make([]byte, 5)
		io.ReadFull(resp.Body, b)
		resp.Body.Close()
		got <- string(b)
	}()
	select {
	case s := <-got:
		if s != `{"a":` {
			t.Error(s)
		}
	case <-time.After(3 * time.Second):
		t.Error("the answer was held back")
	}
}
