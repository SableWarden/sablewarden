// Package nginx writes the settings with which nginx sends SableWarden its part of the
// traffic, while the site itself stays with nginx.
package nginx

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"text/template"

	"github.com/SableWarden/sablewarden/internal/canary"
	"github.com/SableWarden/sablewarden/internal/decoy"
	"github.com/SableWarden/sablewarden/internal/proxy"
	"github.com/SableWarden/sablewarden/internal/scout"
)

// Options describe the installation.
type Options struct {
	Server string // where SableWarden listens
	Ask    bool   // nginx asks before it passes a request on, needed for blocks
	Minter *canary.Minter
	Decoys *decoy.Set
}

// Parts are the two files: one for the http block and one for the server block.
var Parts = []string{"http", "site"}

// Write writes one of the Parts.
func Write(w io.Writer, part string, o Options) error {
	name := func(s string) string { // differs between installations, so nobody can look for it
		return hex.EncodeToString(o.Minter.Filler("nginx:"+s, netip.Addr{}, 8))
	}
	return files.ExecuteTemplate(w, part, map[string]any{
		"Server": o.Server, "Ask": o.Ask, "Locations": locations(o.Decoys.Places()),
		"GatePath": name("gate"), "CopyPath": name("copy"),
		"Beside": proxy.BesideHeader, "ID": proxy.IDHeader, "URI": proxy.URIHeader, "Method": proxy.MethodHeader,
		"Gate": proxy.PartGate, "Copy": proxy.PartCopy, "Body": proxy.PartBody, "Away": proxy.PartAway,
	})
}

// locations are the paths of the decoys as nginx writes them.
func locations(places []decoy.Place) (out []string) {
	var anywhere []string
	for _, p := range places {
		switch {
		case p.Anywhere:
			anywhere = append(anywhere, regexp.QuoteMeta(p.Path))
		case p.Below:
			out = append(out, fmt.Sprintf(`~ "^%s(/|$)"`, regexp.QuoteMeta(p.Path)))
		default:
			out = append(out, fmt.Sprintf(`= "%s"`, p.Path))
		}
	}
	if len(anywhere) > 0 {
		out = append(out, `~ "(`+strings.Join(anywhere, "|")+`)$"`)
	}
	return append(out, `= "`+scout.ProofPath+`"`)
}

var files = template.Must(template.New("").Parse(`{{define "http"}}# Written by "sablewarden nginx http". It belongs into the http block, for example as
# /etc/nginx/conf.d/sablewarden.conf
upstream sablewarden {
	server {{.Server}};
	keepalive 32;
}
{{if .Ask}}map "$request_method:$http_content_length:$http_transfer_encoding" $sablewarden_body {
	default 1;
	"~^(GET|HEAD|OPTIONS):0?:$" 0;
}
{{end}}log_format sablewarden '$request_id $status $sent_http_location';
access_log syslog:server={{.Server}},tag=sablewarden sablewarden;
{{end}}{{define "headers"}}	proxy_http_version 1.1;
	proxy_set_header Connection "";
	proxy_set_header Host $http_host;
	proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
	proxy_set_header X-Forwarded-Proto $scheme;
	proxy_connect_timeout 200ms;{{end}}{{define "parts"}}	proxy_set_header {{.ID}} $request_id;
	proxy_set_header {{.URI}} $request_uri;
	proxy_set_header {{.Method}} $request_method;
	proxy_send_timeout 300ms;
	proxy_read_timeout 300ms;
	error_log /dev/null emerg;{{end}}{{define "site"}}# Written by "sablewarden nginx site". Include it as the first line of the server block
# of your site:  include /etc/nginx/snippets/sablewarden.conf;
#
# When SableWarden does not answer, the site goes on without it.
{{if .Ask}}
auth_request /{{.GatePath}};
location = /{{.GatePath}} {
	internal;
	proxy_pass http://sablewarden;
{{template "headers" .}}
	proxy_pass_request_body off;
	proxy_set_header Content-Length "";
	proxy_set_header {{.Beside}} {{.Gate}};
{{template "parts" .}}
	proxy_intercept_errors on;
	error_page 500 502 503 504 = @sablewarden_open;
}
location @sablewarden_open {
	auth_request off;
	return 204;
}
error_page 403 = @sablewarden_away;
location @sablewarden_away {
	auth_request off;
	mirror off;
	proxy_pass http://sablewarden;
{{template "headers" .}}
	proxy_set_header {{.Beside}} {{.Away}};
	proxy_intercept_errors off;
}
{{end}}
mirror /{{.CopyPath}};
location = /{{.CopyPath}} {
	internal;
{{if .Ask}}	if ($sablewarden_body = 0) {
		return 204;
	}
{{end}}	proxy_pass http://sablewarden;
{{template "headers" .}}
	proxy_set_header {{.Beside}} {{if .Ask}}{{.Body}}{{else}}{{.Copy}}{{end}};
{{template "parts" .}}
}

# Decoys. No page of your site may have one of these addresses.
{{range .Locations}}location {{.}} {
{{if $.Ask}}	auth_request off;
{{end}}	mirror off;
	proxy_pass http://sablewarden;
{{template "headers" $}}
	proxy_set_header {{$.Beside}} "";
	error_page 502 504 =404 @sablewarden_gone;
}
{{end}}location @sablewarden_gone {
{{if .Ask}}	auth_request off;
{{end}}	mirror off;
	return 404;
}
{{end}}`))
