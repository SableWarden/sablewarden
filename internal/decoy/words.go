package decoy

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"

	"github.com/SableWarden/sablewarden/internal/canary"
)

// choice is a word that an installation picks once. Its label is the place in the texts.
type choice struct {
	Label   string   `json:"label"`
	Options []string `json:"options"`
}

// Everyone can read this repository, so files that were the same everywhere could be left
// out by a list of their names. The secret of the installation decides, and all decoys of
// one site agree with each other. Later words can use earlier ones.
var vocabulary = []choice{
	{"admin", []string{"admin", "backoffice", "staff", "manage", "cms", "console", "office"}},
	{"app", []string{"app", "web", "main", "portal", "shop", "platform", "backend", "core", "site", "store"}},
	{"dbuser", []string{"{app}", "{app}_user", "{app}_rw", "dbuser", "web", "www", "svc_{app}"}},
	{"login", []string{"administrator", "admin", "root", "manager", "superuser", "sysadmin", "owner"}},
	{"table", []string{"service_settings", "settings", "app_config", "site_options", "parameters", "configuration", "{app}_settings"}},
	{"apikey", []string{"API_KEY", "API_TOKEN", "API_SECRET", "INTERNAL_API_KEY", "SERVICE_API_KEY", "BACKEND_API_TOKEN"}},
	{"githost", []string{"git.internal", "gitlab.internal", "git.corp", "code.internal", "git.lan", "gitea.internal", "git.local"}},
	{"team", []string{"web", "dev", "backend", "internal", "team", "platform"}},
	{"deployer", []string{"deploy", "ci", "builder", "gitlab-ci", "release", "bot"}},
	{"plugin", []string{"site-maintenance", "admin-tools", "custom-login", "site-helper", "staff-access"}},
	{"heading", []string{"Administration", "Backoffice", "Admin", "Control panel", "Staff area", "Management", "Console"}},
	{"signin", []string{"Sign in", "Log in", "Login", "Continue"}},
	{"note", []string{"staging and production use the same login for now, change it after the release",
		"temporary access, remove when the new login works", "login for the panel, do not send by email",
		"TODO move this to the password manager", "new password since the last incident"}},
	{"major", []string{"1", "2", "3"}},
	{"minor", []string{"0", "1", "2", "4", "7", "11"}},
	{"patch", []string{"0", "1", "2", "3", "5"}},
	{"line", []string{"27", "38", "41", "56", "73", "94", "112", "160"}},
	{"day", []string{"02", "03", "05", "09", "11", "16", "18", "23", "27"}},
	{"hour", []string{"06", "08", "09", "11", "13", "15", "18", "22"}},
	{"minute", []string{"03", "09", "14", "21", "28", "37", "46", "52", "58"}},
	{"cache", []string{"", "CACHE_DRIVER=file\n", "REDIS_HOST=127.0.0.1\nREDIS_PORT=6379\n", "SESSION_DRIVER=database\n"}},
	{"mail", []string{"", "MAIL_HOST=localhost\nMAIL_PORT=25\n", "LOG_LEVEL=warning\n", "QUEUE_CONNECTION=sync\n"}},
	{"gap", []string{"", "\n"}},
	{"head", []string{"APP_ENV=production\nAPP_KEY=base64:{app_key}\nAPP_DEBUG=false\n", "APP_NAME={app}\nAPP_ENV=production\nAPP_KEY=base64:{app_key}\nAPP_DEBUG=false\n",
		"APP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:{app_key}\n"}},
}

// envParts are the usual parts of a settings file, in an order that every installation
// chooses for itself.
var envParts = []string{
	"DB_HOST=127.0.0.1\nDB_DATABASE={app}\nDB_USERNAME={dbuser}\nDB_PASSWORD={db_password}\n",
	"{apikey}={api_key}\n",
	"{ADMIN}_PATH={panel}\n{ADMIN}_USERNAME={login}\n{ADMIN}_PASSWORD={admin_password}\n",
	"{cache}",
	"{mail}",
}

// words returns the places in the texts and what this installation puts there.
func words(m *canary.Minter, panelPath string) []string {
	chosen := map[string]string{}
	out := []string{"{panel}", panelPath}
	for _, w := range vocabulary {
		v := strings.ReplaceAll(m.Pick(w.Label, w.Options...), "{app}", chosen["app"])
		chosen[w.Label] = v
		out = append(out, "{"+w.Label+"}", v)
	}
	out = append(out, "{ADMIN}", strings.ToUpper(chosen["admin"]))

	text := chosen["head"]
	for left := envParts; len(left) > 0; {
		i := strings.Index("abcde", m.Pick("order"+string(rune('0'+len(left))), strings.Split("abcde"[:len(left)], "")...))
		if part := strings.NewReplacer(out...).Replace(left[i]); part != "" {
			text += chosen["gap"] + part
		}
		left = append(left[:i:i], left[i+1:]...)
	}
	return append(out, "{envfile}", text)
}

// render fills in the names of this installation and the credentials of one visitor.
func (s *Set) render(text string, v netip.Addr, asked string) string {
	return strings.NewReplacer(
		"{api_key}", s.minter.Token("api_key", v), "{db_password}", s.minter.Token("db_password", v), "{admin_password}", s.minter.Token("admin_password", v),
		"{app_key}", base64.StdEncoding.EncodeToString(s.minter.Filler(asked, v, 32)),
		"{revision}", hex.EncodeToString(s.minter.Filler(asked, v, 20)),
	).Replace(s.names.Replace(text))
}
