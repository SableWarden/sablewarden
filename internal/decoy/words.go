package decoy

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"

	"github.com/SableWarden/sablewarden/internal/canary"
)

// words chooses the names in the decoys. Everyone can read this repository, so files that
// were the same everywhere could be left out by a list of their names. The secret of the
// installation decides, and all decoys of one site agree with each other.
func words(m *canary.Minter, panelPath string) []string {
	admin := m.Pick("admin", "admin", "backoffice", "staff", "manage", "cms", "console", "office")
	app := m.Pick("app", "app", "web", "main", "portal", "shop", "platform", "backend", "core", "site", "store")
	out := []string{
		"{panel}", panelPath,
		"{admin}", admin, "{ADMIN}", strings.ToUpper(admin),
		"{app}", app,
		"{dbuser}", m.Pick("dbuser", app, app+"_user", app+"_rw", "dbuser", "web", "www", "svc_"+app),
		"{login}", m.Pick("login", "administrator", "admin", "root", "manager", "superuser", "sysadmin", "owner"),
		"{table}", m.Pick("table", "service_settings", "settings", "app_config", "site_options", "parameters", "configuration", app+"_settings"),
		"{APIKEY}", m.Pick("apikey", "API_KEY", "API_TOKEN", "API_SECRET", "INTERNAL_API_KEY", "SERVICE_API_KEY", "BACKEND_API_TOKEN"),
		"{githost}", m.Pick("githost", "git.internal", "gitlab.internal", "git.corp", "code.internal", "git.lan", "gitea.internal", "git.local"),
		"{team}", m.Pick("team", "web", "dev", "backend", "internal", "team", "platform"),
		"{deployer}", m.Pick("deployer", "deploy", "ci", "builder", "gitlab-ci", "release", "bot"),
		"{plugin}", m.Pick("plugin", "site-maintenance", "admin-tools", "custom-login", "site-helper", "staff-access"),
		"{heading}", m.Pick("heading", "Administration", "Backoffice", "Admin", "Control panel", "Staff area", "Management", "Console"),
		"{signin}", m.Pick("signin", "Sign in", "Log in", "Login", "Continue"),
		"{note}", m.Pick("note", "staging and production use the same login for now, change it after the release",
			"temporary access, remove when the new login works", "login for the panel, do not send by email",
			"TODO move this to the password manager", "new password since the last incident"),
		"{version}", m.Pick("major", "1", "2", "3") + "." + m.Pick("minor", "0", "1", "2", "4", "7", "11") + "." + m.Pick("patch", "0", "1", "2", "3", "5"),
		"{line}", m.Pick("line", "27", "38", "41", "56", "73", "94", "112", "160"),
		"{day}", m.Pick("day", "02", "03", "05", "09", "11", "16", "18", "23", "27"),
		"{clock}", m.Pick("hour", "06", "08", "09", "11", "13", "15", "18", "22") + ":" + m.Pick("minute", "03", "09", "14", "21", "28", "37", "46", "52", "58"),
	}
	return append(out, "{envfile}", strings.NewReplacer(out...).Replace(envFile(m)))
}

// envFile puts the usual parts of a settings file in an order of its own.
func envFile(m *canary.Minter) string {
	parts := []string{
		"DB_HOST=127.0.0.1\nDB_DATABASE={app}\nDB_USERNAME={dbuser}\nDB_PASSWORD={db_password}\n",
		"{APIKEY}={api_key}\n",
		"{ADMIN}_PATH={panel}\n{ADMIN}_USERNAME={login}\n{ADMIN}_PASSWORD={admin_password}\n",
		m.Pick("cache", "", "CACHE_DRIVER=file\n", "REDIS_HOST=127.0.0.1\nREDIS_PORT=6379\n", "SESSION_DRIVER=database\n"),
		m.Pick("mail", "", "MAIL_HOST=localhost\nMAIL_PORT=25\n", "LOG_LEVEL=warning\n", "QUEUE_CONNECTION=sync\n"),
	}
	gap := m.Pick("gap", "", "\n")
	text := m.Pick("head", "APP_ENV=production\nAPP_KEY=base64:{app_key}\nAPP_DEBUG=false\n", "APP_NAME={app}\nAPP_ENV=production\nAPP_KEY=base64:{app_key}\nAPP_DEBUG=false\n",
		"APP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:{app_key}\n")
	for left := parts; len(left) > 0; {
		i := strings.Index("abcde", m.Pick("order"+string(rune('0'+len(left))), strings.Split("abcde"[:len(left)], "")...))
		if left[i] != "" {
			text += gap + left[i]
		}
		left = append(left[:i:i], left[i+1:]...)
	}
	return text
}

// render fills in the names of this installation and the credentials of one visitor.
func (s *Set) render(text string, v netip.Addr, asked string) string {
	return strings.NewReplacer(
		"{api_key}", s.minter.Token("api_key", v), "{db_password}", s.minter.Token("db_password", v), "{admin_password}", s.minter.Token("admin_password", v),
		"{app_key}", base64.StdEncoding.EncodeToString(s.minter.Filler(asked, v, 32)),
		"{revision}", hex.EncodeToString(s.minter.Filler(asked, v, 20)),
	).Replace(s.names.Replace(text))
}
