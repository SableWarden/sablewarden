package scout

import (
	"bytes"
	"regexp"
	"strings"
	"time"
)

// Text explains one kind of finding.
type Text struct{ Title, Fix string }

type entry struct {
	severity string
	en, pl   Text
}

var texts = map[string]entry{
	"secret_file": {"high",
		Text{"A file with secrets can be downloaded", "Remove the file from the public folder, then change every password and key in it. Assume that somebody has already read it."},
		Text{"Plik z sekretami można pobrać", "Usuń plik z publicznego katalogu, a potem zmień wszystkie hasła i klucze, które zawiera. Załóż, że ktoś już go przeczytał."}},
	"git": {"high",
		Text{"The Git repository can be downloaded", "Block access to /.git on the web server or publish only the built files. Change all secrets that were ever committed."},
		Text{"Repozytorium Git można pobrać", "Zablokuj dostęp do /.git na serwerze albo publikuj tylko gotowe pliki. Zmień wszystkie sekrety, które kiedykolwiek trafiły do repozytorium."}},
	"backup": {"high",
		Text{"A backup can be downloaded", "Move backups out of the public folder. If it held passwords or personal data, treat this as a leak."},
		Text{"Kopię zapasową można pobrać", "Przenieś kopie poza publiczny katalog. Jeśli zawierała hasła lub dane osobowe, potraktuj to jako wyciek."}},
	"secret_in_script": {"high",
		Text{"A secret key is in the JavaScript that every visitor downloads", "Change the key at the service that issued it, then use it only on the server. Removing it from the code is not enough, because it was already public."},
		Text{"Tajny klucz jest w kodzie JavaScript, który pobiera każdy gość", "Wymień klucz w usłudze, która go wydała, i używaj go tylko na serwerze. Samo usunięcie z kodu nie wystarczy, bo klucz był już publiczny."}},
	"source_map": {"low",
		Text{"The original source code of the frontend is public", "Turn off source maps for production, or keep them only in your error tracking service. Look for comments and addresses that should stay private."},
		Text{"Oryginalny kod źródłowy frontendu jest publiczny", "Wyłącz source mapy na produkcji albo trzymaj je tylko w usłudze do śledzenia błędów. Sprawdź, czy nie ma tam prywatnych komentarzy i adresów."}},
	"api_docs": {"low",
		Text{"The description of the API is public", "Fine for a public API. Otherwise turn it off in production, because attack agents read it first. Check that every address in it asks for a login."},
		Text{"Opis API jest publiczny", "To w porządku dla publicznego API. W innym razie wyłącz go na produkcji, bo agenci ataku czytają go najpierw. Sprawdź, czy każdy adres z opisu wymaga logowania."}},
	"debug_page": {"medium",
		Text{"A debugging page is public", "Turn the page off or allow it only from your own network."},
		Text{"Strona diagnostyczna jest publiczna", "Wyłącz tę stronę albo zezwól na nią tylko z własnej sieci."}},
	"config_file": {"medium",
		Text{"An internal configuration file can be downloaded", "Remove the file from the public folder and check whether it holds passwords."},
		Text{"Wewnętrzny plik konfiguracji można pobrać", "Usuń plik z publicznego katalogu i sprawdź, czy nie zawiera haseł."}},
	"admin_tool": {"medium",
		Text{"A database tool is open to everyone", "Allow it only from your own network or through a VPN, or remove it."},
		Text{"Narzędzie do bazy danych jest dostępne dla wszystkich", "Zezwól na nie tylko z własnej sieci lub przez VPN albo je usuń."}},
	"directory_listing": {"medium",
		Text{"Everyone can list the files in a folder", "Turn off directory listing on the web server (autoindex in nginx, Options Indexes in Apache)."},
		Text{"Każdy może wyświetlić listę plików w katalogu", "Wyłącz listowanie katalogów na serwerze (autoindex w nginx, Options Indexes w Apache)."}},
	"no_https": {"high",
		Text{"The site does not use HTTPS", "Get a free certificate, for example with Caddy or Certbot. Without it, passwords travel unprotected."},
		Text{"Strona nie używa HTTPS", "Uzyskaj darmowy certyfikat, na przykład przez Caddy lub Certbot. Bez niego hasła są przesyłane bez ochrony."}},
	"no_https_redirect": {"medium",
		Text{"The plain http address does not lead to HTTPS", "Redirect all http requests to https."},
		Text{"Zwykły adres http nie przekierowuje na HTTPS", "Przekieruj wszystkie żądania http na https."}},
	"certificate_expires": {"medium",
		Text{"The certificate ends soon", "Check that automatic renewal works."},
		Text{"Certyfikat wkrótce wygaśnie", "Sprawdź, czy działa automatyczne odnawianie."}},
	"old_tls": {"low",
		Text{"The server still accepts TLS 1.0 or 1.1", "Allow only TLS 1.2 and newer."},
		Text{"Serwer nadal przyjmuje TLS 1.0 lub 1.1", "Zezwól tylko na TLS 1.2 i nowsze."}},
	"no_hsts": {"low",
		Text{"Browsers are not told to always use HTTPS", "Send Strict-Transport-Security: max-age=31536000 once HTTPS works everywhere on the site."},
		Text{"Przeglądarka nie dostaje polecenia, by zawsze używać HTTPS", "Wysyłaj Strict-Transport-Security: max-age=31536000, gdy HTTPS działa już na całej stronie."}},
	"no_csp": {"low",
		Text{"No rules for which scripts may run", "Add a Content-Security-Policy. Start with Content-Security-Policy-Report-Only, because a strict policy can break the site."},
		Text{"Brak zasad, jakie skrypty mogą działać", "Dodaj Content-Security-Policy. Zacznij od Content-Security-Policy-Report-Only, bo zbyt ostre zasady mogą zepsuć stronę."}},
	"no_nosniff": {"low",
		Text{"Browsers may guess file types", "Send X-Content-Type-Options: nosniff."},
		Text{"Przeglądarka może zgadywać typy plików", "Wysyłaj X-Content-Type-Options: nosniff."}},
	"no_frame_rule": {"low",
		Text{"Other sites can show yours inside a frame", "Send Content-Security-Policy: frame-ancestors 'self' or X-Frame-Options: SAMEORIGIN. This stops tricks with hidden buttons."},
		Text{"Inne strony mogą pokazać Twoją w ramce", "Wysyłaj Content-Security-Policy: frame-ancestors 'self' lub X-Frame-Options: SAMEORIGIN. Chroni to przed sztuczkami z ukrytymi przyciskami."}},
	"cookie_not_secure": {"medium",
		Text{"A login cookie can travel without HTTPS", "Set the Secure attribute on this cookie."},
		Text{"Ciasteczko logowania może być przesłane bez HTTPS", "Ustaw atrybut Secure dla tego ciasteczka."}},
	"cookie_readable": {"medium",
		Text{"Scripts can read a login cookie", "Set the HttpOnly attribute on this cookie, unless your own scripts really need it."},
		Text{"Skrypty mogą odczytać ciasteczko logowania", "Ustaw atrybut HttpOnly dla tego ciasteczka, chyba że naprawdę potrzebują go Twoje skrypty."}},
	"open_cors": {"medium",
		Text{"Any website may read answers meant for a signed in user", "Allow only origins that you know in the CORS settings."},
		Text{"Dowolna strona może czytać odpowiedzi dla zalogowanego użytkownika", "W ustawieniach CORS zezwól tylko na znane Ci adresy."}},
	"old_software": {"high",
		Text{"The software no longer gets security updates", "Update to a supported version. Some Linux distributions fix old versions themselves, so check with yours."},
		Text{"Oprogramowanie nie dostaje już poprawek bezpieczeństwa", "Zaktualizuj je do wspieranej wersji. Niektóre dystrybucje Linuksa same łatają stare wersje, więc sprawdź to u siebie."}},
	"version_shown": {"low",
		Text{"The site tells everyone which version it runs", "Hide the version, for example with server_tokens off, ServerTokens Prod or expose_php = Off."},
		Text{"Strona zdradza każdemu, jakiej wersji używa", "Ukryj wersję, na przykład przez server_tokens off, ServerTokens Prod lub expose_php = Off."}},
}

// Describe returns the texts for a finding.
func Describe(id, lang string) Text {
	if lang == "pl" {
		return texts[id].pl
	}
	return texts[id].en
}

type probe struct {
	id, path string
	match    func([]byte) bool
}

// Every probe looks at the content. Many sites answer 200 for everything, so the status
// alone says nothing.
var probes = []probe{
	{"secret_file", "/.env", isEnv},
	{"secret_file", "/.env.local", isEnv},
	{"secret_file", "/.env.production", isEnv},
	{"secret_file", "/.env.backup", isEnv},
	{"secret_file", "/wp-config.php.bak", has("DB_PASSWORD")},
	{"secret_file", "/wp-config.php~", has("DB_PASSWORD")},
	{"secret_file", "/wp-config.php.old", has("DB_PASSWORD")},
	{"secret_file", "/.aws/credentials", has("aws_secret_access_key")},
	{"secret_file", "/.npmrc", has("_authToken")},
	{"secret_file", "/.git-credentials", regexp.MustCompile(`(?m)^https?://[^\s:/]+:[^\s@]+@`).Match},
	{"secret_file", "/.htpasswd", regexp.MustCompile(`(?m)^[^:\s<]+:(\$apr1\$|\$2[aby]\$|\{SHA\})`).Match},
	{"secret_file", "/id_rsa", has("PRIVATE KEY-----")},
	{"secret_file", "/.ssh/id_rsa", has("PRIVATE KEY-----")},
	{"secret_file", "/actuator/env", has(`"propertySources"`)},
	{"secret_file", "/.claude/.credentials.json", has("accessToken")},
	{"secret_file", "/.kube/config", has("current-context")},
	{"secret_file", "/appsettings.json", has("ConnectionStrings")},
	{"git", "/.git/HEAD", regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40}\s*$)`).Match},
	{"git", "/.svn/wc.db", prefix("SQLite format 3\x00")},
	{"backup", "/backup.sql", isSQL},
	{"backup", "/dump.sql", isSQL},
	{"backup", "/database.sql", isSQL},
	{"backup", "/backup.zip", prefix("PK\x03\x04")},
	{"backup", "/backup.tar.gz", prefix("\x1f\x8b")},
	{"debug_page", "/phpinfo.php", has("phpinfo()")},
	{"debug_page", "/info.php", has("phpinfo()")},
	{"debug_page", "/server-status", has("Apache Server Status")},
	{"debug_page", "/debug/pprof/", has("Types of profiles available")},
	{"config_file", "/docker-compose.yml", regexp.MustCompile(`(?m)^services:\s*$`).Match},
	{"config_file", "/compose.yaml", regexp.MustCompile(`(?m)^services:\s*$`).Match},
	{"config_file", "/.mcp.json", isMCP},
	{"config_file", "/.cursor/mcp.json", isMCP},
	{"config_file", "/.vscode/mcp.json", isMCP},
	{"api_docs", "/openapi.json", isAPI},
	{"api_docs", "/swagger.json", isAPI},
	{"api_docs", "/api-docs", isAPI},
	{"api_docs", "/v3/api-docs", isAPI},
	{"admin_tool", "/phpmyadmin/", has("phpMyAdmin")},
	{"admin_tool", "/adminer.php", has("Adminer</")},
	{"directory_listing", "/uploads/", isListing},
	{"directory_listing", "/files/", isListing},
	{"directory_listing", "/backup/", isListing},
	{"directory_listing", "/backups/", isListing},
	{"directory_listing", "/wp-content/uploads/", isListing},
}

func has(s string) func([]byte) bool {
	return func(b []byte) bool { return bytes.Contains(b, []byte(s)) }
}

func prefix(s string) func([]byte) bool {
	return func(b []byte) bool { return bytes.HasPrefix(b, []byte(s)) }
}

var (
	envLine = regexp.MustCompile(`(?m)^(export )?[A-Z][A-Z0-9_]+=`)
	html    = regexp.MustCompile(`(?i)<(html|body|!doctype)`)
	sql     = regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|-- (MySQL|MariaDB|PostgreSQL) (database )?dump)`)
	mcp     = regexp.MustCompile(`"(mcpServers|servers)"\s*:\s*\{`)
	api     = regexp.MustCompile(`"(openapi|swagger)"\s*:\s*"[23]\.`)
	listing = regexp.MustCompile(`(?i)<title>(Index of /|Directory listing for /)`)
)

func isEnv(b []byte) bool     { return envLine.Match(b) && !html.Match(b) }
func isSQL(b []byte) bool     { return sql.Match(b) && !html.Match(b) }
func isListing(b []byte) bool { return listing.Match(b) }
func isMCP(b []byte) bool     { return mcp.Match(b) && !html.Match(b) }
func isAPI(b []byte) bool     { return api.Match(b) && !html.Match(b) }

var (
	hasDigit  = regexp.MustCompile(`\d`)
	generator = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,80})["']`)
	phpNumber = regexp.MustCompile(`PHP/(\d+)\.(\d+)`)
	session   = regexp.MustCompile(`(?i)sess|sid|auth|token|jwt|login`)
	csrf      = regexp.MustCompile(`(?i)csrf|xsrf`)
)

// End of security support, from https://www.php.net/supported-versions.php
var phpEnds = map[string]string{
	"8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31", "8.3": "2027-12-31", "8.4": "2028-12-31",
}

func oldPHP(s string, now time.Time) string {
	m := phpNumber.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	end, known := phpEnds[m[1]+"."+m[2]]
	if len(m[1]) == 1 && m[1] < "8" || known && now.UTC().Format(time.DateOnly) > end {
		return strings.TrimPrefix(m[0], "PHP/")
	}
	return ""
}
