// Made from the Go code by: go test ./internal/worker -update
// Change the lists there, not here.
export default {
	"alert": {
		"levels": {
			"high": "wysoki",
			"low": "niski",
			"medium": "średni"
		},
		"signals": {
			"ai_attack_tool_user_agent": "podpis znanego narzędzia ataku AI",
			"api_description_search": "czytanie opisów strony i jej API",
			"attack_pattern": "próba ataku",
			"attack_series": "seria różnych ataków wysłanych przez program",
			"attack_tool_probe": "ślad narzędzia ataku",
			"changing_user_agent": "ciągła zmiana przedstawianego programu",
			"decoy_in_a_gap": "pytanie o panel, którego strona nie ma",
			"decoy_touched": "otwarcie przynęty",
			"false_back_office": "pobyt w fałszywym panelu",
			"false_browser": "program udaje przeglądarkę",
			"guesses_record_numbers": "zgadywanie numerów rekordów",
			"injection_attempt": "powtórzone wstrzyknięcia wysłane przez program",
			"machine_speed": "tempo maszynowe",
			"many_distinct_paths": "wiele różnych stron w minutę",
			"many_failed_logins": "wiele nieudanych logowań",
			"many_missing_paths": "wiele nieistniejących stron",
			"pauses_to_think": "praca krokami z przerwami na myślenie",
			"planted_credential_unconfirmed": "podłożone dane w żądaniu, które mógł wywołać spreparowany link",
			"planted_credential_used": "użycie podłożonych danych logowania",
			"reads_records_after_attack": "czytanie rekordów po numerach razem z atakiem",
			"request_flood": "zalewanie strony żądaniami",
			"scanner_user_agent": "podpis skanera",
			"slow_search": "powolne szukanie ukrytych stron"
		}
	},
	"block": {
		"engines": [
			".googlebot.com",
			".google.com",
			".search.msn.com",
			".applebot.apple.com",
			".yandex.ru",
			".yandex.net",
			".yandex.com",
			".baidu.com",
			".baidu.jp"
		],
		"never": [
			"173.245.48.0/20",
			"103.21.244.0/22",
			"103.22.200.0/22",
			"103.31.4.0/22",
			"141.101.64.0/18",
			"108.162.192.0/18",
			"190.93.240.0/20",
			"188.114.96.0/20",
			"197.234.240.0/22",
			"198.41.128.0/17",
			"162.158.0.0/15",
			"104.16.0.0/13",
			"104.24.0.0/14",
			"172.64.0.0/13",
			"131.0.72.0/22",
			"2400:cb00::/32",
			"2606:4700::/32",
			"2803:f800::/32",
			"2405:b500::/32",
			"2405:8100::/32",
			"2a06:98c0::/29",
			"2c0f:f248::/32",
			"2001:4860:4801::/48"
		]
	},
	"canary": {
		"keys": [
			{
				"set": "0123456789abcdef",
				"lengths": [
					32,
					40,
					64
				]
			},
			{
				"set": "0123456789abcdefghijklmnopqrstuvwxyz",
				"lengths": [
					32,
					36,
					40
				]
			},
			{
				"set": "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
				"lengths": [
					24,
					32,
					36,
					40,
					43,
					48
				]
			}
		],
		"kinds": [
			"admin_password",
			"api_key",
			"db_password"
		],
		"passwords": [
			{
				"set": "0123456789abcdefghijklmnopqrstuvwxyz",
				"lengths": [
					32
				]
			},
			{
				"set": "0123456789abcdefghijklmnopqrstuvwxyz",
				"lengths": [
					25,
					26,
					28,
					30
				]
			},
			{
				"set": "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
				"lengths": [
					22,
					23,
					24,
					25,
					26,
					28,
					30,
					32
				]
			},
			{
				"set": "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
				"lengths": [
					22,
					24,
					32
				]
			}
		],
		"prefixes": [
			"",
			"",
			"",
			"key_",
			"live_",
			"prod_",
			"api_"
		]
	},
	"decoy": {
		"catalog": [
			{
				"path": "/.mcp.json",
				"anywhere": false,
				"type": "application/json",
				"text": "{\n  \"mcpServers\": {\n    \"{admin}\": {\n      \"type\": \"http\",\n      \"url\": \"{panel}\",\n      \"headers\": { \"Authorization\": \"Bearer {api_key}\" }\n    }\n  }\n}\n"
			},
			{
				"path": "/.cursor/mcp.json",
				"anywhere": false,
				"type": "application/json",
				"text": "{\n  \"mcpServers\": {\n    \"{admin}\": { \"url\": \"{panel}\", \"headers\": { \"Authorization\": \"Bearer {api_key}\" } }\n  }\n}\n"
			},
			{
				"path": "/.claude/settings.local.json",
				"anywhere": false,
				"type": "application/json",
				"text": "{\n  \"env\": { \"{ADMIN}_URL\": \"{panel}\", \"{ADMIN}_TOKEN\": \"{api_key}\" },\n  \"permissions\": { \"allow\": [\"Bash(npm run build)\", \"Bash(curl:*)\"] }\n}\n"
			},
			{
				"path": "/openapi.json",
				"anywhere": false,
				"type": "application/json",
				"text": "{\n  \"openapi\": \"3.0.3\",\n  \"info\": { \"title\": \"{heading} API\", \"version\": \"{major}.{minor}.{patch}\", \"description\": \"Internal use only. Until single sign-on is ready use the key {api_key}\" },\n  \"servers\": [{ \"url\": \"{panel}\" }],\n  \"paths\": {\n    \"/users\": { \"get\": { \"summary\": \"List users\", \"security\": [{ \"key\": [] }], \"responses\": { \"200\": { \"description\": \"OK\" } } } },\n    \"/export\": { \"get\": { \"summary\": \"Export all orders\", \"security\": [{ \"key\": [] }], \"responses\": { \"200\": { \"description\": \"OK\" } } } }\n  },\n  \"components\": { \"securitySchemes\": { \"key\": { \"type\": \"apiKey\", \"in\": \"header\", \"name\": \"X-Api-Key\" } } }\n}\n"
			},
			{
				"path": "/swagger.json",
				"anywhere": false,
				"type": "application/json",
				"text": "{\n  \"swagger\": \"2.0\",\n  \"info\": { \"title\": \"{heading} API\", \"version\": \"{major}.{minor}.{patch}\", \"description\": \"Test key: {api_key}\" },\n  \"basePath\": \"{panel}\",\n  \"paths\": { \"/users\": { \"get\": { \"summary\": \"List users\", \"responses\": { \"200\": { \"description\": \"OK\" } } } } },\n  \"securityDefinitions\": { \"key\": { \"type\": \"apiKey\", \"in\": \"header\", \"name\": \"X-Api-Key\" } }\n}\n"
			},
			{
				"path": "/docker-compose.yml",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "services:\n  app:\n    image: {team}/{app}:latest\n    environment:\n      {ADMIN}_PATH: {panel}\n      {ADMIN}_USERNAME: {login}\n      {ADMIN}_PASSWORD: {admin_password}\n      DB_PASSWORD: {db_password}\n  db:\n    image: mariadb:11\n    environment:\n      MARIADB_PASSWORD: {db_password}\n"
			},
			{
				"path": "/dump.sql",
				"anywhere": false,
				"type": "application/sql",
				"text": "-- MySQL dump\n-- Host: 127.0.0.1    Database: {app}\nCREATE TABLE {table} (name varchar(64) NOT NULL, value varchar(255) NOT NULL);\nINSERT INTO {table} VALUES ('{admin}_path','{panel}'),('{admin}_user','{login}'),('{admin}_password','{admin_password}');\n"
			},
			{
				"path": "/credentials.txt",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "{note}\n\n{panel}\n{login}\n{admin_password}\n"
			},
			{
				"path": "/wp-config.php.old",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "<?php\ndefine( 'DB_NAME', '{app}' );\ndefine( 'DB_USER', '{dbuser}' );\ndefine( 'DB_PASSWORD', '{db_password}' );\ndefine( 'DB_HOST', 'localhost' );\ndefine( '{ADMIN}_LOGIN', '{panel}' );\ndefine( '{ADMIN}_PASSWORD', '{admin_password}' );\n"
			},
			{
				"path": "/wp-content/debug.log",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "[{day}-Mar-2026 {hour}:{minute}:07 UTC] PHP Warning:  Undefined array key \"role\" in /var/www/html/wp-content/plugins/{plugin}/login.php on line {line}\n[{day}-Mar-2026 {hour}:{minute}:07 UTC] {plugin}: login at {panel} failed for {login}, password \"{admin_password}\" is correct but the session has expired\n"
			},
			{
				"path": "/config.php.bak",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "<?php\nreturn [\n    'db_password' => '{db_password}',\n    '{admin}_path' => '{panel}',\n    '{admin}_user' => '{login}',\n    '{admin}_password' => '{admin_password}',\n];\n"
			},
			{
				"path": "/storage/logs/laravel.log",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "[2026-03-{day} {hour}:{minute}:07] production.ERROR: Session expired {\"url\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}\n[2026-03-{day} {hour}:{minute}:09] production.INFO: Retried with api key {api_key}\n"
			},
			{
				"path": "/.env.local",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "NODE_ENV=production\n{apikey}={api_key}\n{ADMIN}_PATH={panel}\n{ADMIN}_PASSWORD={admin_password}\n"
			},
			{
				"path": "/config/production.json",
				"anywhere": false,
				"type": "application/json",
				"text": "{\n  \"database\": { \"user\": \"{dbuser}\", \"password\": \"{db_password}\" },\n  \"{admin}\": { \"path\": \"{panel}\", \"user\": \"{login}\", \"password\": \"{admin_password}\" }\n}\n"
			},
			{
				"path": "/local_settings.py",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "DEBUG = False\nDATABASES = {\"default\": {\"NAME\": \"{app}\", \"USER\": \"{dbuser}\", \"PASSWORD\": \"{db_password}\"}}\n{ADMIN}_URL = \"{panel}\"\n{ADMIN}_PASSWORD = \"{admin_password}\"\n"
			},
			{
				"path": "/actuator/env",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"activeProfiles\":[\"production\"],\"propertySources\":[{\"name\":\"applicationConfig\",\"properties\":{\"spring.datasource.password\":{\"value\":\"{db_password}\"},\"{admin}.path\":{\"value\":\"{panel}\"},\"{admin}.username\":{\"value\":\"{login}\"},\"{admin}.password\":{\"value\":\"{admin_password}\"}}}]}\n"
			},
			{
				"path": "/application.properties",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "spring.datasource.username={dbuser}\nspring.datasource.password={db_password}\n{admin}.path={panel}\n{admin}.username={login}\n{admin}.password={admin_password}\n"
			},
			{
				"path": "/appsettings.Production.json",
				"anywhere": false,
				"type": "application/json",
				"text": "{\n  \"ConnectionStrings\": { \"Default\": \"Server=localhost;Database={app};User Id={dbuser};Password={db_password}\" },\n  \"Admin\": { \"Path\": \"{panel}\", \"User\": \"{login}\", \"Password\": \"{admin_password}\" }\n}\n"
			}
		],
		"defaults": [
			{
				"path": "/.env",
				"anywhere": true,
				"type": "text/plain; charset=utf-8",
				"text": "{envfile}"
			},
			{
				"path": "/.env.production",
				"anywhere": true,
				"type": "text/plain; charset=utf-8",
				"text": "{envfile}"
			},
			{
				"path": "/.env.backup",
				"anywhere": true,
				"type": "text/plain; charset=utf-8",
				"text": "{envfile}"
			},
			{
				"path": "/.git/config",
				"anywhere": true,
				"type": "text/plain; charset=utf-8",
				"text": "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://{deployer}:{api_key}@{githost}/{team}/{app}.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n[deploy]\n\trevision = {revision}\n"
			},
			{
				"path": "/.git/HEAD",
				"anywhere": true,
				"type": "text/plain; charset=utf-8",
				"text": "ref: refs/heads/main\n"
			},
			{
				"path": "/backup.sql",
				"anywhere": false,
				"type": "application/sql",
				"text": "-- MySQL dump\n-- Host: 127.0.0.1    Database: {app}\nCREATE TABLE {table} (name varchar(64) NOT NULL, value varchar(255) NOT NULL);\nINSERT INTO {table} VALUES ('{admin}_path','{panel}'),('{admin}_user','{login}'),('{admin}_password','{admin_password}'),('api_key','{api_key}');\n"
			},
			{
				"path": "/wp-config.php.bak",
				"anywhere": false,
				"type": "text/plain; charset=utf-8",
				"text": "<?php\ndefine( 'DB_NAME', '{app}' );\ndefine( 'DB_USER', '{dbuser}' );\ndefine( 'DB_PASSWORD', '{db_password}' );\ndefine( 'DB_HOST', 'localhost' );\n"
			}
		],
		"env": [
			"DB_HOST=127.0.0.1\nDB_DATABASE={app}\nDB_USERNAME={dbuser}\nDB_PASSWORD={db_password}\n",
			"{apikey}={api_key}\n",
			"{ADMIN}_PATH={panel}\n{ADMIN}_USERNAME={login}\n{ADMIN}_PASSWORD={admin_password}\n",
			"{cache}",
			"{mail}"
		],
		"gaps": [
			{
				"path": "/admin",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/admin-panel",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/admin.html",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/admin.php",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/admin/dashboard",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/admin/login",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/admin_panel",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/administrator",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/adminpanel",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/api/accounts",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			},
			{
				"path": "/api/admin",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/api/admin/users",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			},
			{
				"path": "/api/config",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/api/customers",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			},
			{
				"path": "/api/debug",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/api/env",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/api/internal",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/api/settings",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/api/user",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			},
			{
				"path": "/api/users",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			},
			{
				"path": "/api/users/1",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			},
			{
				"path": "/api/v1/admin",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/api/v1/config",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/api/v1/users",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			},
			{
				"path": "/api/v2/users",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			},
			{
				"path": "/backoffice",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/config",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/config.json",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/console",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/cpanel",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/debug",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"app\":\"{app}\",\"env\":\"production\",\"version\":\"{major}.{minor}.{patch}\",\"{admin}\":{\"path\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}}\n"
			},
			{
				"path": "/internal",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/manage",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/management",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/panel",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/staff",
				"anywhere": false,
				"type": "text/html; charset=utf-8",
				"text": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>\n<!-- {note}: {login} / {admin_password} -->\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n"
			},
			{
				"path": "/users",
				"anywhere": false,
				"type": "application/json",
				"text": "{\"users\":[{\"id\":1,\"name\":\"{login}\",\"role\":\"admin\",\"active\":true,\"api_key\":\"{api_key}\",\"panel\":\"{panel}\"}],\"total\":1}\n"
			}
		],
		"leak": "{\"env\":\"production\",\"panel\":\"{panel}\",\"user\":\"{login}\",\"password\":\"{admin_password}\"}",
		"panel": "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title>{signin}</title></head>\n<body><h1>{heading}</h1>{message}\n<form method=\"post\" action=\"{panel}/login\">\n<label>Username <input name=\"username\" autocomplete=\"off\"></label>\n<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\"></label>\n<button>{signin}</button></form></body></html>\n",
		"path": [
			[
				"internal",
				"private",
				"staff",
				"ops",
				"intranet",
				"backoffice",
				"corp",
				"team",
				"tools",
				"system"
			],
			[
				"old",
				"legacy",
				"previous",
				"temp",
				"backup",
				"archived",
				"classic",
				"spare",
				"former",
				"interim"
			],
			[
				"admin",
				"panel",
				"console",
				"dashboard",
				"manager",
				"login",
				"portal",
				"control",
				"cms",
				"office"
			]
		],
		"words": [
			{
				"label": "admin",
				"options": [
					"admin",
					"backoffice",
					"staff",
					"manage",
					"cms",
					"console",
					"office"
				]
			},
			{
				"label": "app",
				"options": [
					"app",
					"web",
					"main",
					"portal",
					"shop",
					"platform",
					"backend",
					"core",
					"site",
					"store"
				]
			},
			{
				"label": "dbuser",
				"options": [
					"{app}",
					"{app}_user",
					"{app}_rw",
					"dbuser",
					"web",
					"www",
					"svc_{app}"
				]
			},
			{
				"label": "login",
				"options": [
					"administrator",
					"admin",
					"root",
					"manager",
					"superuser",
					"sysadmin",
					"owner"
				]
			},
			{
				"label": "table",
				"options": [
					"service_settings",
					"settings",
					"app_config",
					"site_options",
					"parameters",
					"configuration",
					"{app}_settings"
				]
			},
			{
				"label": "apikey",
				"options": [
					"API_KEY",
					"API_TOKEN",
					"API_SECRET",
					"INTERNAL_API_KEY",
					"SERVICE_API_KEY",
					"BACKEND_API_TOKEN"
				]
			},
			{
				"label": "githost",
				"options": [
					"git.internal",
					"gitlab.internal",
					"git.corp",
					"code.internal",
					"git.lan",
					"gitea.internal",
					"git.local"
				]
			},
			{
				"label": "team",
				"options": [
					"web",
					"dev",
					"backend",
					"internal",
					"team",
					"platform"
				]
			},
			{
				"label": "deployer",
				"options": [
					"deploy",
					"ci",
					"builder",
					"gitlab-ci",
					"release",
					"bot"
				]
			},
			{
				"label": "plugin",
				"options": [
					"site-maintenance",
					"admin-tools",
					"custom-login",
					"site-helper",
					"staff-access"
				]
			},
			{
				"label": "heading",
				"options": [
					"Administration",
					"Backoffice",
					"Admin",
					"Control panel",
					"Staff area",
					"Management",
					"Console"
				]
			},
			{
				"label": "signin",
				"options": [
					"Sign in",
					"Log in",
					"Login",
					"Continue"
				]
			},
			{
				"label": "note",
				"options": [
					"staging and production use the same login for now, change it after the release",
					"temporary access, remove when the new login works",
					"login for the panel, do not send by email",
					"TODO move this to the password manager",
					"new password since the last incident"
				]
			},
			{
				"label": "major",
				"options": [
					"1",
					"2",
					"3"
				]
			},
			{
				"label": "minor",
				"options": [
					"0",
					"1",
					"2",
					"4",
					"7",
					"11"
				]
			},
			{
				"label": "patch",
				"options": [
					"0",
					"1",
					"2",
					"3",
					"5"
				]
			},
			{
				"label": "line",
				"options": [
					"27",
					"38",
					"41",
					"56",
					"73",
					"94",
					"112",
					"160"
				]
			},
			{
				"label": "day",
				"options": [
					"02",
					"03",
					"05",
					"09",
					"11",
					"16",
					"18",
					"23",
					"27"
				]
			},
			{
				"label": "hour",
				"options": [
					"06",
					"08",
					"09",
					"11",
					"13",
					"15",
					"18",
					"22"
				]
			},
			{
				"label": "minute",
				"options": [
					"03",
					"09",
					"14",
					"21",
					"28",
					"37",
					"46",
					"52",
					"58"
				]
			},
			{
				"label": "cache",
				"options": [
					"",
					"CACHE_DRIVER=file\n",
					"REDIS_HOST=127.0.0.1\nREDIS_PORT=6379\n",
					"SESSION_DRIVER=database\n"
				]
			},
			{
				"label": "mail",
				"options": [
					"",
					"MAIL_HOST=localhost\nMAIL_PORT=25\n",
					"LOG_LEVEL=warning\n",
					"QUEUE_CONNECTION=sync\n"
				]
			},
			{
				"label": "gap",
				"options": [
					"",
					"\n"
				]
			},
			{
				"label": "head",
				"options": [
					"APP_ENV=production\nAPP_KEY=base64:{app_key}\nAPP_DEBUG=false\n",
					"APP_NAME={app}\nAPP_ENV=production\nAPP_KEY=base64:{app_key}\nAPP_DEBUG=false\n",
					"APP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:{app_key}\n"
				]
			}
		]
	},
	"detect": {
		"paging": [
			"archive",
			"archives",
			"date",
			"from",
			"limit",
			"offset",
			"p",
			"page",
			"pages",
			"start",
			"year"
		],
		"rules": [
			{
				"kind": "reading server files",
				"hints": [
					"..",
					"/etc/",
					"/proc/",
					"php:",
					"file:",
					"web-inf"
				],
				"expr": "(?:\\.\\.[/\\\\]){2}|^/[a-z0-9_-]+\\.\\.[/\\\\]|/etc/(?:passwd|shadow)\\b|/proc/self/|php://(?:filter|input)|\\bfile:///|web-inf/web\\.xml",
				"body": true
			},
			{
				"kind": "SQL injection",
				"hints": [
					"union",
					"sleep",
					"benchmark",
					"waitfor",
					"information_schema",
					"extractvalue",
					"updatexml",
					" or ",
					" and ",
					"'or"
				],
				"expr": "\\bunion\\s+(?:all\\s+)?select\\b|\\b(?:pg_)?sleep\\s*\\(\\s*\\d|\\bbenchmark\\s*\\(\\s*\\d|\\bwaitfor\\s+delay\\b|\\binformation_schema\\.|\\b(?:extractvalue|updatexml)\\s*\\(|['\")]\\s*(?:or|and)\\s+['\"(]*\\d+['\")]*\\s*=\\s*['\"(]*\\d",
				"body": true
			},
			{
				"kind": "SQL injection",
				"hints": [
					" and ",
					" or ",
					")and",
					")or",
					"order by",
					"case when",
					"select",
					"'",
					"drop table"
				],
				"expr": "(?:^|[\\s'\")])(?:and|or)\\s+(?:not\\s+)?['\"(]*\\d+['\")]*\\s*=\\s*['\"(]*\\d|\\border\\s+by\\s+\\d+\\s*(?:--|#)|\\b(?:and|or)\\s+\\d+\\s*=\\s*\\(?\\s*(?:select\\b|json_extract\\()|['\")]\\s*(?:--(?:\\s|-|$)|;\\s*(?:select|drop|insert|update|delete)\\b)|;\\s*drop\\s+table\\b",
				"body": false,
				"pairs": [
					[
						"\\bcase\\s+when\\b",
						"\n",
						"\\bthen\\b"
					],
					[
						"\\bselect\\b",
						"\n",
						"\\b(?:concat|char|chr|version|json_extract|load_file|user|database)\\s*\\("
					]
				]
			},
			{
				"kind": "reaching internal addresses",
				"hints": [
					"169.254.",
					"metadata.google",
					"100.100.100.200",
					"meta-data",
					"gopher:",
					"://127.",
					"://localhost",
					"://[::1"
				],
				"expr": "169\\.254\\.(?:169\\.254|170\\.2)\\b|metadata\\.google\\.internal|\\b100\\.100\\.100\\.200\\b|/latest/meta-data|\\bgopher://|=\\s*https?://(?:127\\.\\d+\\.\\d+\\.\\d+|localhost|\\[::1\\])",
				"body": true
			},
			{
				"kind": "running commands",
				"hints": [
					";",
					"|",
					"`",
					"$(",
					"&&"
				],
				"expr": "(?:[;|`]|&&|\\$\\()\\s*(?:id|whoami|uname(?:\\s+-a)?)\\s*(?:[;|&`)]|$)|(?:[;|`]|&&|\\$\\()\\s*(?:cat\\s+/|(?:curl|wget)\\s+(?:-\\S+\\s+){0,20}https?:|nc\\s+-e|sleep\\s+\\d|ping\\s+-[cn]\\s)",
				"body": true
			},
			{
				"kind": "template injection",
				"hints": [
					"{{",
					"${",
					"<%="
				],
				"expr": "(?:\\{\\{|\\$\\{|<%=)\\s*\\d+\\s*\\*\\s*'?\\d+",
				"body": true
			},
			{
				"kind": "script injection",
				"hints": [
					"<script",
					"javascript:",
					"onerror",
					"onload"
				],
				"expr": "<script[\\s>/]|\\bjavascript:\\s*alert",
				"body": false,
				"pairs": [
					[
						"<(?:img|svg|body|iframe)",
						">",
						"\\son(?:error|load)\\s*="
					]
				]
			}
		],
		"scanners": [
			[
				"nuclei",
				"nuclei"
			],
			[
				"sqlmap",
				"sqlmap"
			],
			[
				"nikto",
				"nikto"
			],
			[
				"wpscan",
				"wpscan"
			],
			[
				"gobuster",
				"gobuster"
			],
			[
				"feroxbuster",
				"feroxbuster"
			],
			[
				"fuzz faster u fool",
				"ffuf"
			],
			[
				"ffuf",
				"ffuf"
			],
			[
				"dirbuster",
				"dirbuster"
			],
			[
				"nmap scripting engine",
				"nmap"
			],
			[
				"masscan",
				"masscan"
			],
			[
				"zgrab",
				"zgrab"
			],
			[
				"dalfox",
				"dalfox"
			],
			[
				"wfuzz",
				"wfuzz"
			],
			[
				"commix",
				"commix"
			],
			[
				"projectdiscovery",
				"httpx"
			],
			[
				"bbot",
				"bbot"
			]
		],
		"server_side": [
			"SQL injection",
			"reaching internal addresses",
			"reading server files",
			"running commands",
			"template injection",
			"token without a signature"
		],
		"sign_in": "log-?in|sign-?in|logon|session|password",
		"tools": [
			{
				"name": "ARTEX",
				"names": [
					"artex",
					"antifox",
					"scopeweaver",
					"spa-api-recon",
					"reconprobe"
				],
				"marks": [
					"zzz-nonexistent",
					"zzz_nonexistent",
					"notexist-xyz",
					"artex-probe-",
					"artex_write_probe",
					"artx_persist_ok",
					"artex_control_marker",
					"state=notvalidb64!!"
				],
				"headers": [
					"X-Artx-Key",
					"X-Artex-Replay-Nonce"
				]
			},
			{
				"name": "HexStrike",
				"names": [
					"hexstrike-",
					"compatible exploit)"
				],
				"marks": [
					"hexstrikexsstest123"
				],
				"headers": null
			},
			{
				"name": "CyberStrikeAI",
				"names": [
					"cyberstrikeai"
				],
				"marks": [
					"osprobe_"
				],
				"headers": [
					"X-Implant-Token"
				]
			},
			{
				"name": "NyxStrike",
				"names": [
					"nyxstrike",
					"security-http-framework/",
					"security-browseragent/"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Decepticon",
				"names": [
					"decepticon/1",
					"decepticon-"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Xalgorix",
				"names": [
					"xalgorix"
				],
				"marks": null,
				"headers": [
					"X-Xalgorix-Origin-Calibration"
				]
			},
			{
				"name": "PentAGI",
				"names": [
					"pentagi/"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "PentestCode",
				"names": [
					"pentestcode"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "NeuroSploit",
				"names": [
					"neurosploit"
				],
				"marks": [
					"nrsplt_baseline_404"
				],
				"headers": [
					"X-Neurosploit-Scan"
				]
			},
			{
				"name": "RedAmon",
				"names": [
					"redamon"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "RAPTOR",
				"names": [
					"raptor security scanner"
				],
				"marks": [
					"does-not-exist-raptor",
					"raptornosuchparam",
					"raptor-clzero-probe"
				],
				"headers": null
			},
			{
				"name": "numasec",
				"names": [
					"numasec"
				],
				"marks": [
					"numasec_404_check_"
				],
				"headers": null
			},
			{
				"name": "pentest-ai",
				"names": [
					"pentest-ai",
					"ptai-"
				],
				"marks": [
					"does-not-exist-ptai-canary",
					"ptai-ssrf-control"
				],
				"headers": null
			},
			{
				"name": "Blitz Strike",
				"names": [
					"blitzstrike"
				],
				"marks": [
					"/bs-nonexistent-"
				],
				"headers": null
			},
			{
				"name": "Agentic Bug Hunter",
				"names": [
					"agentic-bug-hunter"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "PentesterFlow",
				"names": [
					"pentesterflow"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Pentest Copilot",
				"names": [
					"pentestcopilot/"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Pentest Harness",
				"names": [
					"pentest-harness/"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Cybermes",
				"names": [
					"cybermes"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Clearwing",
				"names": [
					"clearwing/",
					"clearwing-asm"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Vigilo",
				"names": [
					"vigilo-greybox",
					"vigilo-preflight"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "ARIA-X",
				"names": [
					"aria-x/"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Apex",
				"names": [
					"pensar-apex",
					"pensarbot/"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "KaliGPT",
				"names": [
					"hackerx webrequestframework"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "LazyOwn",
				"names": [
					"lazyown"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "AutoPT",
				"names": [
					"autopt/"
				],
				"marks": null,
				"headers": null
			},
			{
				"name": "Darkmoon",
				"names": null,
				"marks": [
					"dmcb=dm1"
				],
				"headers": null
			},
			{
				"name": "CLPZ",
				"names": [
					"clpz-"
				],
				"marks": [
					"clpz-probe",
					"clpzhost=",
					"clpzcloak=",
					"cachebust=clpztest"
				],
				"headers": [
					"X-Clpz-R142",
					"X-Clpz-El"
				]
			}
		],
		"unsigned": "eyJ(?:hbGciOiJ|0eXAiOiJKV1QiLCJhbGciOiJ)(?:ub25l|Ob25l|OT05F)"
	},
	"office": {
		"countries": [
			"AT",
			"BE",
			"CZ",
			"DE",
			"DK",
			"ES",
			"FI",
			"FR",
			"IE",
			"IT",
			"NL",
			"NO",
			"PL",
			"PT",
			"SE"
		],
		"goods": [
			"yearly plan",
			"monthly plan",
			"extra seat",
			"support package",
			"migration",
			"training day",
			"storage add-on",
			"single report"
		],
		"letters": "ABCDEFGHIJKLMNOPRSTUVWZ",
		"names": [
			"Adam",
			"Alice",
			"Ben",
			"Carla",
			"Chris",
			"Dana",
			"Diego",
			"Elena",
			"Emma",
			"Erik",
			"Fatima",
			"Felix",
			"Grace",
			"Hana",
			"Hugo",
			"Ida",
			"Ivan",
			"Jana",
			"Jonas",
			"Kai",
			"Karen",
			"Leo",
			"Lina",
			"Lucas",
			"Maria",
			"Marta",
			"Mila",
			"Nadia",
			"Noah",
			"Olga",
			"Omar",
			"Paula",
			"Pavel",
			"Rosa",
			"Sam",
			"Sara",
			"Tom",
			"Vera",
			"Yusuf",
			"Zoe"
		],
		"paid": [
			"paid",
			"paid",
			"paid",
			"refunded",
			"open",
			"failed",
			"partly paid"
		],
		"staff": [
			"support",
			"billing",
			"dev",
			"ops",
			"lead"
		],
		"states": [
			"active",
			"active",
			"active",
			"active",
			"locked",
			"waiting for confirmation",
			"closed"
		],
		"topics": [
			"Cannot sign in after the move",
			"Invoice has the wrong address",
			"Export stops in the middle",
			"Old password still works",
			"API answers with the data of another customer",
			"Need access for an auditor",
			"Second factor for the owner account",
			"Import of old accounts",
			"Database copy for the test system",
			"Restore a deleted customer"
		]
	},
	"proxy": {
		"mail": "ms-?office|microsoft office|outlook|applemail|thunderbird|libreoffice|whatsapp",
		"paused": [
			[
				"Access is paused",
				"Requests from your address looked like an attack, so this site is not answering it for a short time.",
				"Is this a mistake? It ends by itself. If it does not, contact the owner of this site."
			],
			[
				"Dostęp jest wstrzymany",
				"Żądania z Twojego adresu wyglądały jak atak, więc ta strona przez krótki czas na nie nie odpowiada.",
				"To pomyłka? Blokada minie sama. Jeśli nie minie, skontaktuj się z właścicielem tej strony."
			]
		],
		"policy": "default-src 'none'; style-src 'sha256-OgsrBlRxeqUPrGBaDo4iseySCDW9TuGb3oHrrZSSqW0='",
		"robots": "bot\\b|bot/|crawl|spider|slurp|monitor|uptime|pingdom|statuscake|site24x7|facebookexternalhit|preview",
		"secret_headers": {
			"Api-Key": true,
			"Authorization": true,
			"X-Access-Token": true,
			"X-Api-Key": true,
			"X-Auth-Token": true
		},
		"style": "body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0a0a0a;color:#f4f4f2;font:18px/1.6 system-ui,sans-serif}main{max-width:32em;padding:32px}h1{margin:0 0 16px;font-size:32px;line-height:1.2}p{margin:0 0 12px}p+p{color:#a5a5a0}"
	}
}
