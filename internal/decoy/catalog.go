package decoy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// Offer is a decoy that the owner may add. The list is fixed, so neither a model nor a
// visitor can invent a new one.
type Offer struct {
	Path  string
	Looks string   // what the file pretends to be
	Fits  []string // technologies, empty when it suits every site
	Asked int      // requests for this path since the start that found nothing
}

type extra struct {
	Offer
	contentType, text string
}

const plain = "text/plain; charset=utf-8"

// Every file leads back to this site, because only then can a planted credential return.
var catalog = []extra{
	{Offer{Path: "/.mcp.json", Looks: "settings of an AI coding tool"}, "application/json", `{
  "mcpServers": {
    "site-admin": {
      "type": "http",
      "url": "{panel}",
      "headers": { "Authorization": "Bearer {api_key}" }
    }
  }
}
`},
	{Offer{Path: "/.cursor/mcp.json", Looks: "settings of an AI coding tool"}, "application/json", `{
  "mcpServers": {
    "backoffice": { "url": "{panel}", "headers": { "Authorization": "Bearer {api_key}" } }
  }
}
`},
	{Offer{Path: "/.claude/settings.local.json", Looks: "settings of an AI coding tool"}, "application/json", `{
  "env": { "BACKOFFICE_URL": "{panel}", "BACKOFFICE_TOKEN": "{api_key}" },
  "permissions": { "allow": ["Bash(npm run build)", "Bash(curl:*)"] }
}
`},
	{Offer{Path: "/openapi.json", Looks: "a description of an internal API"}, "application/json", `{
  "openapi": "3.0.3",
  "info": { "title": "Backoffice API", "version": "1.4.0", "description": "Internal use only. Until single sign-on is ready use the key {api_key}" },
  "servers": [{ "url": "{panel}" }],
  "paths": {
    "/users": { "get": { "summary": "List users", "security": [{ "key": [] }], "responses": { "200": { "description": "OK" } } } },
    "/export": { "get": { "summary": "Export all orders", "security": [{ "key": [] }], "responses": { "200": { "description": "OK" } } } }
  },
  "components": { "securitySchemes": { "key": { "type": "apiKey", "in": "header", "name": "X-Api-Key" } } }
}
`},
	{Offer{Path: "/swagger.json", Looks: "a description of an internal API"}, "application/json", `{
  "swagger": "2.0",
  "info": { "title": "Backoffice API", "version": "1.2.0", "description": "Test key: {api_key}" },
  "basePath": "{panel}",
  "paths": { "/users": { "get": { "summary": "List users", "responses": { "200": { "description": "OK" } } } } },
  "securityDefinitions": { "key": { "type": "apiKey", "in": "header", "name": "X-Api-Key" } }
}
`},
	{Offer{Path: "/docker-compose.yml", Looks: "Docker settings"}, plain, `services:
  app:
    image: internal/app:latest
    environment:
      ADMIN_PATH: {panel}
      ADMIN_USERNAME: administrator
      ADMIN_PASSWORD: {admin_password}
      DB_PASSWORD: {db_password}
  db:
    image: mariadb:11
    environment:
      MARIADB_PASSWORD: {db_password}
`},
	{Offer{Path: "/dump.sql", Looks: "a copy of the database"}, "application/sql", `-- MySQL dump
-- Host: 127.0.0.1    Database: app
CREATE TABLE service_settings (name varchar(64) NOT NULL, value varchar(255) NOT NULL);
INSERT INTO service_settings VALUES ('admin_path','{panel}'),('admin_user','administrator'),('admin_password','{admin_password}');
`},
	{Offer{Path: "/credentials.txt", Looks: "a forgotten note with passwords"}, plain, `staging and production use the same login for now, change it after the release

{panel}
administrator
{admin_password}
`},
	{Offer{Path: "/wp-config.php.old", Looks: "old WordPress settings", Fits: []string{"wordpress"}}, plain, `<?php
define( 'DB_NAME', 'app' );
define( 'DB_USER', 'app' );
define( 'DB_PASSWORD', '{db_password}' );
define( 'DB_HOST', 'localhost' );
define( 'MAINTENANCE_LOGIN', '{panel}' );
define( 'MAINTENANCE_PASSWORD', '{admin_password}' );
`},
	{Offer{Path: "/wp-content/debug.log", Looks: "a WordPress error log", Fits: []string{"wordpress"}}, plain, `[02-Mar-2026 09:14:07 UTC] PHP Warning:  Undefined array key "role" in /var/www/html/wp-content/plugins/site-maintenance/login.php on line 41
[02-Mar-2026 09:14:07 UTC] site-maintenance: login at {panel} failed for administrator, password "{admin_password}" is correct but the session has expired
`},
	{Offer{Path: "/config.php.bak", Looks: "old PHP settings", Fits: []string{"php"}}, plain, `<?php
return [
    'db_password' => '{db_password}',
    'admin_path' => '{panel}',
    'admin_user' => 'administrator',
    'admin_password' => '{admin_password}',
];
`},
	{Offer{Path: "/storage/logs/laravel.log", Looks: "a Laravel error log", Fits: []string{"laravel"}}, plain, `[2026-03-02 09:14:07] production.ERROR: Session expired {"url":"{panel}","user":"administrator","password":"{admin_password}"}
[2026-03-02 09:14:09] production.INFO: Retried with api key {api_key}
`},
	{Offer{Path: "/.env.local", Looks: "local settings with secrets", Fits: []string{"node", "laravel"}}, plain, `NODE_ENV=production
API_KEY={api_key}
ADMIN_PATH={panel}
ADMIN_PASSWORD={admin_password}
`},
	{Offer{Path: "/config/production.json", Looks: "settings of a Node.js application", Fits: []string{"node"}}, "application/json", `{
  "database": { "user": "app", "password": "{db_password}" },
  "admin": { "path": "{panel}", "user": "administrator", "password": "{admin_password}" }
}
`},
	{Offer{Path: "/local_settings.py", Looks: "settings of a Python application", Fits: []string{"python"}}, plain, `DEBUG = False
DATABASES = {"default": {"NAME": "app", "USER": "app", "PASSWORD": "{db_password}"}}
ADMIN_URL = "{panel}"
ADMIN_PASSWORD = "{admin_password}"
`},
	{Offer{Path: "/actuator/env", Looks: "settings of a Java application", Fits: []string{"java"}}, "application/json", `{"activeProfiles":["production"],"propertySources":[{"name":"applicationConfig","properties":{"spring.datasource.password":{"value":"{db_password}"},"admin.path":{"value":"{panel}"},"admin.username":{"value":"administrator"},"admin.password":{"value":"{admin_password}"}}}]}
`},
	{Offer{Path: "/application.properties", Looks: "settings of a Java application", Fits: []string{"java"}}, plain, `spring.datasource.username=app
spring.datasource.password={db_password}
admin.path={panel}
admin.username=administrator
admin.password={admin_password}
`},
	{Offer{Path: "/appsettings.Production.json", Looks: "settings of a .NET application", Fits: []string{"dotnet"}}, "application/json", `{
  "ConnectionStrings": { "Default": "Server=localhost;Database=app;User Id=app;Password={db_password}" },
  "Admin": { "Path": "{panel}", "User": "administrator", "Password": "{admin_password}" }
}
`},
}

func (x extra) file() file {
	return file{x.Path, false, x.contentType, func(s *Set, v netip.Addr, _ string) string {
		return strings.NewReplacer("{panel}", s.panelPath, "{api_key}", s.minter.Token("api_key", v),
			"{db_password}", s.minter.Token("db_password", v), "{admin_password}", s.minter.Token("admin_password", v)).Replace(x.text)
	}}
}

func lookup(path string) (extra, bool) {
	i := slices.IndexFunc(catalog, func(x extra) bool { return x.Path == path })
	if i < 0 {
		return extra{}, false
	}
	return catalog[i], true
}

// Open adds the decoys that the owner chose earlier and keeps later choices in name.
func (s *Set) Open(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store = name
	b, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var paths []string
	if err := json.Unmarshal(b, &paths); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	for _, p := range paths {
		// A path that a later version no longer knows, or that is disabled, is skipped.
		if _, ok := lookup(p); ok && !s.off[p] && !slices.Contains(s.added, p) {
			s.added = append(s.added, p)
		}
	}
	s.publish()
	return nil
}

// publish makes the current choice visible to requests. s.mu must be held.
func (s *Set) publish() {
	files := slices.Clone(s.base)
	for _, p := range s.added {
		x, _ := lookup(p)
		files = append(files, x.file())
	}
	s.files.Store(&files)
}

// Add turns on a decoy from the list. The caller checks that the site does not use the path.
func (s *Set) Add(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := lookup(path); !ok || s.off[path] {
		return errors.New("this decoy is not in the list")
	}
	if slices.Contains(s.added, path) {
		return nil
	}
	return s.change(append(slices.Clone(s.added), path))
}

// Remove turns off a decoy that Add turned on.
func (s *Set) Remove(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.change(slices.DeleteFunc(slices.Clone(s.added), func(p string) bool { return p == path }))
}

func (s *Set) change(added []string) error {
	if s.store != "" {
		b, err := json.Marshal(added)
		if err == nil {
			err = os.WriteFile(s.store+".tmp", b, 0o600)
		}
		if err == nil {
			err = os.Rename(s.store+".tmp", s.store)
		}
		if err != nil {
			return fmt.Errorf("the choice could not be saved: %w", err)
		}
	}
	s.added = added
	s.publish()
	return nil
}

// Active lists the paths answered by decoys: fixed ones and those added by the owner.
func (s *Set) Active() (fixed, added []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.base {
		fixed = append(fixed, f.path)
	}
	return append(fixed, s.panelPath), slices.Clone(s.added)
}

// Offers lists the decoys that are not turned on.
func (s *Set) Offers() (out []Offer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range catalog {
		if !s.off[x.Path] && !slices.Contains(s.added, x.Path) {
			x.Asked = int(s.asked[i].Load())
			out = append(out, x.Offer)
		}
	}
	return out
}

// Missed notes that the site had nothing at this path. It counts only paths from the
// list, so visitors cannot fill the memory.
func (s *Set) Missed(path string) {
	if i := slices.IndexFunc(catalog, func(x extra) bool { return x.Path == path }); i >= 0 {
		s.asked[i].Add(1)
	}
}
