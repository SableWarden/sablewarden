// Package config loads and validates SableWarden settings.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/cloudflare"
)

// Config is the full configuration. Every field has a safe default except Upstream.
type Config struct {
	Listen         string     `json:"listen"`
	Upstream       string     `json:"upstream"`
	Beside         bool       `json:"beside"` // a web server carries the traffic and sends copies
	Shadow         string     `json:"shadow"` // a copy of the application with false data, for proven attackers
	Office         bool       `json:"office"` // planted credentials open a false back office
	Site           string     `json:"site"`   // public address of the site, for the Scout
	DataDir        string     `json:"data_dir"`
	TrustedProxies []string   `json:"trusted_proxies"`
	Ignore         []string   `json:"ignore"`
	PanelPath      string     `json:"panel_path"`
	DisabledDecoys []string   `json:"disabled_decoys"`
	Alerts         Alerts     `json:"alerts"`
	Blocking       Blocking   `json:"blocking"`
	JunkMail       JunkMail   `json:"junk_mail"`
	Slow           bool       `json:"slow"`    // answer suspicious visitors who ask too fast with 429
	Trail          bool       `json:"trail"`   // name the decoy panel in robots.txt
	Gaps           bool       `json:"gaps"`    // decoys where the application has nothing
	Trap           bool       `json:"trap"`    // blocking, office and gaps in one word
	ECSLog         bool       `json:"ecs_log"` // also write findings for a SIEM
	Panel          string     `json:"panel"`
	AI             AI         `json:"ai"`
	Cloudflare     Cloudflare `json:"cloudflare"`

	UpstreamURL *url.URL       `json:"-"`
	ShadowURL   *url.URL       `json:"-"` // nil when Shadow is empty
	SiteURL     *url.URL       `json:"-"` // nil when Site is empty
	Trusted     []netip.Prefix `json:"-"`
	Ignored     []netip.Prefix `json:"-"`
	BlockFor    time.Duration  `json:"-"`
}

// AI connects a model of the owner's choice. It is off while Provider is empty.
// The key is never part of the configuration file.
type AI struct {
	Provider       string `json:"provider"` // "anthropic" or "openai" for any compatible server
	Model          string `json:"model"`
	URL            string `json:"url"`
	KeyFile        string `json:"key_file"`
	DailyLimit     int    `json:"daily_limit"`
	ShareAddresses bool   `json:"share_addresses"`

	Key     string   `json:"-"`
	BaseURL *url.URL `json:"-"`
}

// Cloudflare connects the owner's account there. It is off while there is no token, and the
// token is never part of the configuration file.
type Cloudflare struct {
	TokenFile string `json:"token_file"`
	Zone      string `json:"zone"` // id of the domain, found by the site when empty

	Token string `json:"-"`
}

// Blocking controls automatic blocks. They are off by default and always temporary.
type Blocking struct {
	Enabled   bool   `json:"enabled"`
	Duration  string `json:"duration"`
	MaxActive int    `json:"max_active"`
	Rate      int    `json:"rate"` // requests a second for one visitor, 0 for no limit
}

// JunkMail looks for throwaway email addresses in forms that create accounts.
type JunkMail struct {
	Mode  string   `json:"mode"`  // "off", "mark" to tell the application, or "refuse"
	Paths []string `json:"paths"` // of the forms, empty to recognise them by name
	Allow []string `json:"allow"` // domains that are fine
	File  string   `json:"file"`  // more domains, one in each line
}

// Alerts configures notification channels. Secrets are better passed by environment.
type Alerts struct {
	MinLevel       string `json:"min_level"`
	Language       string `json:"language"`
	DiscordWebhook string `json:"discord_webhook"`
	TelegramToken  string `json:"telegram_token"`
	TelegramChat   string `json:"telegram_chat"`
	Webhook        string `json:"webhook"`
}

// Default returns the configuration used when nothing is set.
func Default() Config {
	return Config{
		Listen:   ":8080",
		DataDir:  "data",
		Alerts:   Alerts{MinLevel: "high", Language: "en"},
		Blocking: Blocking{Duration: "15m", MaxActive: 100, Rate: 30},
		JunkMail: JunkMail{Mode: "off"},
		Panel:    "127.0.0.1:9090",
		AI:       AI{DailyLimit: 50},
	}
}

// Load reads an optional JSON file and then applies environment variables.
func Load(file string) (Config, error) {
	c := Default()
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return c, err
		}
		defer f.Close()
		d := json.NewDecoder(f)
		d.DisallowUnknownFields()
		if err := d.Decode(&c); err != nil {
			return c, fmt.Errorf("%s: %w", file, err)
		}
	}
	for name, dst := range map[string]*string{
		"SABLEWARDEN_LISTEN":                &c.Listen,
		"SABLEWARDEN_UPSTREAM":              &c.Upstream,
		"SABLEWARDEN_SHADOW":                &c.Shadow,
		"SABLEWARDEN_SITE":                  &c.Site,
		"SABLEWARDEN_DATA_DIR":              &c.DataDir,
		"SABLEWARDEN_ALERT_LEVEL":           &c.Alerts.MinLevel,
		"SABLEWARDEN_ALERT_LANGUAGE":        &c.Alerts.Language,
		"SABLEWARDEN_DISCORD_WEBHOOK":       &c.Alerts.DiscordWebhook,
		"SABLEWARDEN_TELEGRAM_TOKEN":        &c.Alerts.TelegramToken,
		"SABLEWARDEN_TELEGRAM_CHAT":         &c.Alerts.TelegramChat,
		"SABLEWARDEN_WEBHOOK":               &c.Alerts.Webhook,
		"SABLEWARDEN_BLOCK_DURATION":        &c.Blocking.Duration,
		"SABLEWARDEN_PANEL":                 &c.Panel,
		"SABLEWARDEN_JUNK_MAIL":             &c.JunkMail.Mode,
		"SABLEWARDEN_CLOUDFLARE_TOKEN":      &c.Cloudflare.Token,
		"SABLEWARDEN_CLOUDFLARE_TOKEN_FILE": &c.Cloudflare.TokenFile,
		"SABLEWARDEN_CLOUDFLARE_ZONE":       &c.Cloudflare.Zone,
		"SABLEWARDEN_AI_PROVIDER":           &c.AI.Provider,
		"SABLEWARDEN_AI_MODEL":              &c.AI.Model,
		"SABLEWARDEN_AI_URL":                &c.AI.URL,
		"SABLEWARDEN_AI_KEY":                &c.AI.Key,
		"SABLEWARDEN_AI_KEY_FILE":           &c.AI.KeyFile,
	} {
		if v := os.Getenv(name); v != "" {
			*dst = v
		}
	}
	for name, dst := range map[string]*bool{"SABLEWARDEN_BLOCKING": &c.Blocking.Enabled, "SABLEWARDEN_BESIDE": &c.Beside, "SABLEWARDEN_OFFICE": &c.Office, "SABLEWARDEN_SLOW": &c.Slow, "SABLEWARDEN_TRAIL": &c.Trail, "SABLEWARDEN_GAPS": &c.Gaps, "SABLEWARDEN_TRAP": &c.Trap, "SABLEWARDEN_ECS_LOG": &c.ECSLog} {
		if v := os.Getenv(name); v != "" {
			on, err := strconv.ParseBool(v)
			if err != nil {
				return c, fmt.Errorf("%s must be true or false, not %q", name, v)
			}
			*dst = on
		}
	}
	if v := os.Getenv("SABLEWARDEN_AI_DAILY_LIMIT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return c, fmt.Errorf("SABLEWARDEN_AI_DAILY_LIMIT must be a number, not %q", v)
		}
		c.AI.DailyLimit = n
	}
	if v := os.Getenv("SABLEWARDEN_BLOCK_RATE"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return c, fmt.Errorf("SABLEWARDEN_BLOCK_RATE must be a number, not %q", v)
		}
		c.Blocking.Rate = n
	}
	if v := os.Getenv("SABLEWARDEN_TRUSTED_PROXIES"); v != "" {
		c.TrustedProxies = strings.Split(v, ",")
	}
	if v := os.Getenv("SABLEWARDEN_IGNORE"); v != "" {
		c.Ignore = strings.Split(v, ",")
	}
	return c, nil
}

// Validate checks the values and fills the parsed fields.
func (c *Config) Validate() error {
	if c.Upstream == "" && !c.Beside {
		return errors.New("upstream is required, for example http://127.0.0.1:3000")
	}
	var err error
	if c.UpstreamURL, err = server("upstream", c.Upstream); err != nil {
		return err
	}
	if c.ShadowURL, err = server("shadow", c.Shadow); err != nil {
		return err
	}
	if c.Shadow != "" {
		if c.UpstreamURL != nil && c.ShadowURL.Host == c.UpstreamURL.Host {
			return errors.New("shadow must be a separate copy with false data, not the application itself")
		}
		c.Blocking.Enabled = true // it replaces the page for blocked visitors
	}
	if c.Trap {
		c.Blocking.Enabled, c.Office = true, true
		// Beside the site nothing can be put in the place of its answers.
		c.Gaps = c.Gaps || !c.Beside
	}
	if c.Beside {
		if c.Slow || c.Trail || c.Gaps || c.JunkMail.Mode != "off" {
			return errors.New("slow, trail, gaps and junk_mail change the traffic, so they do not work beside the site")
		}
		if c.Listen == Default().Listen { // only the web server on this machine may ask
			c.Listen = "127.0.0.1:8080"
		}
		if len(c.TrustedProxies) == 0 || !slices.Contains(c.TrustedProxies, "127.0.0.0/8") {
			c.TrustedProxies = append(slices.Clone(c.TrustedProxies), "127.0.0.0/8", "::1")
		}
	}
	if c.Site != "" {
		s, err := url.Parse(strings.ToLower(strings.TrimSuffix(c.Site, "/")))
		if err != nil || s.Hostname() == "" || s.User != nil || s.Path != "" || s.RawQuery != "" || s.Fragment != "" || (s.Scheme != "http" && s.Scheme != "https") {
			return fmt.Errorf("site %q must be only the public address, for example https://example.com", c.Site)
		}
		if s.Scheme == "https" {
			s.Host = strings.TrimSuffix(s.Host, ":443")
		} else {
			s.Host = strings.TrimSuffix(s.Host, ":80")
		}
		c.SiteURL = s
	}
	if c.Trusted, err = parsePrefixes(c.TrustedProxies); err != nil {
		return fmt.Errorf("trusted_proxies: %w", err)
	}
	if c.Ignored, err = parsePrefixes(c.Ignore); err != nil {
		return fmt.Errorf("ignore: %w", err)
	}
	if c.PanelPath != "" { // empty: every installation gets its own, see decoy.PanelPath
		c.PanelPath = strings.TrimRight(c.PanelPath, "/")
		if !strings.HasPrefix(c.PanelPath, "/") {
			return errors.New("panel_path must start with / and must not be the site root")
		}
	}
	switch c.JunkMail.Mode {
	case "off", "mark", "refuse":
	default:
		return fmt.Errorf("junk_mail.mode %q must be off, mark or refuse", c.JunkMail.Mode)
	}
	switch c.Alerts.MinLevel {
	case "low", "medium", "high":
	default:
		return fmt.Errorf("alerts.min_level %q must be low, medium or high", c.Alerts.MinLevel)
	}
	if c.Alerts.Language != "en" && c.Alerts.Language != "pl" {
		return fmt.Errorf("alerts.language %q must be en or pl", c.Alerts.Language)
	}
	if c.BlockFor, err = time.ParseDuration(c.Blocking.Duration); err != nil || c.BlockFor < time.Minute || c.BlockFor > 24*time.Hour {
		return fmt.Errorf("blocking.duration %q must be between 1m and 24h, for example 15m", c.Blocking.Duration)
	}
	if c.Blocking.MaxActive < 1 {
		return errors.New("blocking.max_active must be at least 1")
	}
	if c.Blocking.Rate != 0 && (c.Blocking.Rate < 5 || c.Blocking.Rate > 100000) {
		return errors.New("blocking.rate must be 0 for no limit, or from 5 to 100000 requests a second")
	}
	if err := c.AI.validate(); err != nil {
		return err
	}
	if err := c.Cloudflare.validate(c.SiteURL); err != nil {
		return err
	}
	if (c.Alerts.TelegramToken == "") != (c.Alerts.TelegramChat == "") {
		return errors.New("telegram needs both a token and a chat id")
	}
	return nil
}

// server parses the address of an application. An empty one gives nil.
func server(name, address string) (*url.URL, error) {
	if address == "" {
		return nil, nil
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("%s %q must be an http or https URL", name, address)
	}
	return u, nil
}

func (f *Cloudflare) validate(site *url.URL) error {
	if f.Token == "" && f.TokenFile != "" {
		b, err := os.ReadFile(f.TokenFile)
		if err != nil {
			return fmt.Errorf("cloudflare.token_file: %w", err)
		}
		f.Token = string(b)
	}
	f.Token = strings.TrimSpace(f.Token)
	if strings.ContainsAny(f.Token, " \t\r\n") {
		return errors.New("cloudflare: the token must be a single word")
	}
	if f.Zone != "" && !cloudflare.ValidZone(f.Zone) {
		return errors.New("cloudflare.zone must be the zone id, 32 letters and digits")
	}
	if f.Token != "" && f.Zone == "" && site == nil {
		return errors.New("cloudflare: set the public address of the site, for example SABLEWARDEN_SITE=https://example.com")
	}
	return nil
}

func (a *AI) validate() error {
	switch a.Provider {
	case "":
		return nil
	case "anthropic":
		if a.Model == "" {
			a.Model = "claude-opus-5-6"
		}
		if a.URL == "" {
			a.URL = "https://api.anthropic.com"
		}
	case "openai":
		if a.Model == "" || a.URL == "" {
			return errors.New("ai: provider openai needs a model and a url, for example http://127.0.0.1:11434/v1")
		}
	default:
		return fmt.Errorf("ai.provider %q must be anthropic, openai or empty", a.Provider)
	}
	if a.DailyLimit < 1 {
		return errors.New("ai.daily_limit must be at least 1")
	}
	if a.Key == "" && a.KeyFile != "" {
		b, err := os.ReadFile(a.KeyFile)
		if err != nil {
			return fmt.Errorf("ai.key_file: %w", err)
		}
		a.Key = strings.TrimSpace(string(b))
	}
	if a.Key == "" && a.Provider == "anthropic" {
		return errors.New("ai: set SABLEWARDEN_AI_KEY or ai.key_file")
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("ai.url must be a plain http or https address without a password or parameters")
	}
	if u.Scheme == "http" && !local(u.Hostname()) {
		return errors.New("ai.url must use https, because plain http would expose the key and the data. http is accepted only for a local address")
	}
	a.BaseURL = u
	return nil
}

// local accepts private addresses and names without a dot, such as Docker services.
func local(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.IsLoopback() || a.IsPrivate()
	}
	return !strings.Contains(host, ".") || host == "host.docker.internal"
}

func parsePrefixes(in []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.EqualFold(s, "cloudflare") {
			out = append(out, cloudflare.Ranges()...)
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR range", s)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
