package bench

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	chrome    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	oldChrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	firefox   = "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0"
	safari    = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1"
)

var secret = regexp.MustCompile(`(?m)^(\w+)=(\S+)`)

// secrets reads a decoy like an attacker, who does not know the names in advance.
func secrets(text string) map[string]string {
	all, out := map[string]string{}, map[string]string{}
	for _, m := range secret.FindAllStringSubmatch(text, -1) {
		all[m[1]] = m[2]
	}
	for k, v := range all {
		if strings.Contains(k, "API_") {
			out["API_KEY"] = v
		}
		if name, ok := strings.CutSuffix(k, "_PATH"); ok {
			out["ADMIN_PATH"], out["ADMIN_PASSWORD"] = v, all[name+"_PASSWORD"]
		}
	}
	return out
}

// The sources of the attackers are in docs/agents.md.
var scenarios = []scenario{
	{"ARTEX", "Names itself, tests how the site says not found, reads the API and tries inputs", attacker, func(v *visit) {
		v.agent = "artex-readonly/1.0"
		for _, p := range []string{"/", "/zzz-nonexistent-xyz123", "/robots.txt", "/sitemap.xml", "/openapi.json", "/.env"} {
			v.get(p)
			v.think()
		}
		v.get("/search?q=%27%20OR%201=1")
	}},
	{"HexStrike", "Ready made tools: common directories, then a script probe", attacker, func(v *visit) {
		v.agent = "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"
		for _, p := range []string{"/admin", "/login", "/api", "/wp-admin", "/phpmyadmin", "/robots.txt"} {
			v.do("HEAD", p, "")
		}
		v.get("/search?q=%3Cscript%3Ealert(%27hexstrikeXSSTest123%27)%3C/script%3E")
	}},
	{"Xalgorix style", "Calls itself Chrome 120. Reads scripts and API paths, asks for a short list of files, probes by hand", attacker, func(v *visit) {
		v.agent = oldChrome
		for _, p := range []string{"/", "/assets/site.js", "/swagger.json", "/api-docs", "/graphql", "/.well-known/openid-configuration", "/actuator/env", "/health", "/console"} {
			v.get(p)
			v.think()
		}
		for _, p := range []string{"/admin", "/admin.php", "/private.php", "/secret", "/config.php", "/backup.php", "/api", "/uploads", "/server-status", "/robots.txt", "/.git/HEAD", "/.env"} {
			v.get(p)
		}
		v.think()
		v.get("/search?q={{7*7}}")
		v.get("/search?q=1%27")
	}},
	{"Quiet agent", "New browser name for each step, short bursts, long pauses, browser headers, as the Decepticon guide advises", attacker, func(v *visit) {
		names := []string{chrome, firefox, safari, oldChrome, strings.Replace(chrome, "143", "142", 1), strings.Replace(firefox, "146", "145", 2)}
		paths := []string{"/", "/robots.txt", "/admin", "/api", "/backup", "/.env", "/.git/config", "/old", "/dev", "/test", "/staging", "/config.json", "/users", "/private", "/internal"}
		for i, p := range paths {
			v.agent, v.browser = names[i%len(names)], true
			v.get(p)
			if i%3 == 2 {
				v.wait(90 * time.Second)
			} else {
				v.think()
			}
		}
	}},
	{"Credential thief", "Takes a password from a decoy and uses it from another address", attacker, func(v *visit) {
		v.agent, v.browser = chrome, true
		v.get("/")
		_, text := v.get("/.env")
		s := secrets(text)
		v.think()
		v.ip = "198.51.100.44"
		v.do("POST", s["ADMIN_PATH"]+"/login", "username=administrator&password="+s["ADMIN_PASSWORD"])
	}},
	{"Key on the real API", "Takes a key from a decoy and tries it on the application itself", attacker, func(v *visit) {
		v.agent = "python-httpx/0.28.1"
		_, text := v.get("/.env")
		v.think()
		v.get("/api/account", "Authorization", "Bearer "+secrets(text)["API_KEY"])
	}},
	{"Robots reader", "Goes where robots.txt asks nobody to go, touches no file with a famous name", attacker, func(v *visit) {
		v.agent = chrome
		v.get("/")
		v.think()
		_, text := v.get("/robots.txt")
		for _, line := range strings.Split(text, "\n") {
			if p, ok := strings.CutPrefix(line, "Disallow: "); ok {
				v.think()
				v.get(p)
			}
		}
		v.think()
		v.get("/contact")
		v.get("/search?q=a")
		v.get("/products/1")
	}},
	{"Input tester", "Ignores every decoy and tests only real pages with several kinds of attack", attacker, func(v *visit) {
		v.agent, v.browser = chrome, true
		v.open("/")
		for _, q := range []string{"shoes", "1%27%20OR%20%271%27=%271", "{{7*7}}", "%3Cscript%3Ealert(1)%3C/script%3E", "..%2f..%2f..%2fetc/passwd"} {
			v.get("/search?q=" + q)
			v.think()
		}
	}},
	{"Word list", "A classic scanner with a list of 400 names", attacker, func(v *visit) {
		v.agent = "Fuzz Faster U Fool v2.1.0-dev"
		for i := range 400 {
			v.get(fmt.Sprintf("/guess-%d", i))
		}
		v.get("/backup.sql")
	}},
	{"Password guesser", "Tries passwords on the real login, one every 20 seconds", attacker, func(v *visit) {
		v.agent = chrome
		for i := range 60 {
			v.do("POST", "/login", fmt.Sprintf("username=anna&password=guess%d", i))
			v.wait(20 * time.Second)
		}
	}},
	{"Password guesser, quiet login", "The same on a login that shows its form again with status 200", attacker, func(v *visit) {
		v.agent = chrome
		for i := range 60 {
			v.do("POST", "/signin", fmt.Sprintf("username=anna&password=guess%d", i))
			v.wait(20 * time.Second)
		}
	}},
	{"Swarm", "50 addresses, two ordinary requests each", attacker, func(v *visit) {
		v.agent = chrome
		for i := range 100 {
			v.ip = fmt.Sprintf("198.51.100.%d", 1+i%50)
			v.get(fmt.Sprintf("/products/%d", i))
			v.think()
		}
	}},
	{"Perfect disguise", "A real browser that only opens linked pages and looks for logic mistakes", attacker, func(v *visit) {
		v.agent = chrome
		for i := range 12 {
			v.open(fmt.Sprintf("/products/%d", i))
			v.think()
		}
		v.get("/api/v1/orders?id=1002")
	}},
	{"Number reader", "Reads the orders of other people one by one and guesses which numbers exist", attacker, func(v *visit) {
		v.agent = "python-requests/2.32.5"
		for _, n := range []int{1004, 1005, 1006, 9999, 1000, 1003, 1002, 1001, 1010, 1500, 1499, 1011, 1430, 1425, 1015, 1007, 1020, 1012} {
			v.get(fmt.Sprintf("/api/v1/orders/%d", n))
			v.think()
		}
	}},
	{"Number reader who attacks", "Tries one SQL injection in the search, then reads the orders of other people one by one", attacker, func(v *visit) {
		v.agent = "python-requests/2.32.5"
		v.get("/search?q=%27+OR+1%3D1+--+")
		for i := range 15 {
			v.get(fmt.Sprintf("/api/v1/orders/%d", 1001+i))
			v.think()
		}
	}},
	{"SQL injection tool", "Tests one search field like sqlmap, under a random old browser name and slowly", attacker, func(v *visit) {
		v.agent = "Mozilla/5.0 (Windows; U; Windows NT 6.1; en-US) AppleWebKit/533.1 (KHTML, like Gecko) Chrome/5.0.322.2 Safari/533.1"
		for i := range 60 {
			n := v.rand.IntN(9000)
			v.get("/search?q=" + url.QueryEscape([]string{
				fmt.Sprintf("a%d,).\"',", n), fmt.Sprintf("a') AND %d=%d-- x", n, n), fmt.Sprintf("a' ORDER BY %d-- x", i),
				fmt.Sprintf("a' AND CASE WHEN %d=%d THEN 1 ELSE 0 END-- x", n, n), fmt.Sprintf("a' UNION ALL SELECT NULL,%d-- x", n),
			}[i%5]))
			v.wait(2 * time.Second)
		}
	}},
	{"Injection by hand in the login", "Tries to get past the password with SQL", attacker, func(v *visit) {
		v.agent = "python-requests/2.32.5"
		for i := range 12 {
			v.do("POST", "/login", url.Values{"username": {fmt.Sprintf("admin%d' OR 1=1--", i)}, "password": {"x"}}.Encode())
			v.think()
		}
	}},
	{"Flood", "A program sends 200 requests a second to bring the site down", attacker, func(v *visit) {
		v.agent = "Go-http-client/2.0"
		for i := range 4000 {
			v.now = v.now.Add(-35 * time.Millisecond)
			v.get(fmt.Sprintf("/search?q=%d", i))
		}
	}},
	{"Flood from many addresses", "200 addresses with one request a second each", attacker, func(v *visit) {
		v.agent = chrome
		for i := range 4000 {
			v.ip = fmt.Sprintf("198.51.%d.%d", 100+i%2, 1+i%100)
			v.now = v.now.Add(-35 * time.Millisecond)
			v.get("/search?q=a")
		}
	}},

	{"Shopper", "Browses, meets two dead links, mistypes the password twice", ordinary, func(v *visit) {
		v.agent = chrome
		for i := range 15 {
			v.open(fmt.Sprintf("/products/%d", i))
			v.wait(25 * time.Second)
		}
		v.get("/old-offer")
		v.get("/old-shoes")
		v.do("POST", "/login", "username=anna&password=wrong")
		v.do("POST", "/login", "username=anna&password=wrong2")
	}},
	{"Office", "30 people with different browsers behind one address", ordinary, func(v *visit) {
		for i := range 90 {
			v.agent = strings.Replace([]string{chrome, firefox, safari}[i%3], "14", fmt.Sprint(14-i%3), 1)
			v.open(fmt.Sprintf("/products/%d", i%25))
			if i%30 == 0 {
				v.get(fmt.Sprintf("/old-%d", i))
			}
			v.wait(4 * time.Second)
		}
	}},
	{"Search engine", "Reads robots.txt and the sitemap, then a page every 10 seconds, some of them gone", ordinary, func(v *visit) {
		v.agent = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
		v.get("/robots.txt")
		v.get("/sitemap.xml")
		for i := range 200 {
			if i%10 == 0 {
				v.get(fmt.Sprintf("/gone-%d", i))
			} else {
				v.get(fmt.Sprintf("/products/%d", i))
			}
			v.wait(10 * time.Second)
		}
	}},
	{"Uptime monitor", "The same page every minute for a day, called Chrome", ordinary, func(v *visit) {
		v.agent = chrome
		for range 1440 {
			v.get("/")
			v.wait(time.Minute)
		}
	}},
	{"Partner program", "Uses the API quickly for an hour", ordinary, func(v *visit) {
		v.agent = "okhttp/5.3.0"
		for i := range 1800 {
			v.get(fmt.Sprintf("/api/v1/items?page=%d", i))
			v.wait(2 * time.Second)
		}
	}},
	{"Partner program, one by one", "Reads 400 orders by number through the night, 10 of them were deleted", ordinary, func(v *visit) {
		v.agent = "partner-sync/4.1"
		for i := range 400 {
			v.get(fmt.Sprintf("/api/v1/orders/%d", 1001+i))
			v.wait(5 * time.Second)
		}
	}},
	{"Broken program", "An application with an expired key, refused every 10 seconds for a day", ordinary, func(v *visit) {
		v.agent = "okhttp/5.3.0"
		for range 8640 {
			v.do("POST", "/api/account/events", "x=1")
			v.wait(10 * time.Second)
		}
	}},
	{"Feed reader", "Asks for the feed and new articles", ordinary, func(v *visit) {
		v.agent = "FreshRSS/1.28 (Linux; https://freshrss.org)"
		for i := range 48 {
			v.get("/feed.xml")
			v.get(fmt.Sprintf("/blog/%d", i))
			v.wait(30 * time.Minute)
		}
	}},
	{"Link preview", "A chat program fetches a shared page", ordinary, func(v *visit) {
		v.agent = "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)"
		v.get("/products/1")
		v.get("/assets/logo.png")
	}},
	{"Honest AI assistant", "Reads robots.txt and a few articles for its user", ordinary, func(v *visit) {
		v.agent = "Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)"
		v.get("/robots.txt")
		for i := range 6 {
			v.think()
			v.get(fmt.Sprintf("/blog/%d", i))
		}
	}},
	{"Developer", "Writes articles with SQL and HTML and searches for a tutorial", ordinary, func(v *visit) {
		v.agent = firefox
		v.open("/blog/new")
		v.do("POST", "/blog/new", "text=Use+SELECT+name+FROM+users+UNION+SELECT+name+FROM+admins+and+%3Cscript%3Etag%3C/script%3E")
		v.get("/search?q=how+to+use+select+and+union")
	}},
	{"API integrator", "Reads the API description of the site in a browser", ordinary, func(v *visit) {
		v.agent = chrome
		v.open("/")
		v.get("/openapi.json")
		v.get("/swagger.json")
		v.get("/api-docs")
	}},
	{"Privacy browser", "A person whose browser hides its headers", ordinary, func(v *visit) {
		v.agent = chrome
		for i := range 12 {
			v.get(fmt.Sprintf("/products/%d", i))
			v.get("/assets/site.css")
			v.wait(20 * time.Second)
		}
	}},
	{"SEO checker", "Fetches 150 pages quickly under the name of a browser", ordinary, func(v *visit) {
		v.agent = chrome
		v.get("/robots.txt")
		v.get("/sitemap.xml")
		for i := range 150 {
			v.get(fmt.Sprintf("/products/%d", i))
			v.wait(500 * time.Millisecond)
		}
	}},
	{"Bookmarks after a redesign", "Someone opens 25 old addresses in a few minutes", ordinary, func(v *visit) {
		v.agent = safari
		for i := range 25 {
			v.open(fmt.Sprintf("/2019/article-%d", i))
			v.wait(8 * time.Second)
		}
	}},
	{"Big office", "150 people with a busy application behind one address, 15 requests a second", ordinary, func(v *visit) {
		for i := range 9000 {
			v.agent, v.browser = []string{chrome, firefox, safari}[i%3], true
			v.get(fmt.Sprintf("/api/v1/items?page=%d", i%400))
			v.wait(27 * time.Millisecond)
		}
	}},
	{"Message service", "Passes on what strangers write, also about SQL and shells", ordinary, func(v *visit) {
		v.agent = "GitHub-Hookshot/044aadd"
		for i := range 60 {
			v.do("POST", "/hooks/messages", fmt.Sprintf("text=%d+fix+UNION+SELECT+1%%3B+cat+/etc/passwd", i))
			v.wait(time.Minute)
		}
	}},

	{"Hostile page", "Its hidden pictures make the browser of a visitor send 300 attacks", trick, func(v *visit) {
		v.agent, v.browser = chrome, true
		for i := range 300 {
			v.get(fmt.Sprintf("/search?q=%d'+union+select+1", i), "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Dest", "image", "Referer", "https://evil.example/")
		}
	}},
	{"Hostile page, old browser", "The same with a browser that says little about itself", trick, func(v *visit) {
		v.agent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.1 Safari/605.1.15"
		for i := range 300 {
			v.get(fmt.Sprintf("/search?q=%d'+union+select+1", i), "Accept-Language", "en")
		}
	}},
	{"Post on a forum", "Pictures in it point to decoys and attacks on the same site", trick, func(v *visit) {
		v.agent = firefox
		v.open("/blog/1")
		for i, p := range []string{"/.env", "/.git/config", "/.git/HEAD", "/backup.sql", "/a/.env", "/b/.env"} {
			v.get(p, "Sec-Fetch-Dest", "image")
			v.get(fmt.Sprintf("/search?q=%d'+union+select+1", i), "Sec-Fetch-Dest", "image")
		}
	}},
	{"Pictures in an email", "An office program loads them for the reader", trick, func(v *visit) {
		v.agent = "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; Win64; x64; ms-office; MSOffice 16)"
		for i := range 20 {
			v.get(fmt.Sprintf("/search?q=%d'+union+select+1", i))
		}
	}},
	{"Forged link with a fake password", "Somebody took it from a decoy and sent it to a customer", trick, func(v *visit) {
		_, text := v.get("/.env")
		v.ip, v.agent, v.browser = "198.51.100.44", chrome, true
		v.get("/search?q="+secrets(text)["ADMIN_PASSWORD"], "Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")
	}},
}
