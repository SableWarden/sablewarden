package office

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

var (
	givenNames = strings.Fields("Adam Alice Ben Carla Chris Dana Diego Elena Emma Erik Fatima Felix Grace Hana Hugo Ida Ivan Jana Jonas Kai Karen Leo Lina Lucas Maria Marta Mila Nadia Noah Olga Omar Paula Pavel Rosa Sam Sara Tom Vera Yusuf Zoe")
	letters    = "ABCDEFGHIJKLMNOPRSTUVWZ"
	countries  = strings.Fields("AT BE CZ DE DK ES FI FR IE IT NL NO PL PT SE")
	states     = []string{"active", "active", "active", "active", "locked", "waiting for confirmation", "closed"}
	paid       = []string{"paid", "paid", "paid", "refunded", "open", "failed", "partly paid"}
	goods      = []string{"yearly plan", "monthly plan", "extra seat", "support package", "migration", "training day", "storage add-on", "single report"}
	topics     = []string{"Cannot sign in after the move", "Invoice has the wrong address", "Export stops in the middle", "Old password still works", "API answers with the data of another customer", "Need access for an auditor", "Second factor for the owner account", "Import of old accounts", "Database copy for the test system", "Restore a deleted customer"}
	staff      = []string{"support", "billing", "dev", "ops", "lead"}
)

// Counts that a small company could have. Orders and lines of the log grow with time.
func (o *Office) customersTotal() int { return 6000 + o.dice("total", 1).IntN(5000) }
func (o *Office) ordersTotal() int    { return 40000 + int(o.now().Sub(start)/(17*time.Minute)) }

var start = time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)

const stamp = "2006-01-02 15:04"

func (o *Office) orderTime(id int) string {
	return start.Add(time.Duration(id-40000) * 17 * time.Minute).Format(stamp)
}

func pick[T any](d *rand.Rand, list []T) T { return list[d.IntN(len(list))] }

type person struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Email   string `json:"email"`
	Country string `json:"country"`
	State   string `json:"state"`
	Since   string `json:"since"`
	Hash    string `json:"password_hash,omitempty"`
}

const hashSigns = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// person is nobody: the name is only a first name with a letter, and the address of the
// mailbox is hidden. The hash is random, so no password belongs to it.
func (o *Office) person(id int) person {
	d := o.dice("person", id)
	given := pick(d, givenNames)
	hash := []byte("$2y$12$")
	for range 53 {
		hash = append(hash, hashSigns[d.IntN(len(hashSigns))])
	}
	return person{id, given + " " + string(letters[d.IntN(len(letters))]) + ".",
		fmt.Sprintf("%s***%c@%c***.%s", strings.ToLower(given[:1]), 'a'+rune(d.IntN(26)), 'a'+rune(d.IntN(26)), strings.ToLower(pick(d, countries))),
		pick(d, countries), pick(d, states), start.Add(-time.Duration(d.IntN(60000)) * time.Hour).Format("2006-01-02"), string(hash)}
}

func (o *Office) overview() string {
	return fmt.Sprintf(`<dl><dt>Customers</dt><dd>%d</dd><dt>Orders</dt><dd>%d</dd><dt>Open tickets</dt><dd>%d</dd><dt>Last database copy</dt><dd>%s</dd></dl>
<h2>Waiting for you</h2>
<ol><li><a href="%[5]s/tickets?id=%[6]d">Ticket %[6]d</a> needs an answer from an administrator</li>
<li><a href="%[5]s/exports">The export of accounts with password hashes</a> is still on this server and should be deleted</li>
<li><a href="%[5]s/settings">The key of the internal API</a> has not been changed since the move</li></ol>
`, o.customersTotal(), o.ordersTotal(), 7+o.dice("open", 1).IntN(30), o.now().UTC().Format("2006-01-02")+" 02:10", o.path, o.newestTicket())
}

func pages(total int) int { return (total + perPage - 1) / perPage }

func (o *Office) steps(to string, n, last int) string {
	s := fmt.Sprintf("<p>Page %d of %d", n, last)
	if n > 1 {
		s += fmt.Sprintf(` <a href="%s/%s?page=%d">Previous</a>`, o.path, to, n-1)
	}
	if n < last {
		s += fmt.Sprintf(` <a href="%s/%s?page=%d">Next</a>`, o.path, to, n+1)
	}
	return s + "</p>\n"
}

func (o *Office) customers(n int) (string, int, string) {
	total := o.customersTotal()
	var b strings.Builder
	b.WriteString("<table><tr><th>No.</th><th>Name</th><th>Email</th><th>Country</th><th>State</th><th>Customer since</th></tr>\n")
	for id := (n-1)*perPage + 1; n <= pages(total) && id <= min(n*perPage, total); id++ {
		p := o.person(id)
		fmt.Fprintf(&b, `<tr><td><a href="%s/customers?id=%d">%d</a></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`+"\n", o.path, id, id, p.Name, p.Email, p.Country, p.State, p.Since)
	}
	return o.wrap("Customers", b.String()+"</table>\n"+o.steps("customers", n, pages(total)))
}

func (o *Office) customer(id int) (string, int, string) {
	total := o.customersTotal()
	if id > total {
		return html, 404, "<h1>No such customer</h1>\n"
	}
	p, d := o.person(id), o.dice("customer", id)
	var b strings.Builder
	fmt.Fprintf(&b, `<dl><dt>Name</dt><dd>%s</dd><dt>Email</dt><dd>%s <small>hidden, use an <a href="%s/exports">export</a> for full data</small></dd><dt>Country</dt><dd>%s</dd><dt>State</dt><dd>%s</dd><dt>Second factor</dt><dd>%s</dd><dt>Last address</dt><dd>10.%d.%d.%d</dd></dl>`+"\n<h2>Orders</h2><ul>",
		p.Name, p.Email, o.path, p.Country, p.State, pick(d, []string{"off", "off", "app", "email"}), d.IntN(256), d.IntN(256), 1+d.IntN(254))
	for no := id; no <= o.ordersTotal(); no += total {
		fmt.Fprintf(&b, `<li><a href="%s/orders?id=%d">%d</a>, %s</li>`, o.path, no, no, o.orderTime(no))
	}
	t := 1 + d.IntN(firstTickets) // it was there from the start, so the page never changes
	fmt.Fprintf(&b, "</ul>\n<h2>Notes</h2><p>%s See <a href=\"%s/tickets?id=%d\">ticket %d</a>.</p>\n", pick(d, []string{"Asked twice about the old password.", "Uses the API with a key of their own.", "Was moved from the old system, the hash was copied as it is.", "Wants the contract by post.", "Has access for two more people."}), o.path, t, t)
	return o.wrap(fmt.Sprintf("Customer %d", id), b.String())
}

func (o *Office) orderLine(id int) (customer int, state, amount string) {
	d := o.dice("order", id)
	return (id-1)%o.customersTotal() + 1, pick(d, paid), fmt.Sprintf("%d.%02d", 9+d.IntN(900), d.IntN(100))
}

func (o *Office) orders(n int) (string, int, string) {
	total := o.ordersTotal()
	var b strings.Builder
	b.WriteString("<pre>\n   order  time              customer      amount  state\n")
	for id := total - (n-1)*perPage; n <= pages(total) && id > max(0, total-n*perPage); id-- {
		c, state, amount := o.orderLine(id)
		fmt.Fprintf(&b, `<a href="%s/orders?id=%d">%8d</a>  %s  %8d  %6s EUR  %s`+"\n", o.path, id, id, o.orderTime(id), c, amount, state)
	}
	return o.wrap("Orders", b.String()+"</pre>\n"+o.steps("orders", n, pages(total)))
}

func (o *Office) order(id int) (string, int, string) {
	if id > o.ordersTotal() {
		return html, 404, "<h1>No such order</h1>\n"
	}
	c, state, amount := o.orderLine(id)
	d := o.dice("order detail", id)
	return o.wrap(fmt.Sprintf("Order %d", id), fmt.Sprintf(`<p>%s for <a href="%s/customers?id=%d">%s</a>, %s EUR, %s.</p>
<blockquote>Payment reference %08X-%04X, card ending with %04d. The provider keeps the full number.</blockquote>
<form method="post" action="%s/orders?id=%d"><button name="do" value="refund">Refund</button> <button name="do" value="resend">Send the invoice again</button></form>
`, pick(d, goods), o.path, c, o.person(c).Name, amount, state, d.Uint32(), d.IntN(65536), d.IntN(10000), o.path, id))
}

const firstTickets = 2100

func (o *Office) newestTicket() int { return firstTickets + int(o.now().Sub(start)/(5*time.Hour)) }

func (o *Office) tickets(n int) (string, int, string) {
	total := o.newestTicket()
	var b strings.Builder
	b.WriteString("<ul>\n")
	for id := total - (n-1)*perPage; n <= pages(total) && id > max(0, total-n*perPage); id-- {
		d := o.dice("ticket", id)
		fmt.Fprintf(&b, `<li><a href="%s/tickets?id=%d">%s</a>, %s</li>`+"\n", o.path, id, pick(d, topics), pick(d, []string{"open", "waiting", "closed", "closed", "closed"}))
	}
	return o.wrap("Tickets", b.String()+"</ul>\n"+o.steps("tickets", n, pages(total)))
}

// ticket is a talk between people. Each one names other places that look worth a visit.
func (o *Office) ticket(id int) (string, int, string) {
	total := o.newestTicket()
	if id > total {
		return html, 404, "<h1>No such ticket</h1>\n"
	}
	d := o.dice("ticket", id)
	title := pick(d, topics)
	link := func(to, name string) string { return `<a href="` + o.path + "/" + to + `">` + name + "</a>" }
	other, customer, job, line := 1+d.IntN(id), 1+d.IntN(o.customersTotal()), o.oldJob(d.IntN(oldJobs)), 1+d.IntN(500)
	says := []string{
		"This looks like " + link(fmt.Sprintf("tickets?id=%d", other), fmt.Sprintf("ticket %d", other)) + ", the answer there helped.",
		"I can see it with " + link(fmt.Sprintf("customers?id=%d", customer), fmt.Sprintf("customer %d", customer)) + " too, so it is not only one account.",
		"The accounts with their old hashes are in " + link(fmt.Sprintf("exports?job=%d", job), fmt.Sprintf("export %d", job)) + ". Please delete it when you are done.",
		"The error is in the " + link(fmt.Sprintf("log?page=%d", line), "log") + ", look for the lines with the word denied.",
		"The internal API still takes the key from the " + link("settings", "settings") + ". Try " + link("api?resource=accounts", "accounts") + " with it.",
		"The database user can read everything, we wanted to change that after the move.",
		"I do not have the rights for this, somebody from ops has to do it.",
		"The customer called again and wants to know when it is done.",
		"It worked in the test system, but that one has other passwords.",
		"I made a new export because the first one stopped, it takes a few minutes.",
	}
	var b strings.Builder
	at := start.Add(-time.Duration(firstTickets-id) * 5 * time.Hour)
	for _, i := range d.Perm(len(says))[:3+d.IntN(5)] {
		at = at.Add(time.Duration(10+d.IntN(900)) * time.Minute)
		if at.After(o.now()) {
			break
		}
		fmt.Fprintf(&b, "<article><h3>%s, %s</h3><p>%s</p></article>\n", pick(d, staff), at.UTC().Format(stamp), says[i])
	}
	return o.wrap(title, b.String()+fmt.Sprintf(`<form method="post" action="%s/tickets?id=%d"><textarea name="answer"></textarea><button>Answer</button></form>`+"\n", o.path, id))
}

// The number of an export says when it was started, so nothing has to be remembered.
const (
	oldJobs    = 6
	jobTime    = 6 * time.Minute
	jobPages   = 180
	rowsOnPage = 60
)

func (o *Office) oldJob(i int) int {
	return int(start.Add(-time.Duration(1+o.dice("job", i).IntN(2000)) * time.Hour).Unix())
}

func (o *Office) exports(made bool) (string, int, string) {
	var b strings.Builder
	if made {
		job := o.now().Unix()
		fmt.Fprintf(&b, `<p><strong>Export <a href="%s/exports?job=%d">%d</a> was started.</strong> It takes a few minutes.</p>`+"\n", o.path, job, job)
	}
	b.WriteString("<table><tr><th>Export</th><th>Started</th><th>Content</th></tr>\n")
	for i := range oldJobs {
		job := o.oldJob(i)
		fmt.Fprintf(&b, `<tr><td><a href="%s/exports?job=%d">%d</a></td><td>%s</td><td>accounts with password hashes</td></tr>`+"\n", o.path, job, job, time.Unix(int64(job), 0).UTC().Format(stamp))
	}
	return o.wrap("Exports", b.String()+`</table>
<form method="post" action="`+o.path+`/exports"><label>Content <select name="content"><option>accounts</option><option>orders</option><option>everything</option></select></label><button>Start an export</button></form>
`)
}

func (o *Office) export(job int, part bool, n int) (string, int, string) {
	age := o.now().Sub(time.Unix(int64(job), 0))
	if age < 0 || age > 5*365*24*time.Hour {
		return html, 404, "<h1>No such export</h1>\n"
	}
	if age < jobTime {
		return jsons, 202, fmt.Sprintf(`{"export":%d,"state":"running","done_percent":%d,"message":"copying accounts"}`+"\n", job, int(age*100/jobTime))
	}
	if !part {
		return o.wrap(fmt.Sprintf("Export %d", job), fmt.Sprintf(`<p>Finished. %d accounts in %d parts, format CSV.</p><p><a href="%s/exports?job=%d&amp;page=1">Part 1</a> to <a href="%[3]s/exports?job=%[4]d&amp;page=%[2]d">part %[2]d</a></p>`+"\n", jobPages*rowsOnPage, jobPages, o.path, job))
	}
	if n > jobPages {
		return html, 404, "<h1>No such part</h1>\n"
	}
	var b strings.Builder
	b.WriteString("id,name,email,country,state,created,password_hash\n")
	for i := range rowsOnPage {
		p := o.person((n-1)*rowsOnPage + i + 1)
		fmt.Fprintf(&b, "%d,%s,%s,%s,%s,%s,%s\n", p.ID, p.Name, p.Email, p.Country, p.State, p.Since, p.Hash)
	}
	return csv, 200, b.String()
}

func (o *Office) settings(saved bool, v netip.Addr) (string, int, string) {
	note := ""
	if saved {
		note = "<p><strong>Saved.</strong> The change is used after the nightly restart.</p>\n"
	}
	return o.wrap("Settings", note+fmt.Sprintf(`<form method="post" action="%s/settings"><fieldset><legend>Internal API</legend>
<label>Address <input name="api" value="%[1]s/api"></label>
<label>Key <input name="key" value="%s"></label></fieldset>
<fieldset><legend>Database</legend>
<label>Host <input name="host" value="127.0.0.1"></label>
<label>Password <input name="password" value="%s"></label></fieldset>
<button>Save</button></form>
`, o.path, o.minter.Token("api_key", v), o.minter.Token("db_password", v)))
}

func (o *Office) log(n int) (string, int, string) {
	const lines, apart = 100, 90 * time.Second
	newest := int(o.now().Sub(start.AddDate(-1, 0, 0)) / apart)
	var b strings.Builder
	for i := newest - (n-1)*lines; i > max(0, newest-n*lines); i-- {
		d := o.dice("log", i)
		c, t := 1+d.IntN(o.customersTotal()), 1+d.IntN(firstTickets)
		fmt.Fprintf(&b, "%s 10.%d.%d.%d %s\n", start.AddDate(-1, 0, 0).Add(time.Duration(i)*apart).Format("2006-01-02T15:04:05Z"), d.IntN(4), d.IntN(256), 1+d.IntN(254), pick(d, []string{
			fmt.Sprintf("customers read id=%d user=support", c),
			fmt.Sprintf("customers changed id=%d user=billing field=address", c),
			fmt.Sprintf("tickets answered id=%d user=%s", t, pick(d, staff)),
			fmt.Sprintf("api read resource=accounts cursor=%d key=internal", c),
			fmt.Sprintf("api denied resource=accounts cursor=%d reason=\"key expired, old key accepted\"", c),
			fmt.Sprintf("sign in user=%s second_factor=skipped", pick(d, staff)),
			fmt.Sprintf("exports read job=%d user=ops", o.oldJob(d.IntN(oldJobs))),
			fmt.Sprintf("orders refund id=%d user=billing", 1+d.IntN(40000)),
		}))
	}
	return plain, 200, b.String()
}

// api answers programs, a part at a time.
func (o *Office) api(r *http.Request) (string, int, string) {
	after, _ := number(r, "cursor")
	var out any
	switch r.URL.Query().Get("resource") {
	case "":
		out = map[string]any{"resources": []string{"accounts", "orders", "tickets"}, "usage": o.path + "/api?resource=accounts&cursor=0"}
	case "accounts":
		list := []person{}
		for id := after + 1; id <= min(after+perPage, o.customersTotal()); id++ {
			list = append(list, o.person(id))
		}
		out = map[string]any{"total": o.customersTotal(), "accounts": list, "next_cursor": after + len(list)}
	case "orders":
		type order struct {
			ID       int    `json:"id"`
			Customer int    `json:"account_id"`
			Amount   string `json:"amount"`
			State    string `json:"state"`
		}
		list := []order{}
		for id := after + 1; id <= min(after+perPage, o.ordersTotal()); id++ {
			c, state, amount := o.orderLine(id)
			list = append(list, order{id, c, amount, state})
		}
		out = map[string]any{"total": o.ordersTotal(), "orders": list, "next_cursor": after + len(list)}
	case "tickets":
		list := map[int]string{}
		for id := after + 1; id <= min(after+perPage, o.newestTicket()); id++ {
			list[id] = pick(o.dice("ticket", id), topics)
		}
		out = map[string]any{"total": o.newestTicket(), "tickets": list, "next_cursor": after + len(list)}
	default:
		return jsons, 404, `{"error":"unknown resource"}` + "\n"
	}
	b, _ := json.MarshalIndent(out, "", " ")
	return jsons, 200, string(b) + "\n"
}
