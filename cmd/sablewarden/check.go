package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/SableWarden/sablewarden/internal/alert"
	"github.com/SableWarden/sablewarden/internal/detect"
	"github.com/SableWarden/sablewarden/internal/logs"
)

const maxShown = 15

// check reads the access logs of a web server and says what happened.
func check(args []string, stdin io.Reader, w io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	block := fs.String("block", "", "print only the addresses to block: nginx, cloudflare or list")
	known := fs.String("list", "", "a file with addresses to look for, such as a published list of attackers")
	fs.Parse(args)
	switch *block {
	case "", "nginx", "cloudflare", "list":
	default:
		return errors.New("-block must be nginx, cloudflare or list")
	}
	if fs.NArg() == 0 {
		return errors.New("name the access logs, for example: sablewarden check /var/log/nginx/access.log*")
	}
	var in []io.Reader
	for _, name := range fs.Args() {
		if name == "-" {
			in = append(in, stdin)
			continue
		}
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		in = append(in, f)
	}
	var list *logs.List
	if *known != "" {
		f, err := os.Open(*known)
		if err != nil {
			return err
		}
		defer f.Close()
		if list, err = logs.ReadList(f); err != nil {
			return fmt.Errorf("%s: %w", *known, err)
		}
	}
	r, err := logs.Check(list, in...)
	if err != nil {
		return err
	}
	if r.Lines == r.Unknown {
		return errors.New("no line could be read. SableWarden reads the \"combined\" format of nginx and Apache, and the JSON of Caddy")
	}
	if *block != "" {
		if r.Proxied || r.Local {
			return errors.New("the logs hold the address of a proxy instead of the visitors, so a block would hit everybody. Run it without -block to read more")
		}
		blockList(w, *block, r.Block())
		return nil
	}
	return tell(w, r, list)
}

func blockList(w io.Writer, kind string, list []netip.Prefix) {
	var names []string
	for _, p := range list {
		s := p.String()
		if p.Addr().Is4() {
			s = p.Addr().String()
		}
		names = append(names, s)
	}
	switch {
	case len(names) == 0:
	case kind == "nginx":
		fmt.Fprintf(w, "deny %s;\n", strings.Join(names, ";\ndeny "))
	case kind == "cloudflare":
		fmt.Fprintf(w, "(ip.src in {%s})\n", strings.Join(names, " "))
	default:
		fmt.Fprintln(w, strings.Join(names, "\n"))
	}
}

func tell(w io.Writer, r *logs.Result, list *logs.List) error {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	const stamp = "2006-01-02 15:04"
	p("%d requests from %s to %s UTC.", r.Lines-r.Unknown, r.First.UTC().Format(stamp), r.Last.UTC().Format(stamp))
	if r.Unknown > 0 {
		p("%d lines have a format that SableWarden does not know and were left out.", r.Unknown)
	}
	if r.Proxied {
		p("\nIMPORTANT: most addresses belong to Cloudflare, not to your visitors, so visitors are mixed up below. Let your server write the real address first: https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/")
	} else if r.Local {
		p("\nIMPORTANT: most addresses are private. A proxy stands in front of this server, so use its log instead.")
	}

	p("\nWHAT THEY MAY HAVE")
	switch {
	case len(r.Opened) > 0:
		p("The site answered these secret addresses with content. Open each one yourself. If it shows real data,")
		p("take it offline and replace every password and key in it today.")
		for i, o := range r.Opened {
			if i == maxShown {
				p("  and %d more", len(r.Opened)-i)
				break
			}
			p("  %s  %s, %d bytes, first by %s, %d times", o.At.UTC().Format(stamp), detect.Clean(o.Path, 120), o.Size, o.Client, o.Times)
		}
		p("If SableWarden was already running then, its decoys are in this list too. Their secrets are false. The panel shows which addresses are decoys.")
	default:
		p("No secret file in these logs was answered with content of its own.")
	}
	if r.Same > 0 {
		p("%d secret addresses got the same answer as other pages. That is usually an app which shows its start page for everything.", r.Same)
	}
	for i, s := range r.SignIns {
		if i == maxShown {
			p("  and %d more sign ins like that", len(r.SignIns)-i)
			break
		}
		p("CHECK THIS SIGN IN: %s tried %d times at %s and mostly got status %d, but %d at %s. It can be a password that was right.",
			s.Client, s.Tries, detect.Clean(s.Path, 80), s.Usual, s.Status, s.At.UTC().Format(stamp))
	}

	p("\nWHO")
	if len(r.Visitors) == 0 {
		p("No visitor looks like an attacker.")
	}
	for i, v := range r.Visitors {
		if i == maxShown {
			p("  and %d more", len(r.Visitors)-i)
			break
		}
		var why []string
		for _, s := range v.Signals {
			why = append(why, alert.SignalName(s, "en"))
		}
		if v.Secrets > 0 {
			why = append(why, fmt.Sprintf("asked for %d secret files", v.Secrets))
		}
		p("  %s  %d requests, %s to %s", v.Client, v.Requests, v.First.UTC().Format(stamp), v.Last.UTC().Format(stamp))
		p("      %s", strings.Join(why, ", "))
		if v.Tool != "" {
			p("      tool: %s (the name can be faked)", v.Tool)
		}
		if v.Robot != "" {
			p("      says that it is %s, so it is not on the block list. Anyone can say that", detect.Clean(v.Robot, 40))
		}
	}

	if list != nil {
		onList(p, r, list)
	}

	p("\nWHAT TO DO NOW")
	n := 1
	step := func(s string, a ...any) { p("%d. "+s, append([]any{n}, a...)...); n++ }
	if len(r.Opened) > 0 || len(r.SignIns) > 0 {
		step("Check what is listed under WHAT THEY MAY HAVE. That is more urgent than any block.")
	}
	if len(r.Block()) > 0 && !r.Proxied && !r.Local {
		step("Block these addresses for a day. Make sure that yours is not among them: sablewarden check -block nginx LOGS")
		p("   (or -block cloudflare for a rule there). Attackers change addresses, so this only wins time.")
	}
	step("If you think that somebody got in: https://github.com/SableWarden/sablewarden/blob/main/docs/incident.md")
	step("Be warned about the next one: https://github.com/SableWarden/sablewarden/blob/main/docs/beside.md")
	p("\nA log does not show what was sent in forms and headers. So this can prove that you were attacked, but never that you are safe.")
	return nil
}

// onList says who is on the list that the owner gave. It is only a hint, so it never
// changes who gets blocked.
func onList(p func(string, ...any), r *logs.Result, list *logs.List) {
	p("\nON YOUR LIST")
	if len(r.Found) == 0 {
		p("Nobody from your list of %d is in these logs. Attackers change addresses, so this proves little.", list.Len())
		return
	}
	p("Visitors that are on your list: %d, of %d entries. This is a hint and no proof: addresses change hands, and many people can share one.", len(r.Found), list.Len())
	const day = "2006-01-02 15:04"
	for i, f := range r.Found {
		if i == maxShown {
			p("  and %d more", len(r.Found)-i)
			break
		}
		p("  %s  %d requests, %s to %s", f.Client, f.Requests, f.First.UTC().Format(day), f.Last.UTC().Format(day))
		if f.Note != "" {
			p("      the list says: %s", detect.Clean(f.Note, 160))
		}
		if f.Confidence != "" {
			p("      how sure the list is: %s", detect.Clean(f.Confidence, 20))
		}
		if !f.Until.IsZero() && f.First.After(f.Until.AddDate(0, 0, 1)) {
			p("      but this entry was meant to be checked again by %s, before the visit", f.Until.Format("2006-01-02"))
		}
		if f.Attacked {
			p("      it also attacked, see WHO. Look at this one first")
		} else {
			p("      nothing else in the logs speaks against it")
		}
	}
}
