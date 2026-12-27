// Package export turns findings into formats that other security tools read.
package export

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SableWarden/sablewarden/internal/attck"
	"github.com/SableWarden/sablewarden/internal/detect"
)

// Formats that Write knows.
var Formats = []string{"stix", "ecs", "csv"}

// fresh is how long an address stays worth watching. Attackers change addresses, and the
// next owner of this one is innocent.
const fresh = 7 * 24 * time.Hour

// attacker is an address with strong evidence against it.
type attacker struct {
	addr        netip.Addr
	first, last time.Time
	score       int
	tool        string
	signals     []string
}

// attackers keeps only addresses that are safe to share: those that used a planted
// credential, those that received it, and named attack tools that also opened a decoy. An
// address whose credential could come from a forged link may belong to a victim.
func attackers(events []detect.Event) []attacker {
	all := map[string]*attacker{}
	proven := map[string]bool{}
	doubtful := map[string]bool{}
	for _, e := range events {
		a := all[e.Client]
		if a == nil {
			ip, err := netip.ParseAddr(e.Client)
			if err != nil {
				continue
			}
			a = &attacker{addr: ip, first: e.Time, last: e.Time}
			all[e.Client] = a
		}
		if e.Time.Before(a.first) {
			a.first = e.Time
		}
		if e.Time.After(a.last) {
			a.last = e.Time
		}
		a.score = max(a.score, e.Score)
		if e.Tool != "" {
			a.tool = e.Tool
		}
		if !slices.Contains(a.signals, e.Signal) {
			a.signals = append(a.signals, e.Signal)
		}
		switch {
		case e.Signal == detect.SigCanary:
			proven[e.Client] = true
			if e.LinkedTo != "" {
				proven[e.LinkedTo] = true
			}
		case e.Signal == detect.SigCanaryWeak:
			doubtful[e.Client] = true
		}
	}
	var out []attacker
	for k, a := range all {
		named := slices.Contains(a.signals, detect.SigAgentUA) && a.score >= 80 && !doubtful[k]
		if (proven[k] || named) && a.addr.IsGlobalUnicast() && !a.addr.IsPrivate() {
			slices.Sort(a.signals)
			out = append(out, *a)
		}
	}
	slices.SortFunc(out, func(x, y attacker) int { return x.addr.Compare(y.addr) })
	return out
}

// Write sends events to w in one of the Formats. secret makes the identifiers belong to
// this installation, so a second export updates the first one. version is our own.
func Write(w io.Writer, format string, events []detect.Event, secret []byte, version string) error {
	switch format {
	case "stix":
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(stix(attackers(events), secret))
	case "ecs":
		e := json.NewEncoder(w)
		for _, ev := range events {
			if err := e.Encode(ECS(ev, version)); err != nil {
				return err
			}
		}
		return nil
	case "csv":
		c := csv.NewWriter(w)
		c.Write([]string{"address", "first_seen", "last_seen", "score", "tool", "signals", "attack_techniques"})
		for _, a := range attackers(events) {
			var ids []string
			for _, t := range attck.All(a.signals) {
				ids = append(ids, t.ID)
			}
			c.Write([]string{a.where(), stamp(a.first), stamp(a.last), strconv.Itoa(a.score), a.tool, strings.Join(a.signals, " "), strings.Join(ids, " ")})
		}
		c.Flush()
		return c.Error()
	}
	return fmt.Errorf("unknown format %q, use one of: %s", format, strings.Join(Formats, ", "))
}

// where is the address, or for IPv6 the network that one customer gets.
func (a attacker) where() string {
	if a.addr.Is6() {
		return netip.PrefixFrom(a.addr, 64).Masked().String()
	}
	return a.addr.String()
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

type object map[string]any

// tlpAmber is the marking that the STIX 2.1 standard defines for TLP:AMBER. Addresses are
// personal data, so the owner decides who sees them.
const tlpAmber = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"

func stix(list []attacker, secret []byte) object {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("export"))
	space := hex.EncodeToString(mac.Sum(nil))
	id := func(kind, name string) string { return kind + "--" + uuid(space+"/"+kind+"/"+name) }

	from := time.Unix(0, 0)
	for i, a := range list {
		if i == 0 || a.first.Before(from) {
			from = a.first
		}
	}
	me := id("identity", "self")
	objects := []object{
		{"type": "identity", "spec_version": "2.1", "id": me, "created": stamp(from), "modified": stamp(from), "name": "A site protected by SableWarden", "identity_class": "system"},
		{"type": "marking-definition", "spec_version": "2.1", "id": tlpAmber, "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "name": "TLP:AMBER", "definition": object{"tlp": "amber"}},
	}
	techniques := map[string]bool{}
	for _, a := range list {
		pattern := "[ipv4-addr:value = '" + a.where() + "']"
		if a.addr.Is6() {
			pattern = "[ipv6-addr:value ISSUBSET '" + a.where() + "']"
		}
		about := "Seen by SableWarden: " + strings.ReplaceAll(strings.Join(a.signals, ", "), "_", " ") + "."
		if a.tool != "" {
			about += " It named the attack tool " + a.tool + "."
		}
		ind := id("indicator", a.where()+stamp(a.first))
		objects = append(objects, object{
			"type": "indicator", "spec_version": "2.1", "id": ind, "created_by_ref": me, "created": stamp(a.first), "modified": stamp(a.last),
			"name": "Attack on a website from " + a.where(), "description": about, "indicator_types": []string{"malicious-activity"},
			"pattern": pattern, "pattern_type": "stix", "valid_from": stamp(a.first), "valid_until": stamp(a.last.Add(fresh)),
			"confidence": a.score, "object_marking_refs": []string{tlpAmber},
		})
		for _, t := range attck.All(a.signals) {
			if !techniques[t.ID] {
				techniques[t.ID] = true
				objects = append(objects, object{
					"type": "attack-pattern", "spec_version": "2.1", "id": t.STIX, "created": t.Created, "modified": t.Modified, "name": t.Name,
					"external_references": []object{{"source_name": "mitre-attack", "external_id": t.ID, "url": t.URL()}},
				})
			}
			objects = append(objects, object{
				"type": "relationship", "spec_version": "2.1", "id": id("relationship", ind+t.ID), "created_by_ref": me, "created": stamp(a.first), "modified": stamp(a.last),
				"relationship_type": "indicates", "source_ref": ind, "target_ref": t.STIX, "object_marking_refs": []string{tlpAmber},
			})
		}
	}
	return object{"type": "bundle", "id": id("bundle", fmt.Sprint(len(list), from)), "objects": objects}
}

// uuid makes a version 5 identifier from a name.
func uuid(name string) string {
	h := sha1.Sum([]byte(name))
	b := h[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// ECS describes one finding with the field names of the Elastic Common Schema.
func ECS(e detect.Event, version string) any {
	var ids, names, tactics, tacticIDs []string
	for _, t := range attck.For(e.Signal) {
		ids, names = append(ids, t.ID), append(names, t.Name)
		if !slices.Contains(tacticIDs, t.TacticID) {
			tactics, tacticIDs = append(tactics, t.Tactic), append(tacticIDs, t.TacticID)
		}
	}
	out := object{
		"@timestamp": stamp(e.Time),
		"ecs":        object{"version": "8.11.0"},
		"message":    e.Detail,
		"event": object{
			"kind": "alert", "category": []string{"intrusion_detection", "web"}, "type": []string{"info"}, "module": "sablewarden", "dataset": "sablewarden.finding",
			"action": e.Signal, "risk_score": e.Score, "severity": map[string]int{"low": 21, "medium": 47, "high": 73}[e.Level],
		},
		"rule":     object{"name": e.Signal},
		"source":   object{"ip": e.Client},
		"related":  object{"ip": related(e)},
		"observer": object{"vendor": "SableWarden", "product": "SableWarden", "type": "proxy", "version": version},
		"sablewarden": object{
			"level": e.Level, "signals": e.Signals, "linked_to": e.LinkedTo, "response": e.Action, "tool": e.Tool,
		},
	}
	if e.Path != "" {
		out["url"] = object{"path": e.Path}
	}
	if e.Method != "" {
		out["http"] = object{"request": object{"method": e.Method}}
	}
	if e.UserAgent != "" {
		out["user_agent"] = object{"original": e.UserAgent}
	}
	if len(ids) > 0 {
		out["threat"] = object{"framework": "MITRE ATT&CK", "technique": object{"id": ids, "name": names}, "tactic": object{"id": tacticIDs, "name": tactics}}
	}
	return out
}

func related(e detect.Event) []string {
	if e.LinkedTo != "" {
		return []string{e.Client, e.LinkedTo}
	}
	return []string{e.Client}
}
