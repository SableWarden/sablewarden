package detect

import (
	"fmt"
	"hash/maphash"
	"strings"
	"time"
)

// SigNumbers marks a program that reads records one number after another. A site that
// forgets to ask whose record it is gives all of them away, and no request looks wrong.
const SigNumbers = "guesses_record_numbers"

// SigRecords marks a program that attacked the server and also reads such records. An
// honest program may do the second, but not together with the first.
const SigRecords = "reads_records_after_attack"

const (
	numberTries  = 10 // different numbers at one kind of address in an hour
	numberMissed = 3  // of them missing or forbidden, because an honest program knows its numbers
	numberArmed  = 5  // different numbers after an attack
	numberLeak   = 3  // different numbers before a missing one gives a planted credential
	numberForms  = 8  // kinds of address that are followed for one visitor
	numberLength = 18
)

// walk follows the numbers that a visitor tried at one kind of address.
type walk struct{ tried, missed set }

// paging are words before a number that turns a page and names no record.
var paging = map[string]bool{"page": true, "pages": true, "p": true, "offset": true, "limit": true, "start": true, "from": true, "archive": true, "archives": true, "year": true, "date": true}

// form replaces the numbers of records in a path, so /orders/7 and /orders/8 are the same.
// It is empty when there are none. Versions such as v1, pages and dates do not count.
func form(path string) string {
	parts, found := strings.Split(path, "/"), false
	for i, before := 0, ""; i < len(parts); i++ {
		p := parts[i]
		if number(p) {
			if number(before) { // a date
				return ""
			}
			if !paging[strings.ToLower(before)] {
				parts[i], found = "{n}", true
			}
		}
		before = p
	}
	if !found {
		return ""
	}
	return strings.Join(parts, "/")
}

// Form is form for the tests of the Worker for Cloudflare.
func Form(path string) string { return form(path) }

// Guessing returns the kind of address at which this visitor tries one record number after
// another, or nothing. It says nothing about good or bad.
func (e *Engine) Guessing(r Request) string {
	f := form(r.Path)
	if f == "" {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.clients[Key(r.Client)]
	if c == nil || c.hour.walks[f] == nil || len(c.hour.walks[f].tried) < numberLeak {
		return ""
	}
	return f
}

func number(s string) bool {
	return s != "" && len(s) <= numberLength && strings.Trim(s, "0123456789") == ""
}

// guesses looks for numbers that a program tries without knowing them. It is a hint and
// never a reason to block: some honest programs do the same. Together with an attack it is.
func (c *client) guesses(out []Event, now time.Time, r Request, form string, missing bool) []Event {
	w := c.hour.walks[form]
	if w == nil {
		if len(c.hour.walks) >= numberForms {
			return out
		}
		w = &walk{tried: set{}, missed: set{}}
		if c.hour.walks == nil {
			c.hour.walks = map[string]*walk{}
		}
		c.hour.walks[form] = w
	}
	many := w.tried.add(r.Path, numberTries)
	if missing {
		w.missed.add(r.Path, numberMissed)
	}
	if _, armed := c.hour.armed[maphash.String(seed, r.UserAgent)]; armed && len(w.tried) >= numberArmed {
		out = c.add(out, now, SigRecords, highPoints, 0, "", fmt.Sprintf("sent an attack on the server and tried %d or more record numbers in the same hour", numberArmed))
	}
	if many && len(w.missed) >= numberMissed {
		out = c.add(out, now, SigNumbers, 10, 0, "", fmt.Sprintf("tried %d or more record numbers in an hour, %d or more of them missing or forbidden", numberTries, numberMissed))
	}
	return out
}
