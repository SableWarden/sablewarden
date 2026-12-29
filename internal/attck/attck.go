// Package attck connects our signals to MITRE ATT&CK, the common language of security
// teams. The identifiers were checked against Enterprise ATT&CK 20.2.
package attck

import (
	"strings"

	"github.com/SableWarden/sablewarden/internal/detect"
)

// Version is the release of ATT&CK that the table was checked against.
const Version = "20.2"

// Technique is one entry of ATT&CK.
type Technique struct {
	ID, Name, Tactic, TacticID string
	STIX                       string // the identifier in the data that MITRE publishes
	Created, Modified          string
}

// URL is the page of the technique.
func (t Technique) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/"
}

var (
	wordlist   = Technique{"T1595.003", "Wordlist Scanning", "Reconnaissance", "TA0043", "attack-pattern--bed04f7d-e48a-4e76-bd0f-4c57fe31fc46", "2022-03-04T18:56:38.844Z", "2025-10-24T17:49:18.777Z"}
	vulnScan   = Technique{"T1595.002", "Vulnerability Scanning", "Reconnaissance", "TA0043", "attack-pattern--5502c4e9-24ef-4d5f-8ee9-9e906c2f82c4", "2020-10-02T16:55:16.047Z", "2026-05-12T15:12:00.633Z"}
	ownSites   = Technique{"T1594", "Search Victim-Owned Websites", "Reconnaissance", "TA0043", "attack-pattern--16cdd21f-da65-4e4f-bc04-dd7d198c7b26", "2020-10-02T16:51:50.306Z", "2025-10-24T17:48:26.799Z"}
	aiTool     = Technique{"T1588.007", "Artificial Intelligence", "Resource Development", "TA0042", "attack-pattern--0cc222f5-c3ff-48e6-9f52-3314baf9d37e", "2024-03-11T13:37:31.836Z", "2026-09-16T19:44:37.015Z"}
	exploit    = Technique{"T1190", "Exploit Public-Facing Application", "Initial Access", "TA0001", "attack-pattern--3f886f2a-874f-4333-b794-aa6075009b1c", "2018-04-18T17:59:24.739Z", "2026-05-12T15:12:00.628Z"}
	accounts   = Technique{"T1078", "Valid Accounts", "Initial Access", "TA0001", "attack-pattern--b17a1a56-e99c-403c-8948-561df0cffe81", "2017-05-31T21:31:00.645Z", "2026-05-12T15:12:00.707Z"}
	files      = Technique{"T1552.001", "Credentials In Files", "Credential Access", "TA0006", "attack-pattern--837f9164-50af-4ac0-8219-379d8a74cefc", "2020-02-04T12:52:13.006Z", "2026-09-11T19:22:30.399Z"}
	bruteForce = Technique{"T1110", "Brute Force", "Credential Access", "TA0006", "attack-pattern--a93494bb-4b80-4ea1-8695-3236a49916fd", "2017-05-31T21:31:22.767Z", "2026-11-03T21:47:10.515Z"}
	masquerade = Technique{"T1036", "Masquerading", "Stealth", "TA0005", "attack-pattern--42e8de7b-37b2-4258-905a-6897815e58e0", "2017-05-31T21:30:38.511Z", "2026-05-12T15:12:00.629Z"}
)

var table = map[string][]Technique{
	detect.SigDecoy:        {files},
	detect.SigCanary:       {accounts, files},
	detect.SigCanaryWeak:   nil, // the visitor may be innocent
	detect.SigAgentUA:      {aiTool},
	detect.SigScannerUA:    {vulnScan},
	detect.SigErrors:       {wordlist},
	detect.SigBreadth:      {wordlist},
	detect.SigRate:         nil, // fast is not yet an attack
	detect.SigProbe:        {vulnScan},
	detect.SigPattern:      {exploit},
	detect.SigSlow:         {wordlist},
	detect.SigLogins:       {bruteForce},
	detect.SigDisguise:     {masquerade},
	detect.SigFalseBrowser: {masquerade},
	detect.SigAPISearch:    {ownSites},
	detect.SigThinking:     {ownSites},
	detect.SigGap:          {wordlist},
	detect.SigNumbers:      nil, // an honest program does it too
	detect.SigRecords:      {exploit},
	detect.SigSeries:       {vulnScan, exploit},
	detect.SigInjection:    {exploit},
	detect.SigFlood:        nil, // it may be a broken program
	detect.SigOffice:       nil, // the planted credential before it says it already
}

// For returns the techniques of one signal.
func For(signal string) []Technique { return table[signal] }

// All returns the techniques of several signals, each one once, in the order found.
func All(signals []string) (out []Technique) {
	seen := map[string]bool{}
	for _, s := range signals {
		for _, t := range table[s] {
			if !seen[t.ID] {
				seen[t.ID] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// Known reports whether the table covers a signal, also when it maps to nothing.
func Known(signal string) bool { _, ok := table[signal]; return ok }
