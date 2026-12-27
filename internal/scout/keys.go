// Package scout checks the owner's own site for common mistakes.
//
// It sends a small fixed list of GET requests to one host. It never logs in, submits a
// form, guesses a password or tries an exploit, and it does nothing before the site has
// proved that it belongs to the owner of this installation.
package scout

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

const (
	// Header marks and signs the requests of the Scout.
	Header = "X-Sablewarden-Scout"
	// ProofPath is answered by SableWarden itself, but only for a signed request, so that
	// strangers cannot use it to find out that SableWarden is there.
	ProofPath = "/.well-known/sablewarden-scout"
	// FilePath can hold a proof for sites without SableWarden in front.
	FilePath = "/.well-known/sablewarden.txt"

	signatureLife = 5 * time.Minute
)

// Keys are derived from the secret of this installation.
type Keys struct{ secret []byte }

// NewKeys builds the keys.
func NewKeys(secret []byte) *Keys { return &Keys{secret} }

func (k *Keys) mac(parts ...string) string {
	h := hmac.New(sha256.New, k.secret)
	h.Write([]byte("scout\x00" + strings.Join(parts, "\x00")))
	return hex.EncodeToString(h.Sum(nil)[:20])
}

// Sign makes the header for one GET request. It is worthless for another path or host.
func (k *Keys) Sign(host, path string, now time.Time) string {
	t := strconv.FormatInt(now.Unix(), 10)
	return t + "." + k.mac("request", host, path, t)
}

// Valid checks a header made by Sign.
func (k *Keys) Valid(header, host, path string, now time.Time) bool {
	t, sig, _ := strings.Cut(header, ".")
	unix, err := strconv.ParseInt(t, 10, 64)
	if err != nil || now.Sub(time.Unix(unix, 0)).Abs() > signatureLife {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(k.mac("request", host, path, t)))
}

// Proof answers a signed request for ProofPath.
func (k *Keys) Proof(host, header string) string { return k.mac("proof", host, header) }

// FileToken is what the file at FilePath must contain.
func (k *Keys) FileToken(host string) string {
	return "sablewarden-site-verification=" + k.mac("file", host)
}
