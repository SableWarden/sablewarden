// Package canary makes fake credentials that remember which address received them.
//
// A token is the visitor's address encrypted as one AES block. An address leaves at least
// 64 of the 128 bits fixed, so a guess practically never decrypts to one. Nothing is
// stored per visitor: tokens survive restarts and cannot fill the memory.
//
// Everyone can read this file, so the look of the tokens (digits, length, prefix) is
// chosen by the secret of the installation. See shape.go.
package canary

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
)

const (
	oldMac = 8
	oldLen = (aes.BlockSize + oldMac) * 2
)

// Kinds are the credentials handed out in decoys.
var Kinds = []string{"admin_password", "api_key", "db_password"}

type kindKeys struct {
	name  string
	block cipher.Block
	mac   []byte
	shape
}

// Minter creates and recognises tokens.
type Minter struct{ kinds []kindKeys }

// Hit is a recognised token.
type Hit struct {
	Kind   string
	Origin netip.Addr
}

// New builds a Minter from a secret of at least 32 bytes.
func New(secret []byte) (*Minter, error) {
	if len(secret) < 32 {
		return nil, errors.New("canary secret must have at least 32 bytes")
	}
	m := &Minter{}
	for _, k := range Kinds {
		b, err := aes.NewCipher(derive(secret, "enc:"+k))
		if err != nil {
			return nil, err
		}
		now := kindKeys{k, b, derive(secret, "mac:"+k), m.newShape(secret, k)}
		m.kinds = append(m.kinds, now)
		if now.was != "" { // only recognised, never handed out again
			now.set, now.digits = now.was, 32
			m.kinds = append(m.kinds, now)
		}
	}
	return m, nil
}

func derive(key []byte, label string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(label))
	return h.Sum(nil)
}

// LoadSecret reads the secret from dir, creating it on first use.
func LoadSecret(dir string) ([]byte, error) {
	file := filepath.Join(dir, "canary.key")
	b, err := os.ReadFile(file)
	if err == nil {
		if len(b) < 32 {
			return nil, fmt.Errorf("%s is damaged: expected at least 32 bytes", file)
		}
		return b, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	b = make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, os.WriteFile(file, b, 0o600)
}

// Token returns the credential of one kind for one address. It is stable per address.
func (m *Minter) Token(kind string, addr netip.Addr) string {
	for _, k := range m.kinds {
		if k.name == kind {
			return k.prefix + k.body(addr)
		}
	}
	panic("canary: unknown kind " + kind)
}

// Filler returns n bytes that look random but stay the same for one label and address.
// Decoys use them so that no two files are equal. They are not credentials.
func (m *Minter) Filler(label string, addr netip.Addr, n int) []byte {
	return derive(m.kinds[0].mac, "filler:"+label+":"+addr.String())[:min(n, sha256.Size)]
}

// Pick chooses one of the options for this installation. The choice never changes.
func (m *Minter) Pick(label string, options ...string) string {
	n := binary.BigEndian.Uint32(derive(m.kinds[0].mac, "pick:"+label))
	return options[n%uint32(len(options))]
}

// Find returns the first valid token in data. Only runs of letters and digits with the
// exact length of a token are checked, so hostile input cannot make this expensive.
func (m *Minter) Find(data string) (Hit, bool) {
	for i := 0; i < len(data); {
		if data[i] == '%' && i+2 < len(data) && isHex(data[i+1]) && isHex(data[i+2]) {
			i += 3 // an encoded sign such as %22 is not part of the token after it
			continue
		}
		if data[i] == '\\' { // neither is the letter of \n, or the number of \u0022
			i += 2
			if i+3 < len(data) && data[i-1] == 'u' && isHex(data[i]) && isHex(data[i+1]) && isHex(data[i+2]) && isHex(data[i+3]) {
				i += 4
			}
			continue
		}
		if !isAlnum(data[i]) {
			i++
			continue
		}
		start := i
		for i < len(data) && isAlnum(data[i]) {
			i++
		}
		if h, ok := m.verify(data[start:i]); ok {
			return h, true
		}
	}
	return Hit{}, false
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func (m *Minter) verify(s string) (Hit, bool) {
	for _, k := range m.kinds {
		if len(s) != k.length {
			continue
		}
		raw, ok := k.decode(s[:k.digits])
		if !ok {
			continue
		}
		var ip [aes.BlockSize]byte
		k.block.Decrypt(ip[:], raw[:])
		addr := netip.AddrFrom16(ip).Unmap()
		// Only a block that we encrypted gives an address with 64 fixed bits.
		if addr == visitor(addr) && hmac.Equal([]byte(k.body(addr)), []byte(s)) {
			return Hit{k.name, addr}, true
		}
	}
	if len(s) == oldLen {
		return m.verifyOld(s)
	}
	return Hit{}, false
}

// verifyOld recognises the credentials of versions up to 0.8, which attackers may still
// hold: one block and a check sum, always 48 hex digits.
func (m *Minter) verifyOld(s string) (Hit, bool) {
	raw, err := hex.DecodeString(s)
	if err != nil {
		return Hit{}, false
	}
	for _, k := range m.kinds {
		if hmac.Equal(derive(k.mac, string(raw[:aes.BlockSize]))[:oldMac], raw[aes.BlockSize:]) {
			var ip [aes.BlockSize]byte
			k.block.Decrypt(ip[:], raw[:aes.BlockSize])
			return Hit{k.name, netip.AddrFrom16(ip).Unmap()}, true
		}
	}
	return Hit{}, false
}
