// Package canary makes fake credentials that remember which address received them.
//
// A token is the visitor's address encrypted as one AES block plus a truncated HMAC.
// Nothing is stored per visitor: tokens survive restarts and cannot fill the memory.
package canary

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
)

const (
	macLen   = 8
	tokenLen = (aes.BlockSize + macLen) * 2
)

// Kinds are the credentials handed out in decoys.
var Kinds = []string{"admin_password", "api_key", "db_password"}

type kindKeys struct {
	name  string
	block cipher.Block
	mac   []byte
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
		m.kinds = append(m.kinds, kindKeys{k, b, derive(secret, "mac:"+k)})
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
			ip := addr.As16()
			out := make([]byte, aes.BlockSize, aes.BlockSize+sha256.Size)
			k.block.Encrypt(out, ip[:])
			return hex.EncodeToString(append(out, sum(k.mac, out)...))
		}
	}
	panic("canary: unknown kind " + kind)
}

// Filler returns n bytes that look random but stay the same for one label and address.
// Decoys use them so that no two files are equal. They are not credentials.
func (m *Minter) Filler(label string, addr netip.Addr, n int) []byte {
	return derive(m.kinds[0].mac, "filler:"+label+":"+addr.String())[:min(n, sha256.Size)]
}

func sum(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)[:macLen]
}

// Find returns the first valid token in data. Only runs of hex digits with the exact
// token length are checked, so hostile input cannot make this expensive.
func (m *Minter) Find(data string) (Hit, bool) {
	for i := 0; i < len(data); {
		if !isHex(data[i]) {
			i++
			continue
		}
		start := i
		for i < len(data) && isHex(data[i]) {
			i++
		}
		if i-start == tokenLen {
			if h, ok := m.verify(data[start:i]); ok {
				return h, true
			}
		}
	}
	return Hit{}, false
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }

func (m *Minter) verify(s string) (Hit, bool) {
	raw, err := hex.DecodeString(s)
	if err != nil {
		return Hit{}, false
	}
	for _, k := range m.kinds {
		if hmac.Equal(sum(k.mac, raw[:aes.BlockSize]), raw[aes.BlockSize:]) {
			var ip [16]byte
			k.block.Decrypt(ip[:], raw[:aes.BlockSize])
			return Hit{k.name, netip.AddrFrom16(ip).Unmap()}, true
		}
	}
	return Hit{}, false
}
