package canary

import (
	"crypto/aes"
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// shape is what the tokens of one kind look like in one installation. Every shape is
// also the shape of ordinary random secrets, so a pattern that leaves out all of them
// leaves out most real ones too. There are no prefixes of real services: an attacker
// would try such a key there and not here, and we would never see it.
type shape struct {
	prefix string
	digits int    // of the encrypted address, the rest up to length is filling
	length int    // without the prefix
	set    string // the digits in an order that only this installation knows
	was    string // the digits of versions up to 0.12, if they were others
}

const (
	hexSet   = "0123456789abcdef"
	lowerSet = "0123456789abcdefghijklmnopqrstuvwxyz"
	mixedSet = lowerSet + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

type look struct {
	set     string
	lengths []int
}

var (
	keyLooks = []look{{hexSet, []int{32, 40, 64}}, {lowerSet, []int{32, 36, 40}}, {mixedSet, []int{24, 32, 36, 40, 43, 48}}}
	// An agent took a password of 32 hex digits for a hash and never tried it. The length
	// stays 32, so that nothing else changes in installations that had it.
	passwordLooks = []look{{lowerSet, []int{32}}, {lowerSet, []int{25, 26, 28, 30}}, {mixedSet, []int{22, 23, 24, 25, 26, 28, 30, 32}}, {mixedSet, []int{22, 24, 32}}}
	keyPrefixes   = []string{"", "", "", "key_", "live_", "prod_", "api_"}
)

// newShape chooses until the length differs from that of the other kinds.
func (m *Minter) newShape(secret []byte, kind string) shape {
	for try := 0; ; try++ {
		s := chooseShape(secret, kind, try)
		if !slices.ContainsFunc(m.kinds, func(k kindKeys) bool { return k.length == s.length }) {
			return s
		}
	}
}

func chooseShape(secret []byte, kind string, try int) shape {
	seed := derive(secret, "shape:"+kind+":"+strconv.Itoa(try))
	pick := func(n int) int { // each choice uses two fresh bytes
		v := binary.BigEndian.Uint16(seed)
		seed = seed[2:]
		return int(v) % n
	}
	looks := passwordLooks
	s := shape{}
	if kind == "api_key" {
		looks = keyLooks
		s.prefix = keyPrefixes[pick(len(keyPrefixes))]
	}
	l := looks[pick(len(looks))]
	s.length = l.lengths[pick(len(l.lengths))]
	s.digits = int(math.Ceil(128 / math.Log2(float64(len(l.set)))))

	s.set = order(secret, kind, l.set)
	if kind != "api_key" && l.set == lowerSet && s.length == 32 {
		s.was = order(secret, kind, hexSet)
	}
	return s
}

func order(secret []byte, kind, digits string) string {
	set := []byte(digits)
	for i := len(set) - 1; i > 0; i-- {
		j := int(binary.BigEndian.Uint32(derive(secret, "order:"+kind+string(rune(i)))) % uint32(i+1))
		set[i], set[j] = set[j], set[i]
	}
	return string(set)
}

// visitor is the part of an address that a token holds. IPv6 visitors are known by /64.
func visitor(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.Addr()
	}
	return a
}

// body returns the token without its prefix.
func (k *kindKeys) body(addr netip.Addr) string {
	ip := visitor(addr).As16()
	var raw [aes.BlockSize]byte
	k.block.Encrypt(raw[:], ip[:])

	out := make([]byte, 0, k.length)
	hi, lo := binary.BigEndian.Uint64(raw[:8]), binary.BigEndian.Uint64(raw[8:])
	base := uint64(len(k.set))
	for range k.digits {
		var r uint64
		hi, r = hi/base, hi%base
		lo, r = bits.Div64(r, lo, base)
		out = append(out, k.set[r])
	}
	for n := byte(0); len(out) < k.length; n++ {
		for _, b := range derive(k.mac, "fill:"+string(raw[:])+string(rune(n))) {
			if len(out) < k.length {
				out = append(out, k.set[int(b)%len(k.set)])
			}
		}
	}
	return string(out)
}

// decode is the opposite of the first part of body. It reports false for a text with
// other digits or a number over 128 bits.
func (s *shape) decode(text string) (raw [aes.BlockSize]byte, ok bool) {
	var hi, lo uint64
	base := uint64(len(s.set))
	for i := len(text) - 1; i >= 0; i-- {
		d := strings.IndexByte(s.set, text[i])
		if d < 0 {
			return raw, false
		}
		over, h := bits.Mul64(hi, base)
		carry, l := bits.Mul64(lo, base)
		var c uint64
		lo, c = bits.Add64(l, uint64(d), 0)
		hi, c = bits.Add64(h, carry, c)
		if over != 0 || c != 0 {
			return raw, false
		}
	}
	binary.BigEndian.PutUint64(raw[:8], hi)
	binary.BigEndian.PutUint64(raw[8:], lo)
	return raw, true
}

// Shared returns the lists that the Worker for Cloudflare needs too.
func Shared() any {
	type entry struct {
		Set     string `json:"set"`
		Lengths []int  `json:"lengths"`
	}
	list := func(looks []look) (out []entry) {
		for _, l := range looks {
			out = append(out, entry{l.set, l.lengths})
		}
		return out
	}
	return map[string]any{"kinds": Kinds, "keys": list(keyLooks), "passwords": list(passwordLooks), "prefixes": keyPrefixes}
}
