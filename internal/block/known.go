package block

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Search engines publish the names of their crawlers for this check. Rented servers, such
// as those under googleusercontent.com, are left out on purpose.
var engines = []string{".googlebot.com", ".google.com", ".search.msn.com", ".applebot.apple.com", ".yandex.ru", ".yandex.net", ".yandex.com", ".baidu.com", ".baidu.jp"}

// SearchEngine asks DNS for the name of an address and whether that name leads back to
// it. Anybody can give their own address any name, but only its owner can do the second.
func SearchEngine(a netip.Addr) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return searchEngine(ctx, a, net.DefaultResolver)
}

type resolver interface {
	LookupAddr(context.Context, string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func searchEngine(ctx context.Context, a netip.Addr, dns resolver) bool {
	names, _ := dns.LookupAddr(ctx, a.String())
	for _, name := range names[:min(len(names), 5)] {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		for _, e := range engines {
			if !strings.HasSuffix(name, e) {
				continue
			}
			back, _ := dns.LookupNetIP(ctx, "ip", name)
			for _, b := range back {
				if b.Unmap() == a.Unmap() {
					return true
				}
			}
		}
	}
	return false
}

// Shared returns the lists that the Worker for Cloudflare needs too.
func Shared() any {
	return map[string]any{"engines": engines, "never": shared}
}
