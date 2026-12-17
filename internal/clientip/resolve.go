// Package clientip resolves client addresses using site-specific proxy trust.
package clientip

import (
	"net/http"
	"net/netip"
	"strings"
)

// ParseAddress accepts an IP literal or a socket address.
func ParseAddress(value string) (netip.Addr, error) {
	value = strings.TrimSpace(value)
	if endpoint, err := netip.ParseAddrPort(value); err == nil {
		return endpoint.Addr().WithZone("").Unmap(), nil
	}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = value[1 : len(value)-1]
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, err
	}
	return address.WithZone("").Unmap(), nil
}

// Resolve walks X-Forwarded-For from the connected peer toward the client.
// Stop at the first untrusted hop. A broken chain falls back to the peer.
func Resolve(request *http.Request, trusted []netip.Prefix) netip.Addr {
	direct, err := ParseAddress(request.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	if !containsPrefix(trusted, direct) {
		return direct
	}
	// Walk repeated header lines in reverse wire order without allocating
	// a combined string or splitting untrusted prefixes we will never use.
	lines := request.Header.Values("X-Forwarded-For")
	current := direct
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		for {
			comma := strings.LastIndexByte(line, ',')
			candidate, err := ParseAddress(line[comma+1:])
			if err != nil {
				return direct
			}
			if !containsPrefix(trusted, candidate) {
				return candidate
			}
			current = candidate
			if comma < 0 {
				break
			}
			line = line[:comma]
		}
	}
	return current
}

func containsPrefix(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
