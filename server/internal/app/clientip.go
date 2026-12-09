package app

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ParseCIDRs parses SHIELD_TRUSTED_PROXIES: comma-separated CIDRs, empty
// means no trusted proxy.
func ParseCIDRs(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("SHIELD_TRUSTED_PROXIES: %q is not a CIDR", s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func inPrefixes(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// clientIP is the address used for the per-IP login limit. X-Forwarded-For is
// honored only when the TCP peer is a trusted proxy; then the rightmost entry
// that is not itself a trusted proxy wins, so a client cannot forge the value
// by prepending addresses. Anything else falls back to the peer.
func (a *Auth) clientIP(r *http.Request) string { return clientIPOf(r, a.TrustedProxies) }

func clientIPOf(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !inPrefixes(peer, trusted) {
		return host
	}
	var chain []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		chain = append(chain, strings.Split(h, ",")...)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil {
			return host // garbage from the right: do not guess
		}
		if !inPrefixes(ip, trusted) {
			return ip.Unmap().String()
		}
	}
	return host
}
