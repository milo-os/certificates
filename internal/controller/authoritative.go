// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	// authoritativeServerTimeout bounds one query to one authoritative
	// server, leaving room inside dnsLookupTimeout to try a second server and
	// still fall back to the configured resolver.
	authoritativeServerTimeout = 1500 * time.Millisecond
	maxAuthoritativeServers    = 2
)

// authoritativeResolver answers CNAME lookups from the nameservers that are
// authoritative for the name's zone. A recursive resolver caches NXDOMAIN for
// the zone's negative TTL, so a lookup made just before the owner publishes
// the record would keep failing after it exists. Authoritative servers do not
// cache, so the first check after publication sees the record.
type authoritativeResolver struct {
	// fallback discovers the zone's nameservers and answers the lookup when
	// the authoritative servers cannot.
	fallback *net.Resolver
	port     string
	// allow filters nameserver addresses. The zone owner chooses its NS
	// records, so an address must not let it aim queries at internal hosts.
	allow func(netip.Addr) bool
}

// NewAuthoritativeResolver returns a resolver that queries the zone's
// authoritative nameservers directly. address, when set, is the DNS server
// used to discover those nameservers and to answer when they cannot be used;
// the system resolvers are used when it is empty.
func NewAuthoritativeResolver(address string) CNAMEResolver {
	return &authoritativeResolver{
		fallback: NewResolver(address),
		port:     "53",
		allow:    func(a netip.Addr) bool { return a.IsGlobalUnicast() && !a.IsPrivate() },
	}
}

func (r *authoritativeResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	servers := r.authoritativeServers(ctx, host)
	for _, addr := range servers {
		queryCtx, cancel := context.WithTimeout(ctx, authoritativeServerTimeout)
		cname, err := NewResolver(addr).LookupCNAME(queryCtx, host)
		cancel()
		var dnsErr *net.DNSError
		if err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			return cname, err
		}
	}
	// Every authoritative server failed or none was found; the configured
	// resolver gives the answer, and the error, the caller reports.
	return r.fallback.LookupCNAME(ctx, host)
}

// authoritativeServers returns up to maxAuthoritativeServers addresses of the
// nameservers for host's zone, or nil when they cannot be discovered. It walks
// up from host's parent, since the first ancestor that has NS records is the
// zone apex.
func (r *authoritativeResolver) authoritativeServers(ctx context.Context, host string) []string {
	name := normalizeDNSName(host)
	for {
		_, parent, ok := strings.Cut(name, ".")
		// A single label is a TLD; its servers are not where records live.
		if !ok || !strings.Contains(parent, ".") {
			return nil
		}
		name = parent
		nss, err := r.fallback.LookupNS(ctx, name+".")
		if err != nil || len(nss) == 0 {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		return r.addresses(ctx, nss)
	}
}

func (r *authoritativeResolver) addresses(ctx context.Context, nss []*net.NS) []string {
	var out []string
	for _, ns := range nss {
		ips, err := r.fallback.LookupNetIP(ctx, "ip", ns.Host)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if !r.allow(ip) {
				continue
			}
			out = append(out, net.JoinHostPort(ip.String(), r.port))
			if len(out) == maxAuthoritativeServers {
				return out
			}
			break // One address per nameserver, so a second server is a different host.
		}
	}
	return out
}
