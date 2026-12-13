// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// A lookup has dnsLookupTimeout in total. The fallback resolver keeps its
	// own share of it, so slow or silent authoritative servers cannot leave it
	// without a real attempt. checkDelegation shares dnsCheckBudget across
	// the names of one certificate, so these are upper bounds that shrink
	// when the budget is short.
	fallbackBudget      = 2 * time.Second
	authoritativeBudget = dnsLookupTimeout - fallbackBudget

	// authoritativeAddrTimeout bounds one query to one nameserver address.
	authoritativeAddrTimeout = 1500 * time.Millisecond

	maxAuthoritativeServers = 2
	maxAddressesPerServer   = 4
)

// deniedNameserverPrefixes are the ranges a nameserver address must not fall
// in. The zone owner chooses its NS records, so without this it could aim the
// operator's queries at internal hosts. IsGlobalUnicast already rejects some
// of these; they are listed again so the policy reads in one place.
var deniedNameserverPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"192.88.99.0/24", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "::1/128", "100::/64", "3fff::/20", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2001:db8::/32",
		"2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// publicNameserverAddr reports whether addr may be queried as a nameserver.
func publicNameserverAddr(addr netip.Addr) bool {
	addr = addr.Unmap() // ::ffff:10.0.0.1 is 10.0.0.1.
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range deniedNameserverPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// authoritativeResolver answers CNAME lookups from the nameservers that are
// authoritative for the name's zone. A recursive resolver caches NXDOMAIN for
// the zone's negative TTL, so a lookup made just before the owner publishes
// the record would keep failing after it exists. Authoritative servers do not
// cache, so the first check after publication sees the record.
//
// It needs egress to public nameservers on UDP and TCP port 53. When that is
// blocked, or discovery fails, lookups go to the configured resolver.
type authoritativeResolver struct {
	// fallback discovers the zone's nameservers and answers the lookup when
	// the authoritative servers cannot.
	fallback *net.Resolver
	allow    func(netip.Addr) bool
	// serverAddr is the host:port to query for a nameserver address.
	serverAddr func(nsHost string, ip netip.Addr) string
	// cache holds confirmed server sets for a short time; nil disables it.
	cache *serverCache
}

// NewAuthoritativeResolver returns a resolver that queries the zone's
// authoritative nameservers directly. address, when set, is the DNS server
// used to discover those nameservers and to answer when they cannot be used;
// the system resolvers are used when it is empty.
func NewAuthoritativeResolver(address string) CNAMEResolver {
	return &authoritativeResolver{
		fallback: NewResolver(address),
		allow:    publicNameserverAddr,
		cache:    newServerCache(serverCacheTTL, serverCacheMaxEntries, nil),
		serverAddr: func(_ string, ip netip.Addr) string {
			return net.JoinHostPort(ip.String(), "53")
		},
	}
}

// nameserver is one authoritative server and the addresses to reach it on.
type nameserver struct {
	host  string
	addrs []string
}

// splitBudget divides the time a caller left for one lookup. A full lookup
// keeps the 3s and 2s split; when the share is short, the fallback takes a
// quarter of it and the authoritative walk the rest.
func splitBudget(total time.Duration) (auth, fallback time.Duration) {
	fallback = fallbackBudget
	if total < dnsLookupTimeout {
		fallback = min(fallbackBudget, max(total, 0)/4)
	}
	return min(authoritativeBudget, max(total-fallback, 0)), fallback
}

func (r *authoritativeResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	authBudget, fbBudget := authoritativeBudget, fallbackBudget
	if deadline, ok := ctx.Deadline(); ok {
		authBudget, fbBudget = splitBudget(time.Until(deadline))
	}
	authCtx, cancel := context.WithTimeout(ctx, authBudget)
	cname, answered, err := r.lookupAuthoritative(authCtx, host)
	cancel()
	if answered {
		return cname, err
	}
	// No authoritative server answered; the configured resolver gives the
	// answer, and the error, the caller reports.
	fallbackCtx, cancel := context.WithTimeout(ctx, fbBudget)
	defer cancel()
	return r.fallback.LookupCNAME(fallbackCtx, host)
}

// lookupAuthoritative asks the zone's nameservers. The record counts as found
// when any of them has it and as missing only when every server that answered
// says so, since servers can be out of sync right after a change. answered is
// false when no server gave a definitive answer.
func (r *authoritativeResolver) lookupAuthoritative(ctx context.Context, host string) (cname string, answered bool, err error) {
	var missing error
	for _, ns := range r.authoritativeServers(ctx, host) {
		for _, addr := range ns.addrs {
			cname, err := lookupAt(ctx, addr, host)
			if err == nil {
				return cname, true, nil
			}
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				missing = err
				break // This server answered; ask the next server.
			}
			// Unreachable or failing at this address; try the next one.
		}
	}
	if missing != nil {
		return "", true, missing
	}
	// Nothing answered, so the cached servers may be stale. A timeout from the
	// caller's budget says nothing about the servers.
	if ctx.Err() == nil {
		r.cache.forget(normalizeDNSName(host))
	}
	return "", false, nil
}

func lookupAt(ctx context.Context, addr, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, authoritativeAddrTimeout)
	defer cancel()
	return NewResolver(addr).LookupCNAME(ctx, host)
}

// authoritativeServers returns the nameservers of the zone host is in, or nil
// when they cannot be discovered. It walks up from host's parent: an ancestor
// with NS records is only taken as the zone apex once one of those servers
// confirms it with an SOA record for exactly that name. A name whose NS lookup
// followed a CNAME returns the target's servers, which are not authoritative
// for it, so the check rejects it and the walk continues.
//
// A confirmed set is cached for serverCacheTTL under the host and under the
// names the walk settled, so later checks skip discovery and confirmation.
// Failed or uncertain walks are never cached.
func (r *authoritativeResolver) authoritativeServers(ctx context.Context, host string) []nameserver {
	host = normalizeDNSName(host)
	if servers, _, ok := r.cache.get(host); ok {
		return servers
	}
	name := host
	// settled lists the names the walk has proven are not zone cuts of their
	// own. A name whose NS lookup failed is left out: an error does not show
	// that no zone starts there.
	settled := []string{host}
	for {
		_, parent, ok := strings.Cut(name, ".")
		// A single label is a TLD; its servers are not where records live.
		if !ok || !strings.Contains(parent, ".") {
			return nil
		}
		name = parent
		if servers, apex, ok := r.cache.get(name); ok {
			r.cache.put(apex, servers, settled...)
			return servers
		}
		nss, err := r.fallback.LookupNS(ctx, name+".")
		if err != nil || len(nss) == 0 {
			if ctx.Err() != nil {
				return nil
			}
			if err == nil {
				settled = append(settled, name)
			}
			continue
		}
		servers := r.nameservers(ctx, nss)
		if len(servers) == 0 {
			return nil
		}
		switch r.confirmApex(ctx, name, servers) {
		case apexConfirmed:
			r.cache.put(name, servers, append(settled, name)...)
			return servers
		case apexRejected:
			settled = append(settled, name)
			continue
		default:
			return nil
		}
	}
}

func (r *authoritativeResolver) nameservers(ctx context.Context, nss []*net.NS) []nameserver {
	var out []nameserver
	for _, ns := range nss {
		ips, err := r.fallback.LookupNetIP(ctx, "ip", ns.Host)
		if err != nil {
			continue
		}
		server := nameserver{host: normalizeDNSName(ns.Host)}
		for _, ip := range ips {
			ip = ip.Unmap()
			if !r.allow(ip) {
				continue
			}
			server.addrs = append(server.addrs, r.serverAddr(server.host, ip))
			if len(server.addrs) == maxAddressesPerServer {
				break
			}
		}
		if len(server.addrs) == 0 {
			continue
		}
		out = append(out, server)
		if len(out) == maxAuthoritativeServers {
			break
		}
	}
	return out
}

type apexResult int

const (
	// apexUnreachable means the servers gave no answer that settles the
	// question: a timeout, SERVFAIL, REFUSED, a non-authoritative answer or
	// anything else unexpected. The lookup then falls back to the configured
	// resolver. Uncertainty on the authoritative path must never turn into a
	// missing record.
	apexUnreachable apexResult = iota
	apexConfirmed
	apexRejected
)

// confirmApex asks the servers for the SOA of name. An authoritative answer
// whose SOA is owned by name itself proves name is a zone apex. Only two
// answers prove it is not: an authoritative NOERROR whose SOA belongs to a
// different owner, and an authoritative NXDOMAIN for name. Anything else is
// uncertain and the next address is tried.
func (r *authoritativeResolver) confirmApex(ctx context.Context, name string, servers []nameserver) apexResult {
	for _, ns := range servers {
		for _, addr := range ns.addrs {
			queryCtx, cancel := context.WithTimeout(ctx, authoritativeAddrTimeout)
			resp, err := queryDNS(queryCtx, addr, name, dnsmessage.TypeSOA)
			cancel()
			if err != nil || !resp.Authoritative {
				continue
			}
			switch resp.RCode {
			case dnsmessage.RCodeNameError:
				return apexRejected
			case dnsmessage.RCodeSuccess:
				if res := soaOwners(resp, name); res != apexUnreachable {
					return res
				}
			}
		}
	}
	return apexUnreachable
}

// soaOwners classifies an authoritative NOERROR answer to an SOA query.
func soaOwners(resp *dnsmessage.Message, name string) apexResult {
	for _, a := range resp.Answers {
		if _, ok := a.Body.(*dnsmessage.SOAResource); ok && normalizeDNSName(a.Header.Name.String()) == name {
			return apexConfirmed
		}
	}
	for _, rr := range slices.Concat(resp.Answers, resp.Authorities) {
		if _, ok := rr.Body.(*dnsmessage.SOAResource); ok && normalizeDNSName(rr.Header.Name.String()) != name {
			return apexRejected
		}
	}
	return apexUnreachable
}

// queryDNS sends one query over UDP and repeats it over TCP when the answer is
// truncated.
func queryDNS(ctx context.Context, addr, name string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:])},
		Questions: []dnsmessage.Question{{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}},
	}
	packed, err := query.Pack()
	if err != nil {
		return nil, err
	}
	for _, network := range []string{"udp", "tcp"} {
		resp, err := exchange(ctx, network, addr, query, packed)
		if err != nil {
			return nil, err
		}
		if !resp.Truncated {
			return resp, nil
		}
	}
	return nil, errors.New("truncated response over TCP")
}

// exchange sends packed and returns the response to it. Packets that are not
// a response to this query, such as late answers to an earlier one or
// spoofed ones, are skipped until the deadline.
func exchange(ctx context.Context, network, addr string, query dnsmessage.Message, packed []byte) (*dnsmessage.Message, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(authoritativeAddrTimeout)
	}
	_ = conn.SetDeadline(deadline)

	if network == "tcp" {
		framed := binary.BigEndian.AppendUint16(nil, uint16(len(packed)))
		packed = append(framed, packed...)
	}
	if _, err := conn.Write(packed); err != nil {
		return nil, err
	}
	for {
		var raw []byte
		if network == "tcp" {
			var length [2]byte
			if _, err := io.ReadFull(conn, length[:]); err != nil {
				return nil, err
			}
			raw = make([]byte, binary.BigEndian.Uint16(length[:]))
			if _, err := io.ReadFull(conn, raw); err != nil {
				return nil, err
			}
		} else {
			raw = make([]byte, 4096)
			n, err := conn.Read(raw)
			if err != nil {
				return nil, err
			}
			raw = raw[:n]
		}
		var resp dnsmessage.Message
		if err := resp.Unpack(raw); err != nil {
			continue
		}
		if answers(resp, query) {
			return &resp, nil
		}
	}
}

// answers reports whether resp is a response to query.
func answers(resp dnsmessage.Message, query dnsmessage.Message) bool {
	if !resp.Response || resp.ID != query.ID || len(resp.Questions) != 1 {
		return false
	}
	got, want := resp.Questions[0], query.Questions[0]
	return strings.EqualFold(got.Name.String(), want.Name.String()) && got.Type == want.Type && got.Class == want.Class
}
