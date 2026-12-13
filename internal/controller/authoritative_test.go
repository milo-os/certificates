// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

type (
	stubAnswer  = func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode
	stubAnswers = map[string]stubAnswer
)

const (
	testTarget = "0123456789abcdef0123456789abcdef.acme-dns.example.net"
	testRecord = "_acme-challenge.www.example.com"
)

func byType(types map[dnsmessage.Type]stubAnswer) stubAnswer {
	return func(b *dnsmessage.Builder, q dnsmessage.Question) dnsmessage.RCode {
		if fn, ok := types[q.Type]; ok {
			return fn(b, q)
		}
		return dnsmessage.RCodeSuccess
	}
}

func nsTo(hosts ...string) stubAnswer {
	return func(b *dnsmessage.Builder, q dnsmessage.Question) dnsmessage.RCode {
		for _, host := range hosts {
			_ = b.NSResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.NSResource{NS: dnsmessage.MustNewName(host + ".")})
		}
		return dnsmessage.RCodeSuccess
	}
}

func addrs(ips ...string) stubAnswer {
	return func(b *dnsmessage.Builder, q dnsmessage.Question) dnsmessage.RCode {
		for _, s := range ips {
			ip := netip.MustParseAddr(s)
			h := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
			switch {
			case ip.Is4() && q.Type == dnsmessage.TypeA:
				_ = b.AResource(h, dnsmessage.AResource{A: ip.As4()})
			case ip.Is6() && q.Type == dnsmessage.TypeAAAA:
				_ = b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: ip.As16()})
			}
		}
		return dnsmessage.RCodeSuccess
	}
}

func soa(b *dnsmessage.Builder, q dnsmessage.Question) dnsmessage.RCode {
	_ = b.SOAResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
		dnsmessage.SOAResource{NS: q.Name, MBox: q.Name, Serial: 1, Refresh: 60, Retry: 60, Expire: 60, MinTTL: 60})
	return dnsmessage.RCodeSuccess
}

// zone is an authoritative server for apex that serves the given records.
func zone(apex string, records stubAnswers) stubAnswers {
	z := stubAnswers{apex: byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeSOA: soa})}
	for name, fn := range records {
		z[name] = fn
	}
	return z
}

func delegated(t *testing.T, fallback string, serverAddr func(string, netip.Addr) string) *authoritativeResolver {
	t.Helper()
	return &authoritativeResolver{
		fallback:   NewResolver(fallback),
		allow:      func(netip.Addr) bool { return true },
		serverAddr: serverAddr,
	}
}

func byHost(m map[string]string) func(string, netip.Addr) string {
	return func(host string, _ netip.Addr) string { return m[host] }
}

func check(t *testing.T, r CNAMEResolver, record string) (delegationState, []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	return checkDelegation(ctx, r, []certificatesv1alpha1.RequiredDNSRecord{{Name: record, Type: "CNAME", Content: testTarget}})
}

// recursiveFor is a recursive resolver that serves example.com's nameservers
// and, as a stale cache would, NXDOMAIN for the record.
func recursiveFor(t *testing.T, nsHosts ...string) string {
	t.Helper()
	answers := stubAnswers{
		"www.example.com": byType(nil),
		"example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo(nsHosts...)}),
		testRecord:        rcode(dnsmessage.RCodeNameError),
	}
	for _, h := range nsHosts {
		answers[h] = byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")})
	}
	return startStubDNS(t, answers)
}

func TestAuthoritativeResolverBypassesRecursiveCache(t *testing.T) {
	auth := startStubDNS(t, zone("example.com", stubAnswers{testRecord: cnameTo(testTarget)}))
	recursive := recursiveFor(t, "ns1.example.net")
	r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": auth}))

	if got, problems := check(t, r, testRecord); got != delegationOK {
		t.Fatalf("got state %d (%v), want OK from the authoritative server", got, problems)
	}
	if got, _ := check(t, NewResolver(recursive), testRecord); got != delegationBroken {
		t.Fatalf("recursive resolver got state %d, want broken", got)
	}
}

func TestAuthoritativeResolverFallsBackWhenDiscoveryFails(t *testing.T) {
	recursive := startStubDNS(t, stubAnswers{testRecord: cnameTo(testTarget)})
	r := delegated(t, recursive, byHost(nil))
	if got, problems := check(t, r, testRecord); got != delegationOK {
		t.Fatalf("got state %d (%v), want OK through the configured resolver", got, problems)
	}
}

func TestAuthoritativeNXDOMAINIsFinalWhenEveryServerAgrees(t *testing.T) {
	auth := startStubDNS(t, zone("example.com", nil))
	// The recursive resolver has the record, but the zone's servers do not.
	recursive := startStubDNS(t, stubAnswers{
		"www.example.com": byType(nil),
		"example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns1.example.net")}),
		"ns1.example.net": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
		testRecord:        cnameTo(testTarget),
	})
	r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": auth}))
	if got, problems := check(t, r, testRecord); got != delegationBroken {
		t.Fatalf("got state %d (%v), want broken from the authoritative NXDOMAIN", got, problems)
	}
}

func TestAuthoritativeServersOutOfSync(t *testing.T) {
	fresh := startStubDNS(t, zone("example.com", stubAnswers{testRecord: cnameTo(testTarget)}))
	stale := startStubDNS(t, zone("example.com", nil))
	recursive := recursiveFor(t, "ns1.example.net", "ns2.example.net")

	tests := map[string]struct {
		ns1, ns2 string
		want     delegationState
	}{
		"stale first":  {stale, fresh, delegationOK},
		"stale second": {fresh, stale, delegationOK},
		"both stale":   {stale, stale, delegationBroken},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": tt.ns1, "ns2.example.net": tt.ns2}))
			if got, problems := check(t, r, testRecord); got != tt.want {
				t.Fatalf("got state %d (%v), want %d", got, problems, tt.want)
			}
		})
	}
}

func TestAuthoritativeResolverQueriesIPv6Nameservers(t *testing.T) {
	auth := startStubDNSOn(t, "[::1]:0", zone("example.com", stubAnswers{testRecord: cnameTo(testTarget)}))
	recursive := startStubDNS(t, stubAnswers{
		"www.example.com": byType(nil),
		"example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns1.example.net")}),
		"ns1.example.net": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeAAAA: addrs("::1")}),
		testRecord:        rcode(dnsmessage.RCodeNameError),
	})
	var sawV6 bool
	r := delegated(t, recursive, func(_ string, ip netip.Addr) string {
		sawV6 = ip.Is6()
		return auth
	})
	if got, problems := check(t, r, testRecord); got != delegationOK || !sawV6 {
		t.Fatalf("got state %d (%v), IPv6 address used: %v", got, problems, sawV6)
	}
}

func TestAuthoritativeResolverTriesEveryAddressOfANameserver(t *testing.T) {
	auth := startStubDNS(t, zone("example.com", stubAnswers{testRecord: cnameTo(testTarget)}))
	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.LocalAddr().String()
	_ = dead.Close() // Nothing listens: queries fail at once.

	recursive := startStubDNS(t, stubAnswers{
		"www.example.com": byType(nil),
		"example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns1.example.net")}),
		"ns1.example.net": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.2", "127.0.0.1")}),
		testRecord:        rcode(dnsmessage.RCodeNameError),
	})
	r := delegated(t, recursive, func(_ string, ip netip.Addr) string {
		if ip == netip.MustParseAddr("127.0.0.2") {
			return deadAddr
		}
		return auth
	})
	if got, problems := check(t, r, testRecord); got != delegationOK {
		t.Fatalf("got state %d (%v), want OK through the working address", got, problems)
	}
}

func TestSilentAuthoritativeServersLeaveTheFallbackItsBudget(t *testing.T) {
	// Each nameserver has four addresses that never answer, so the
	// authoritative path would run for 12s if nothing bounded it.
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	silent := byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4")})
	recursive := startStubDNS(t, stubAnswers{
		"www.example.com": byType(nil),
		"example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns1.example.net", "ns2.example.net")}),
		"ns1.example.net": silent,
		"ns2.example.net": silent,
		testRecord:        cnameTo(testTarget),
	})
	r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": sink.LocalAddr().String(), "ns2.example.net": sink.LocalAddr().String()}))

	start := time.Now()
	got, problems := check(t, r, testRecord)
	if got != delegationOK {
		t.Fatalf("got state %d (%v), want OK from the fallback", got, problems)
	}
	elapsed := time.Since(start)
	if elapsed < authoritativeBudget {
		t.Fatalf("lookup took %s: the silent servers did not use up the authoritative budget", elapsed)
	}
	if elapsed > dnsLookupTimeout {
		t.Fatalf("lookup took %s, over the %s bound", elapsed, dnsLookupTimeout)
	}
}

func TestWalkUpFindsADelegatedChildZone(t *testing.T) {
	const record = "_acme-challenge.www.sub.example.com"
	child := startStubDNS(t, zone("sub.example.com", stubAnswers{record: cnameTo(testTarget)}))
	// example.com's own servers must not be asked: the child zone is closer.
	recursive := startStubDNS(t, stubAnswers{
		"www.sub.example.com":  byType(nil),
		"sub.example.com":      byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns.child.example.net")}),
		"ns.child.example.net": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
		"example.com":          byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns.parent.example.net")}),
		record:                 rcode(dnsmessage.RCodeNameError),
	})
	r := delegated(t, recursive, byHost(map[string]string{"ns.child.example.net": child}))
	if got, problems := check(t, r, record); got != delegationOK {
		t.Fatalf("got state %d (%v), want OK from the child zone's server", got, problems)
	}
}

func TestWalkUpSkipsAnAncestorThatIsACNAME(t *testing.T) {
	// www.example.com is a CNAME, so a recursive NS lookup for it returns the
	// servers of its target. They are not authoritative for www.example.com
	// and must not be used.
	impostor := startStubDNS(t, zone("elsewhere.example.net", nil))
	real := startStubDNS(t, zone("example.com", stubAnswers{testRecord: cnameTo(testTarget)}))
	recursive := startStubDNS(t, stubAnswers{
		"www.example.com":         byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns.impostor.example.net")}),
		"example.com":             byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns.real.example.net")}),
		"ns.impostor.example.net": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
		"ns.real.example.net":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
		testRecord:                rcode(dnsmessage.RCodeNameError),
	})
	r := delegated(t, recursive, byHost(map[string]string{"ns.impostor.example.net": impostor, "ns.real.example.net": real}))
	if got, problems := check(t, r, testRecord); got != delegationOK {
		t.Fatalf("got state %d (%v), want OK from the real zone's server", got, problems)
	}
}

func TestNameserverAddressPolicy(t *testing.T) {
	denied := []string{
		// Loopback, private, link-local, unspecified, multicast, broadcast.
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "169.254.1.1", "0.0.0.0",
		"224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fd00::1", "ff02::1", "fec0::1",
		// Ranges the standard library accepts as global unicast.
		"100.64.0.1", "100.127.255.254", "0.1.2.3", "240.0.0.1", "198.18.0.1", "198.19.255.1", "192.0.0.1",
		"192.0.2.53", "198.51.100.1", "203.0.113.1", "2001:db8::1",
		"64:ff9b::808:808", "64:ff9b:1::1", "2002:808:808::1", "::808:808", "2001::1",
		"192.88.99.1", "3fff::1", "100::1",
		// IPv4-mapped forms of denied addresses.
		"::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:100.64.0.1",
	}
	for _, s := range denied {
		if publicNameserverAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s must not be queried", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if !publicNameserverAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s must be allowed", s)
		}
	}
	if NewAuthoritativeResolver("").(*authoritativeResolver).allow(netip.MustParseAddr("10.0.0.1")) {
		t.Error("the default resolver must use the policy")
	}
}

// childZoneWithUncertainApex sets up a healthy delegated child zone whose
// servers answer the SOA query for the apex with answerSOA, while the parent
// zone is a normal authoritative server that knows nothing of the record.
// The recursive resolver is correct. Uncertainty about the apex must reach it
// instead of walking up to the parent, whose referral reads as not found.
func childZoneWithUncertainApex(t *testing.T, notAuthoritative bool, answerSOA stubAnswer) (delegationState, []string) {
	t.Helper()
	const record = "_acme-challenge.www.sub.example.com"
	child := startStub(t, "127.0.0.1:0", notAuthoritative, stubAnswers{
		"sub.example.com": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeSOA: answerSOA}),
		record:            cnameTo(testTarget),
	})
	parent := startStubDNS(t, zone("example.com", nil))
	recursive := startStubDNS(t, stubAnswers{
		"www.sub.example.com":   byType(nil),
		"sub.example.com":       byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns.child.example.net")}),
		"ns.child.example.net":  byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
		"example.com":           byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns.parent.example.net")}),
		"ns.parent.example.net": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
		record:                  cnameTo(testTarget),
	})
	r := delegated(t, recursive, byHost(map[string]string{"ns.child.example.net": child, "ns.parent.example.net": parent}))
	return check(t, r, record)
}

func TestUncertainApexFallsBackInsteadOfWalkingUp(t *testing.T) {
	tests := map[string]struct {
		notAuthoritative bool
		answer           stubAnswer
	}{
		"answer without the AA bit": {true, soa},
		"SERVFAIL":                  {false, rcode(dnsmessage.RCodeServerFailure)},
		"REFUSED":                   {false, rcode(dnsmessage.RCodeRefused)},
		"NOERROR without an SOA":    {false, byType(nil)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got, problems := childZoneWithUncertainApex(t, tt.notAuthoritative, tt.answer); got != delegationOK {
				t.Fatalf("got state %d (%v), want OK from the configured resolver", got, problems)
			}
		})
	}
}

func TestExchangeSkipsPacketsThatAreNotTheResponse(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 512)
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		var q dnsmessage.Message
		if q.Unpack(buf[:n]) != nil {
			return
		}
		respond := func(mutate func(*dnsmessage.Message)) {
			m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true}, Questions: q.Questions}
			mutate(&m)
			if b, err := m.Pack(); err == nil {
				_, _ = conn.WriteTo(b, from)
			}
		}
		respond(func(m *dnsmessage.Message) { m.ID++ })             // wrong ID
		respond(func(m *dnsmessage.Message) { m.Response = false }) // not a response
		respond(func(m *dnsmessage.Message) {                       // wrong question
			m.Questions = []dnsmessage.Question{{Name: dnsmessage.MustNewName("other.example.com."), Type: q.Questions[0].Type, Class: dnsmessage.ClassINET}}
		})
		respond(func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError }) // the real one
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := queryDNS(ctx, conn.LocalAddr().String(), "www.example.com", dnsmessage.TypeSOA)
	if err != nil {
		t.Fatalf("a mismatched packet must not fail the query: %v", err)
	}
	if resp.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("got rcode %v, want the matching response", resp.RCode)
	}
}

// A nameserver that is not authoritative for the apex must not be believed:
// its answers are not evidence about the zone. Here such a server holds no
// record, so trusting it would report the record as missing even though the
// configured resolver has it.
func TestNonAuthoritativeApexAnswerSendsTheLookupToTheFallback(t *testing.T) {
	const record = "_acme-challenge.www.sub.example.com"
	lame := startStub(t, "127.0.0.1:0", true, stubAnswers{
		"sub.example.com": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeSOA: soa}),
	})
	recursive := startStubDNS(t, stubAnswers{
		"www.sub.example.com": byType(nil),
		"sub.example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns.lame.example.net")}),
		"ns.lame.example.net": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
		record:                cnameTo(testTarget),
	})
	r := delegated(t, recursive, byHost(map[string]string{"ns.lame.example.net": lame}))

	servers := r.authoritativeServers(context.Background(), record)
	if servers != nil {
		t.Fatalf("got servers %v, want none: a non-authoritative apex answer is not confirmation", servers)
	}
	if got, problems := check(t, r, record); got != delegationOK {
		t.Fatalf("got state %d (%v), want OK from the configured resolver", got, problems)
	}
}

// The production resolver must never dial a nameserver address in a denied
// range, however the zone owner points its NS records. The resolver is built
// by NewAuthoritativeResolver so its real address policy is in effect; only
// the address-to-endpoint mapping is replaced, to record which addresses the
// resolver would have dialled and to keep any query off port 53.
func TestProductionResolverNeverDialsDeniedNameserverAddresses(t *testing.T) {
	tests := map[string]struct {
		addr       string
		wantDialed bool
	}{
		"loopback IPv4":       {"127.0.0.1", false},
		"private IPv4":        {"10.0.0.1", false},
		"private 192.168":     {"192.168.1.1", false},
		"link-local IPv4":     {"169.254.169.254", false},
		"loopback IPv6":       {"::1", false},
		"unique-local IPv6":   {"fd00::1", false},
		"public IPv4 (check)": {"8.8.8.8", true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			// The zone's server has no record, the configured resolver has it:
			// dialling the server would report the record as missing.
			auth := startStubDNS(t, zone("example.com", nil))
			ip := netip.MustParseAddr(tt.addr)
			qtype := dnsmessage.TypeA
			if ip.Is6() {
				qtype = dnsmessage.TypeAAAA
			}
			recursive := startStubDNS(t, stubAnswers{
				"www.example.com": byType(nil),
				"example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns1.example.net")}),
				"ns1.example.net": byType(map[dnsmessage.Type]stubAnswer{qtype: addrs(tt.addr)}),
				testRecord:        cnameTo(testTarget),
			})

			r, ok := NewAuthoritativeResolver(recursive).(*authoritativeResolver)
			if !ok {
				t.Fatal("NewAuthoritativeResolver did not return an *authoritativeResolver")
			}
			var dialed []netip.Addr
			r.serverAddr = func(_ string, ip netip.Addr) string {
				dialed = append(dialed, ip)
				return auth
			}

			got, problems := check(t, r, testRecord)
			if tt.wantDialed {
				if len(dialed) == 0 || got != delegationBroken {
					t.Fatalf("control: got state %d (%v), dialed %v; want the public address used and the server's answer taken", got, problems, dialed)
				}
				return
			}
			if len(dialed) != 0 {
				t.Fatalf("dialled %v, want no query to a denied address", dialed)
			}
			if got != delegationOK {
				t.Fatalf("got state %d (%v), want OK from the configured resolver", got, problems)
			}
		})
	}
}
