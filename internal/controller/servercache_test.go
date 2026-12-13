// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// countingRecursive is recursiveFor with a counter on example.com NS lookups.
func countingRecursive(t *testing.T, nsLookups *atomic.Int32, nsHosts ...string) string {
	t.Helper()
	ns := nsTo(nsHosts...)
	answers := stubAnswers{
		"www.example.com": byType(nil),
		"example.com": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: func(b *dnsmessage.Builder, q dnsmessage.Question) dnsmessage.RCode {
			nsLookups.Add(1)
			return ns(b, q)
		}}),
		testRecord: cnameTo(testTarget),
	}
	for _, h := range nsHosts {
		answers[h] = byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")})
	}
	return startStubDNS(t, answers)
}

func TestServerCacheSkipsDiscoveryUntilExpiry(t *testing.T) {
	var nsLookups atomic.Int32
	auth := startStubDNS(t, zone("example.com", stubAnswers{testRecord: cnameTo(testTarget)}))
	recursive := countingRecursive(t, &nsLookups, "ns1.example.net")
	r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": auth}))
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	r.cache = newServerCache(time.Minute, 16, clock.now)

	for i := 0; i < 3; i++ {
		if got, problems := check(t, r, testRecord); got != delegationOK {
			t.Fatalf("check %d: got state %d (%v), want OK", i, got, problems)
		}
	}
	if got := nsLookups.Load(); got != 1 {
		t.Fatalf("NS lookups = %d, want 1: later checks must use the cache", got)
	}

	// A sibling name in the same zone reuses the apex entry.
	if servers := r.authoritativeServers(context.Background(), "_acme-challenge.other.example.com."); len(servers) == 0 {
		t.Fatal("sibling name did not find the cached apex servers")
	}
	if got := nsLookups.Load(); got != 1 {
		t.Fatalf("NS lookups after sibling = %d, want 1", got)
	}

	clock.advance(time.Minute + time.Second)
	if got, problems := check(t, r, testRecord); got != delegationOK {
		t.Fatalf("after expiry: got state %d (%v), want OK", got, problems)
	}
	if got := nsLookups.Load(); got != 2 {
		t.Fatalf("NS lookups after expiry = %d, want 2: the entry must refresh", got)
	}
}

func TestUncertainDiscoveryIsNotCached(t *testing.T) {
	// The only server is not authoritative, so the apex stays unconfirmed.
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
	r.cache = newServerCache(time.Minute, 16, nil)

	if got, problems := check(t, r, record); got != delegationOK {
		t.Fatalf("got state %d (%v), want OK from the fallback", got, problems)
	}
	if n := len(r.cache.entries); n != 0 {
		t.Fatalf("cache holds %d entries after an uncertain outcome, want 0", n)
	}
}

func TestServerCacheForgetsServersThatStopAnswering(t *testing.T) {
	var nsLookups atomic.Int32
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	recursive := countingRecursive(t, &nsLookups, "ns1.example.net")
	r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": sink.LocalAddr().String()}))
	r.cache = newServerCache(time.Minute, 16, nil)
	r.cache.put("example.com", []nameserver{{host: "ns1.example.net", addrs: []string{sink.LocalAddr().String()}}},
		normalizeDNSName(testRecord), "example.com")

	if got, problems := check(t, r, testRecord); got != delegationOK {
		t.Fatalf("got state %d (%v), want OK from the fallback", got, problems)
	}
	if _, _, ok := r.cache.get(normalizeDNSName(testRecord)); ok {
		t.Fatal("silent servers stayed cached")
	}
}

func TestServerCacheIsBounded(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	c := newServerCache(time.Minute, 4, clock.now)
	servers := []nameserver{{host: "ns", addrs: []string{"192.0.2.1:53"}}}
	for i := 0; i < 20; i++ {
		c.put("z", servers, fmt.Sprintf("name%d.example.com", i))
		clock.advance(time.Second)
		if len(c.entries) > 4 {
			t.Fatalf("cache grew to %d entries, max 4", len(c.entries))
		}
	}
	if _, _, ok := c.get("name19.example.com"); !ok {
		t.Fatal("newest entry was evicted")
	}
}

func TestServerCacheConcurrentChecks(t *testing.T) {
	auth := startStubDNS(t, zone("example.com", stubAnswers{testRecord: cnameTo(testTarget)}))
	var nsLookups atomic.Int32
	recursive := countingRecursive(t, &nsLookups, "ns1.example.net")
	r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": auth}))
	clock := &fakeClock{t: time.Unix(1_000_000, 0)}
	r.cache = newServerCache(time.Minute, 4, clock.now)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if got, problems := check(t, r, testRecord); got != delegationOK {
					t.Errorf("got state %d (%v), want OK", got, problems)
				}
				clock.advance(20 * time.Second)
				r.cache.put("z", nil, "ignored")
				r.cache.put("z", []nameserver{{host: "ns"}}, fmt.Sprintf("n%d.example.com", i*10+j))
			}
		}()
	}
	wg.Wait()
}

func TestCheckBudgetBoundsManySlowNames(t *testing.T) {
	// Every name's authoritative servers stay silent; the fallback answers.
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	answers := stubAnswers{
		"example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns1.example.net")}),
		"ns1.example.net": byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
	}
	var records []certificatesv1alpha1.RequiredDNSRecord
	for i := 0; i < 8; i++ {
		host := fmt.Sprintf("www%d.example.com", i)
		rec := "_acme-challenge." + host
		answers[host] = byType(nil)
		answers[rec] = cnameTo(testTarget)
		records = append(records, certificatesv1alpha1.RequiredDNSRecord{Name: rec, Type: "CNAME", Content: testTarget})
	}
	recursive := startStubDNS(t, answers)
	r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": sink.LocalAddr().String()}))

	const budget = 2 * time.Second
	start := time.Now()
	state, problems := checkDelegationWithin(context.Background(), r, records, budget)
	elapsed := time.Since(start)
	if state != delegationOK {
		t.Fatalf("got state %d (%v), want OK: the names past the budget must fall back", state, problems)
	}
	if elapsed > budget+500*time.Millisecond {
		t.Fatalf("check took %s, want within the %s budget", elapsed, budget)
	}
}

func TestSplitBudget(t *testing.T) {
	auth, fb := splitBudget(dnsLookupTimeout)
	if auth != authoritativeBudget || fb != fallbackBudget {
		t.Fatalf("full lookup split %s/%s, want %s/%s", auth, fb, authoritativeBudget, fallbackBudget)
	}
	auth, fb = splitBudget(1900 * time.Millisecond)
	if fb != 475*time.Millisecond || auth != 1425*time.Millisecond {
		t.Fatalf("short share split %s/%s, want 1.425s/475ms", auth, fb)
	}
	if auth, fb = splitBudget(-time.Second); auth != 0 || fb != 0 {
		t.Fatalf("spent budget split %s/%s, want 0/0", auth, fb)
	}
}

func TestWalkCachesOnlySettledNames(t *testing.T) {
	const record = "_acme-challenge.www.sub.example.com"
	host := normalizeDNSName(record)
	child := startStubDNS(t, zone("sub.example.com", stubAnswers{record: cnameTo(testTarget)}))
	recursive := startStubDNS(t, stubAnswers{
		// The NS lookup for the middle name fails; it must not be cached.
		"www.sub.example.com": rcode(dnsmessage.RCodeServerFailure),
		"sub.example.com":     byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeNS: nsTo("ns.example.net")}),
		"ns.example.net":      byType(map[dnsmessage.Type]stubAnswer{dnsmessage.TypeA: addrs("127.0.0.1")}),
	})
	r := delegated(t, recursive, byHost(map[string]string{"ns.example.net": child}))
	r.cache = newServerCache(time.Minute, 16, nil)

	if servers := r.authoritativeServers(context.Background(), record); len(servers) == 0 {
		t.Fatal("walk found no servers")
	}
	if _, _, ok := r.cache.get("www.sub.example.com"); ok {
		t.Fatal("name whose NS lookup errored was cached")
	}
	for _, name := range []string{host, "sub.example.com"} {
		if _, _, ok := r.cache.get(name); !ok {
			t.Fatalf("%s was not cached", name)
		}
	}
}

func TestForgetReachesEntriesMadeFromAncestorHits(t *testing.T) {
	auth := startStubDNS(t, zone("example.com", stubAnswers{testRecord: cnameTo(testTarget)}))
	recursive := recursiveFor(t, "ns1.example.net")
	r := delegated(t, recursive, byHost(map[string]string{"ns1.example.net": auth}))
	r.cache = newServerCache(time.Minute, 16, nil)

	if len(r.authoritativeServers(context.Background(), testRecord)) == 0 {
		t.Fatal("walk found no servers")
	}
	// The sibling walk hits the apex entry and stores its own entries.
	if len(r.authoritativeServers(context.Background(), "_acme-challenge.other.example.com")) == 0 {
		t.Fatal("sibling walk found no servers")
	}
	if _, apex, ok := r.cache.get("_acme-challenge.other.example.com"); !ok || apex != "example.com" {
		t.Fatalf("sibling entry apex = %q (cached %v), want example.com", apex, ok)
	}
	r.cache.forget("_acme-challenge.other.example.com")
	if n := len(r.cache.entries); n != 0 {
		t.Fatalf("%d entries left for the apex after forget, want 0", n)
	}
}

func TestCancelledLookupKeepsCachedServers(t *testing.T) {
	r := delegated(t, startStubDNS(t, stubAnswers{}), byHost(nil))
	r.cache = newServerCache(time.Minute, 16, nil)
	host := normalizeDNSName(testRecord)
	r.cache.put("example.com", []nameserver{{host: "ns", addrs: []string{"127.0.0.1:1"}}}, host, "example.com")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, answered, _ := r.lookupAuthoritative(ctx, testRecord); answered {
		t.Fatal("cancelled lookup claimed an answer")
	}
	if _, _, ok := r.cache.get(host); !ok {
		t.Fatal("a cancelled lookup evicted the cached servers")
	}
}
