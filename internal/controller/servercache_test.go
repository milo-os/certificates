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
	if _, ok := r.cache.get(normalizeDNSName(testRecord)); ok {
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
	if _, ok := c.get("name19.example.com"); !ok {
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
