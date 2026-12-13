// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

func TestPredicateEnqueuesOnPublicationSignalOnly(t *testing.T) {
	base := &certificatesv1alpha1.TLSCertificate{ObjectMeta: metav1.ObjectMeta{
		Name: "a", Generation: 1, Finalizers: []string{tlsCertificateFinalizer},
	}}
	signalled := base.DeepCopy()
	signalled.Annotations = map[string]string{certificatesv1alpha1.DNSRecordsPublishedAnnotation: "1"}
	resignalled := signalled.DeepCopy()
	resignalled.Annotations[certificatesv1alpha1.DNSRecordsPublishedAnnotation] = "2"
	statusOnly := base.DeepCopy()
	statusOnly.ResourceVersion = "9"
	statusOnly.Status.Issuance = certificatesv1alpha1.ChallengeTypeDNS01
	otherAnnotation := base.DeepCopy()
	otherAnnotation.Annotations = map[string]string{"example.com/x": "y"}
	specChange := base.DeepCopy()
	specChange.Generation = 2
	deleting := base.DeepCopy()
	now := metav1.Now()
	deleting.DeletionTimestamp = &now

	tests := []struct {
		name     string
		old, new *certificatesv1alpha1.TLSCertificate
		want     bool
	}{
		{"annotation added", base, signalled, true},
		{"annotation changed", signalled, resignalled, true},
		{"status only", base, statusOnly, false},
		{"unrelated annotation", base, otherAnnotation, false},
		{"spec change", base, specChange, true},
		{"deletion", base, deleting, true},
	}
	p := tlsCertificateChanged()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.Update(event.UpdateEvent{ObjectOld: tt.old, ObjectNew: tt.new}); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
	if !p.Create(event.CreateEvent{Object: base}) {
		t.Fatal("create events must reconcile")
	}
}

func TestPostSignalCheckSchedule(t *testing.T) {
	tests := []struct {
		elapsed time.Duration
		wait    time.Duration
		ok      bool
	}{
		{0, 2 * time.Second, true},
		{2 * time.Second, 4 * time.Second, true},
		{3 * time.Second, 3 * time.Second, true},
		{6 * time.Second, 8 * time.Second, true},
		{13 * time.Second, time.Second, true},
		{14 * time.Second, 0, false},
		{time.Minute, 0, false},
	}
	for _, tt := range tests {
		wait, ok := nextPostSignalCheck(tt.elapsed)
		if wait != tt.wait || ok != tt.ok {
			t.Errorf("elapsed %s: got (%s, %v), want (%s, %v)", tt.elapsed, wait, ok, tt.wait, tt.ok)
		}
	}
}

func TestPublicationSignalsTrackEachValue(t *testing.T) {
	var s publicationSignals
	start := time.Now()
	if _, ok := s.observe("k", "", start); ok {
		t.Fatal("an empty value is no signal")
	}
	if since, ok := s.observe("k", "1", start); !ok || since != 0 {
		t.Fatalf("first sight: got (%s, %v)", since, ok)
	}
	if since, _ := s.observe("k", "1", start.Add(5*time.Second)); since != 5*time.Second {
		t.Fatalf("same value should keep its start, got %s", since)
	}
	if since, _ := s.observe("k", "2", start.Add(6*time.Second)); since != 0 {
		t.Fatalf("a new value restarts the schedule, got %s", since)
	}
	s.forget("k")
	if since, _ := s.observe("k", "2", start.Add(9*time.Second)); since != 0 {
		t.Fatalf("forgotten key starts over, got %s", since)
	}
}

func answerFor(types map[dnsmessage.Type]func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode) func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode {
	return func(b *dnsmessage.Builder, q dnsmessage.Question) dnsmessage.RCode {
		if fn, ok := types[q.Type]; ok {
			return fn(b, q)
		}
		return dnsmessage.RCodeSuccess
	}
}

func nsTo(host string) func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode {
	return func(b *dnsmessage.Builder, q dnsmessage.Question) dnsmessage.RCode {
		_ = b.NSResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.NSResource{NS: dnsmessage.MustNewName(host + ".")})
		return dnsmessage.RCodeSuccess
	}
}

func loopbackA(b *dnsmessage.Builder, q dnsmessage.Question) dnsmessage.RCode {
	_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
		dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
	return dnsmessage.RCodeSuccess
}

func TestAuthoritativeResolverBypassesRecursiveCache(t *testing.T) {
	const target = "0123456789abcdef0123456789abcdef.acme-dns.example.net"
	const record = "_acme-challenge.www.example.com"

	authoritative := startStubDNS(t, map[string]func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode{
		record: cnameTo(target),
	})
	_, port, _ := net.SplitHostPort(authoritative)

	// The recursive resolver still serves the NXDOMAIN it cached before the
	// owner published the record.
	recursive := startStubDNS(t, map[string]func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode{
		"www.example.com":                 answerFor(nil),
		"example.com":                     answerFor(map[dnsmessage.Type]func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode{dnsmessage.TypeNS: nsTo("ns1.example.net")}),
		"ns1.example.net":                 answerFor(map[dnsmessage.Type]func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode{dnsmessage.TypeA: loopbackA}),
		"_acme-challenge.www.example.com": rcode(dnsmessage.RCodeNameError),
	})

	r := &authoritativeResolver{
		fallback: NewResolver(recursive),
		port:     port,
		allow:    func(netip.Addr) bool { return true },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	got, problems := checkDelegation(ctx, r, []certificatesv1alpha1.RequiredDNSRecord{{Name: record, Type: "CNAME", Content: target}})
	if got != delegationOK {
		t.Fatalf("got state %d (%v), want OK from the authoritative server", got, problems)
	}

	// The same lookup through the recursive resolver alone is still broken.
	got, _ = checkDelegation(ctx, NewResolver(recursive), []certificatesv1alpha1.RequiredDNSRecord{{Name: record, Type: "CNAME", Content: target}})
	if got != delegationBroken {
		t.Fatalf("recursive resolver got state %d, want broken", got)
	}
}

func TestAuthoritativeResolverFallsBackWhenDiscoveryFails(t *testing.T) {
	const target = "0123456789abcdef0123456789abcdef.acme-dns.example.net"
	const record = "_acme-challenge.www.example.com"
	recursive := startStubDNS(t, map[string]func(*dnsmessage.Builder, dnsmessage.Question) dnsmessage.RCode{
		record: cnameTo(target),
	})
	r := &authoritativeResolver{
		fallback: NewResolver(recursive),
		port:     "1",
		allow:    func(netip.Addr) bool { return true },
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got, problems := checkDelegation(ctx, r, []certificatesv1alpha1.RequiredDNSRecord{{Name: record, Type: "CNAME", Content: target}})
	if got != delegationOK {
		t.Fatalf("got state %d (%v), want OK through the configured resolver", got, problems)
	}
}

func TestAuthoritativeResolverRejectsNonPublicNameservers(t *testing.T) {
	r := NewAuthoritativeResolver("").(*authoritativeResolver)
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.1", "192.168.0.1", "::1", "0.0.0.0"} {
		if r.allow(netip.MustParseAddr(s)) {
			t.Errorf("%s must not be queried", s)
		}
	}
	if !r.allow(netip.MustParseAddr("192.0.2.53")) {
		t.Error("a global address must be allowed")
	}
}
