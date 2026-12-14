package managedissuance

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	authz "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	certificates "go.miloapis.com/certificates/api/v1alpha1"
)

type reviewer func(client.Object) error

func (review reviewer) Create(_ context.Context, object client.Object, _ ...client.CreateOption) error {
	return review(object)
}

func TestScopedIssuance(t *testing.T) {
	policy := Authorizer{Writers: []Writer{{Identity: "writer", UID: "uid"}}, ClusterName: "service", Namespace: "default", DomainSuffix: "public.example.com", DelegationZone: "acme.public.example.com"}
	target := certificates.TLSCertificate{ObjectMeta: metav1.ObjectMeta{Namespace: "default"}, Spec: certificates.TLSCertificateSpec{ManagedWriterUID: "uid", Issuance: certificates.IssuanceModeDNS01, DNSNames: []certificates.DNSName{"one.public.example.com"}}}
	calls := 0
	status := authz.SubjectAccessReviewStatus{Allowed: true}
	var failure error
	policy.Reviews = reviewer(func(obj client.Object) error {
		calls++
		review := obj.(*authz.LocalSubjectAccessReview)
		want := authz.SubjectAccessReviewSpec{User: "writer", UID: "uid", Extra: map[string]authz.ExtraValue{"iam.miloapis.com/parent-type": {"Project"}, "iam.miloapis.com/parent-name": {"service"}, "iam.miloapis.com/parent-api-group": {"resourcemanager.miloapis.com"}}, ResourceAttributes: &authz.ResourceAttributes{Namespace: "default", Verb: "create", Group: "certificates.miloapis.com", Version: "v1alpha1", Resource: "tlscertificates"}}
		if review.Namespace != "default" || !reflect.DeepEqual(review.Spec, want) {
			t.Fatalf("unexpected review: %+v", review)
		}
		review.Status = status
		return failure
	})
	for _, name := range []certificates.DNSName{"one.public.example.com", "another.public.example.com"} {
		target.Spec.DNSNames[0] = name
		if err := policy.Verify(context.Background(), &target, "service", true); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []certificates.DNSName{"public.example.com", "notpublic.example.com", "one.public.example.com.invalid", "*.public.example.com", "acme.public.example.com", "one.acme.public.example.com"} {
		other := target.DeepCopy()
		other.Spec.DNSNames[0] = name
		if policy.Verify(context.Background(), other, "service", true) == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	for _, mutate := range []func(*certificates.TLSCertificate){func(tc *certificates.TLSCertificate) { tc.Namespace = "other" }, func(tc *certificates.TLSCertificate) { tc.Spec.ManagedWriterUID = "new-uid" }, func(tc *certificates.TLSCertificate) { tc.Spec.Issuance = certificates.IssuanceModeHTTP01 }, func(tc *certificates.TLSCertificate) { tc.Spec.Issuance = certificates.IssuanceModeAuto }, func(tc *certificates.TLSCertificate) {
		tc.Spec.DNSNames = append(tc.Spec.DNSNames, "extra.public.example.com")
	}} {
		other := target.DeepCopy()
		mutate(other)
		if policy.Verify(context.Background(), other, "service", true) == nil {
			t.Fatal("accepted out-of-scope request")
		}
	}
	if policy.Verify(context.Background(), &target, "other", true) == nil || calls != 2 {
		t.Fatal("incorrect Project or access review ordering")
	}
	for _, result := range []authz.SubjectAccessReviewStatus{{}, {Denied: true}, {Allowed: true, Denied: true}, {Allowed: true, EvaluationError: "partial evaluation"}} {
		status = result
		if policy.Verify(context.Background(), &target, "service", true) == nil {
			t.Fatalf("accepted inconclusive review: %+v", result)
		}
	}
	status = authz.SubjectAccessReviewStatus{Allowed: true}
	failure = errors.New("unavailable")
	if policy.Verify(context.Background(), &target, "service", true) == nil {
		t.Fatal("accepted failed review")
	}
}

func TestReviewFailuresKeepTheirClassAndFailClosed(t *testing.T) {
	policy := Authorizer{Writers: []Writer{{Identity: "writer", UID: "uid"}}, ClusterName: "service", Namespace: "default", DomainSuffix: "public.example.com", DelegationZone: "acme.public.example.com"}
	target := certificates.TLSCertificate{ObjectMeta: metav1.ObjectMeta{Namespace: "default"}, Spec: certificates.TLSCertificateSpec{ManagedWriterUID: "uid", Issuance: certificates.IssuanceModeDNS01, DNSNames: []certificates.DNSName{"one.public.example.com"}}}
	cases := []struct {
		name    string
		status  authz.SubjectAccessReviewStatus
		failure error
		want    ReviewClass
	}{
		{name: "outage", failure: errors.New("dial tcp 10.0.0.1: connection refused"), want: ReviewUnavailable},
		{name: "evaluation error", status: authz.SubjectAccessReviewStatus{Allowed: true, EvaluationError: "partial evaluation"}, want: ReviewEvaluationFailed},
		{name: "withdrawn", status: authz.SubjectAccessReviewStatus{Denied: true}, want: ReviewDenied},
		{name: "no decision", status: authz.SubjectAccessReviewStatus{}, want: ReviewDenied},
	}
	messages := map[string]ReviewClass{}
	for _, tc := range cases {
		policy.Reviews = reviewer(func(obj client.Object) error {
			obj.(*authz.LocalSubjectAccessReview).Status = tc.status
			return tc.failure
		})
		err := policy.Verify(context.Background(), &target, "service", true)
		var review *ReviewError
		if !errors.As(err, &review) {
			t.Fatalf("%s: want a ReviewError, got %v", tc.name, err)
		}
		if review.Class != tc.want {
			t.Fatalf("%s: class %s, want %s", tc.name, review.Class, tc.want)
		}
		if review.Cause == nil {
			t.Fatalf("%s: cause discarded", tc.name)
		}
		if strings.Contains(err.Error(), "10.0.0.1") || strings.Contains(err.Error(), "partial evaluation") {
			t.Fatalf("%s: status-safe message leaks the cause: %q", tc.name, err)
		}
		if other, ok := messages[err.Error()]; ok && other != tc.want {
			t.Fatalf("%s: classes %s and %s report the same message", tc.name, other, tc.want)
		}
		messages[err.Error()] = tc.want
	}
	if len(messages) != 3 {
		t.Fatalf("want 3 distinct messages, got %d", len(messages))
	}
}

func TestEachWriterIsReviewedOnlyAsItself(t *testing.T) {
	policy := Authorizer{Writers: []Writer{{Identity: "writer-a", UID: "uid-a"}, {Identity: "writer-b", UID: "uid-b"}}, ClusterName: "service", Namespace: "default", DomainSuffix: "public.example.com", DelegationZone: "acme.public.example.com"}
	allowedUser := "writer-b"
	var reviewed []string
	policy.Reviews = reviewer(func(obj client.Object) error {
		review := obj.(*authz.LocalSubjectAccessReview)
		reviewed = append(reviewed, review.Spec.User+"/"+review.Spec.UID)
		review.Status = authz.SubjectAccessReviewStatus{Allowed: review.Spec.User == allowedUser}
		return nil
	})
	tc := func(uid string) *certificates.TLSCertificate {
		return &certificates.TLSCertificate{ObjectMeta: metav1.ObjectMeta{Namespace: "default"}, Spec: certificates.TLSCertificateSpec{ManagedWriterUID: uid, Issuance: certificates.IssuanceModeDNS01, DNSNames: []certificates.DNSName{"one.public.example.com"}}}
	}
	if err := policy.Verify(context.Background(), tc("uid-b"), "service", true); err != nil {
		t.Fatalf("writer B refused: %v", err)
	}
	// Writer A's grant is withdrawn and only B is still allowed. A certificate
	// owned by uid-a must not be rescued by B's grant.
	reviewed = nil
	if err := policy.Verify(context.Background(), tc("uid-a"), "service", true); err == nil {
		t.Fatal("a certificate owned by the withdrawn writer kept issuing on another writer's grant")
	}
	if !reflect.DeepEqual(reviewed, []string{"writer-a/uid-a"}) {
		t.Fatalf("only the owning writer may be reviewed: %v", reviewed)
	}
	if err := policy.Verify(context.Background(), tc("uid-c"), "service", true); err == nil {
		t.Fatal("unknown writer UID accepted")
	}
}
