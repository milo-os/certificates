package managedissuance

import (
	"context"
	"errors"
	"reflect"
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
	policy := Authorizer{WriterUID: "uid", WriterIdentities: []string{"writer"}, ClusterName: "service", Namespace: "default", DomainSuffix: "public.example.com", DelegationZone: "acme.public.example.com"}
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
