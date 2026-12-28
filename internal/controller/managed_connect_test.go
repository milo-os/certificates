package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"

	"testing"
	"time"

	acmev1 "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	authz "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"k8s.io/apimachinery/pkg/runtime"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	certificates "go.miloapis.com/certificates/api/v1alpha1"
	"go.miloapis.com/certificates/internal/managedissuance"
)

func TestManagedAuthorizationReconcileRetryAndSuspension(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(scheme), cmv1.AddToScheme(scheme), acmev1.AddToScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	serviceClient := fake.NewClientBuilder().WithScheme(scheme).Build()
	projectClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "connect", UID: "namespace-uid"}}).Build()
	unavailable := false
	writerAllowed := false
	reviewClient := fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			if unavailable {
				return errors.New("unavailable")
			}
			obj.(*authz.LocalSubjectAccessReview).Status.Allowed = writerAllowed
			return nil
		},
	}).Build()
	tc := &certificates.TLSCertificate{ObjectMeta: metav1.ObjectMeta{Name: "endpoint", Namespace: "connect", UID: "certificate-uid"},
		Spec: certificates.TLSCertificateSpec{DNSNames: []certificates.DNSName{"opaque.connect.example.net"}, Issuance: certificates.IssuanceModeDNS01, ManagedWriterUID: "writer-uid"},
	}
	resolver := &fakeResolver{records: map[string]string{}, transient: map[string]bool{}}
	reconciler := &TLSCertificateReconciler{
		mgr:                  localOnlyManager{local: clientOnlyManager{client: serviceClient}},
		CertificateNamespace: "certificates-system", DNS01ClusterIssuer: "dns01", DNS01DelegationZone: "acme.example.net",
		DeniedDomainSuffixes: []string{"example.net"}, Resolver: resolver,
		ManagedIssuance: &managedissuance.Authorizer{Reviews: reviewClient, Writers: []managedissuance.Writer{{Identity: "writer", UID: "writer-uid"}}, DelegationZone: "acme.example.net", ClusterName: "service-project", Namespace: "connect", DomainSuffix: "connect.example.net"},
	}
	name := certificates.StoredSecretName(tc.UID)
	reconcile := func() {
		t.Helper()
		result, err := reconciler.computeStatus(ctx, clientOnlyManager{client: projectClient}, "service-project", tc, name)
		if err != nil {
			t.Fatal(err)
		}
		if result.RequeueAfter <= 0 || result.RequeueAfter > time.Minute {
			t.Fatalf("authorization not retried promptly: %v", result)
		}
	}
	assertReason := func(want string) {
		t.Helper()
		if accepted := condition(tc, certificates.ConditionAccepted); accepted == nil || accepted.Reason != want {
			t.Fatalf("reason: want %s, got %+v", want, accepted)
		}
	}
	assertSuspended := func() {
		t.Helper()
		if accepted := condition(tc, certificates.ConditionAccepted); accepted == nil || accepted.Status != metav1.ConditionFalse {
			t.Fatalf("expected rejection: %+v", tc.Status)
		}
		if err := serviceClient.Get(ctx, client.ObjectKey{Namespace: reconciler.CertificateNamespace, Name: name}, &cmv1.Certificate{}); !apierrors.IsNotFound(err) {
			t.Fatalf("issuance not suspended: %v", err)
		}
	}
	reconcile()
	assertSuspended()
	writerAllowed = true
	reconcile()
	if len(tc.Status.RequiredDNSRecords) != 1 {
		t.Fatalf("no exact delegation CNAME: %+v", tc.Status)
	}
	record := tc.Status.RequiredDNSRecords[0]
	if record.Type != "CNAME" || record.Name != "_acme-challenge.opaque.connect.example.net" {
		t.Fatalf("unexpected delegation: %+v", record)
	}
	resolver.set(record.Name, record.Content)
	for range 3 {
		reconcile()
	}
	var issued cmv1.Certificate
	if err := serviceClient.Get(ctx, client.ObjectKey{Namespace: reconciler.CertificateNamespace, Name: name}, &issued); err != nil {
		t.Fatal(err)
	}
	if issued.Spec.IssuerRef.Name != "dns01" || issued.Spec.SecretName != name+"-issuing" || issued.Labels[UpstreamUIDLabel] != string(tc.UID) {
		t.Fatalf("issuance consumer contract broken: %+v", issued.Spec)
	}
	issuing := managedIssuedSecret(t, name+"-issuing", reconciler.CertificateNamespace, tc)
	if err := serviceClient.Create(ctx, issuing); err != nil {
		t.Fatal(err)
	}
	reconcile()
	stored := &corev1.Secret{}
	if err := serviceClient.Get(ctx, client.ObjectKey{Namespace: reconciler.CertificateNamespace, Name: name}, stored); err != nil {
		t.Fatal(err)
	}
	if tc.Status.CertificateRevision == "" {
		t.Fatal("missing public revision")
	}
	writerAllowed = false
	reconcile()
	assertSuspended()
	assertReason("ManagedAuthorizationDenied")
	writerAllowed = true
	unavailable = true
	reconcile()
	assertSuspended()
	assertReason("ManagedAuthorizationUnavailable")
	unavailable = false
	reconcile()
	if err := serviceClient.Get(ctx, client.ObjectKeyFromObject(&issued), &issued); err != nil {
		t.Fatal(err)
	}
	reconciler.ManagedIssuance.Writers = []managedissuance.Writer{{Identity: "writer", UID: "recreated-writer"}}
	reconcile()
	assertSuspended()
	if err := serviceClient.Get(ctx, client.ObjectKeyFromObject(stored), stored); err != nil {
		t.Fatal("suspension deleted stored key")
	}
	var projectSecrets corev1.SecretList
	if err := projectClient.List(ctx, &projectSecrets); err != nil || len(projectSecrets.Items) != 0 {
		t.Fatalf("project received secrets: %v", err)
	}
}

func managedIssuedSecret(t *testing.T, name, namespace string, request *certificates.TLSCertificate) *corev1.Secret {
	t.Helper()
	return managedIssuedSecretAt(t, name, namespace, request, time.Now().Add(-time.Hour))
}

func managedIssuedSecretAt(t *testing.T, name, namespace string, request *certificates.TLSCertificate, notBefore time.Time) *corev1.Secret {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{string(request.Spec.DNSNames[0])}, NotBefore: notBefore, NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: map[string]string{UpstreamUIDLabel: string(request.UID)}},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})},
	}
}

func TestManagedDenialReasonKeepsReviewClass(t *testing.T) {
	cause := errors.New("cause")
	for class, want := range map[managedissuance.ReviewClass]string{
		managedissuance.ReviewUnavailable:      "ManagedAuthorizationUnavailable",
		managedissuance.ReviewEvaluationFailed: "ManagedAuthorizationEvaluationFailed",
		managedissuance.ReviewDenied:           "ManagedAuthorizationDenied",
	} {
		if got := managedDenialReason(context.Background(), &managedissuance.ReviewError{Class: class, Cause: cause}); got != want {
			t.Errorf("%s: reason %q, want %q", class, got, want)
		}
	}
	if got := managedDenialReason(context.Background(), errors.New("hostname is outside the managed issuance boundary")); got != "ManagedAuthorizationDenied" {
		t.Errorf("boundary failure: reason %q", got)
	}
}
