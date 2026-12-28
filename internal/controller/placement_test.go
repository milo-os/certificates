// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	acmev1 "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Domain certificate namespaces", func() {
	certificateIn := func(namespace, certName string) func() error {
		return func() error {
			return k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: certName}, &cmv1.Certificate{})
		}
	}
	onlyIn := func(want, certName string) {
		GinkgoHelper()
		Eventually(certificateIn(want, certName)).Should(Succeed())
		for _, namespace := range []string{serviceNamespace, projectNamespaceD, domainNamespaceD} {
			if namespace != want {
				Expect(apierrors.IsNotFound(certificateIn(namespace, certName)())).To(BeTrue(), namespace)
			}
		}
	}

	It("takes precedence over the project's namespace, for certificates wholly beneath the suffix", func() {
		ns := newProjectNamespace(k8sClientD)
		matching := newTLSCertificate(ns, "matching", certificatesv1alpha1.IssuanceModeAuto, "a.edge.example.com", "b.edge.example.com")
		mixed := newTLSCertificate(ns, "mixed", certificatesv1alpha1.IssuanceModeAuto, "c.edge.example.com", "www.example.com")
		for _, tc := range []*certificatesv1alpha1.TLSCertificate{matching, mixed} {
			Expect(k8sClientD.Create(ctx, tc)).To(Succeed())
		}
		onlyIn(domainNamespaceD, certNameFor(matching))
		onlyIn(projectNamespaceD, certNameFor(mixed))

		By("storing the key pair there and removing everything on deletion")
		certName := certNameFor(matching)
		crt, key := selfSignedPEM(time.Now().Add(90*24*time.Hour), "a.edge.example.com", "b.edge.example.com")
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: domainNamespaceD,
				Name:      issuingSecretName(certName),
				Labels:    map[string]string{UpstreamUIDLabel: string(matching.UID)},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{corev1.TLSCertKey: crt, corev1.TLSPrivateKeyKey: key},
		})).To(Succeed())
		Eventually(getFrom(k8sClientD, matching)).Should(hasCondition(certificatesv1alpha1.ConditionReady, metav1.ConditionTrue, "Issued"))
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: domainNamespaceD, Name: certName}, &corev1.Secret{})).To(Succeed())

		Expect(k8sClientD.Delete(ctx, matching)).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClientD.Get(ctx, client.ObjectKeyFromObject(matching), &certificatesv1alpha1.TLSCertificate{}))
		}).Should(BeTrue())
		Expect(apierrors.IsNotFound(certificateIn(domainNamespaceD, certName)())).To(BeTrue())
		for _, name := range []string{certName, issuingSecretName(certName)} {
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{Namespace: domainNamespaceD, Name: name}, &corev1.Secret{}))).To(BeTrue(), name)
		}
	})

	It("keeps another project's certificate for a name beneath the suffix out of the namespace", func() {
		tc := newTLSCertificate(newProjectNamespace(k8sClientB), "other", certificatesv1alpha1.IssuanceModeAuto, "d.edge.example.com")
		Expect(k8sClientB.Create(ctx, tc)).To(Succeed())
		onlyIn(serviceNamespace, certNameFor(tc))
	})

	It("never sees a name in another spelling, because the API refuses it", func() {
		ns := newProjectNamespace(k8sClientD)
		for _, name := range []certificatesv1alpha1.DNSName{"a.EDGE.example.com", "a.edge.example.com."} {
			Expect(apierrors.IsInvalid(k8sClientD.Create(ctx, newTLSCertificate(ns, "spelling", certificatesv1alpha1.IssuanceModeAuto, name)))).To(BeTrue(), string(name))
		}
	})
})

const (
	placeShared  = "certificates-system"
	placeProject = "certificates-project-a"
	placeDomain  = "certificates-edge"
)

var placeSuffix = DomainNamespace{Project: "project-a", Suffix: "edge.example.com", Namespace: placeDomain}

// placement drives the reconciler for one certificate of project-a. fail makes
// reads of a namespace fail, and hidden keeps an object from cached reads
// only.
type placement struct {
	t       *testing.T
	service client.Client
	r       *TLSCertificateReconciler
	project client.Client
	tc      *certificatesv1alpha1.TLSCertificate
	name    string
	issued  int
	fail    string
	hidden  string
}

// liveReader reads past the cache.
type liveReader struct {
	manager.Manager
	client client.Client
	live   client.Reader
}

func (m liveReader) GetClient() client.Client    { return m.client }
func (m liveReader) GetAPIReader() client.Reader { return m.live }

func newPlacement(t *testing.T, domains ...DomainNamespace) *placement {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(scheme), cmv1.AddToScheme(scheme), acmev1.AddToScheme(scheme), certificatesv1alpha1.AddToScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	tc := &certificatesv1alpha1.TLSCertificate{
		ObjectMeta: metav1.ObjectMeta{Name: "endpoint", Namespace: "default", UID: "place-uid", Finalizers: []string{tlsCertificateFinalizer}},
		Spec:       certificatesv1alpha1.TLSCertificateSpec{DNSNames: []certificatesv1alpha1.DNSName{"a.edge.example.com"}, Issuance: certificatesv1alpha1.IssuanceModeHTTP01},
	}
	p := &placement{t: t, tc: tc, name: certificatesv1alpha1.StoredSecretName(tc.UID)}
	p.project = fake.NewClientBuilder().WithScheme(scheme).WithObjects(tc.DeepCopy()).Build()
	store := fake.NewClientBuilder().WithScheme(scheme).Build()
	get := func(cached bool) interceptor.Funcs {
		return interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if p.fail != "" && key.Namespace == p.fail {
				return errors.New("unreachable")
			}
			if cached && p.hidden != "" && key.Namespace == p.hidden {
				return apierrors.NewNotFound(corev1.Resource("configmaps"), key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		}}
	}
	p.service = store
	p.r = &TLSCertificateReconciler{
		mgr:                  localOnlyManager{local: liveReader{client: interceptor.NewClient(store, get(true)), live: interceptor.NewClient(store, get(false))}},
		CertificateNamespace: placeShared,
		HTTP01ClusterIssuer:  "http01",
		DomainNamespaces:     domains,
	}
	return p
}

// newStored returns a certificate that was issued and stored in the shared
// namespace before any domain namespace was configured.
func newStored(t *testing.T) (*placement, string) {
	t.Helper()
	p := newPlacement(t)
	p.reconcile()
	revision := p.issue(placeShared)
	p.reconcile()
	p.ready(revision)
	return p, revision
}

func (p *placement) tryReconcile() error {
	_, err := p.r.computeStatus(context.Background(), clientOnlyManager{client: p.project}, "project-a", p.tc, p.name)
	return err
}

func (p *placement) reconcile() {
	p.t.Helper()
	if err := p.tryReconcile(); err != nil {
		p.t.Fatal(err)
	}
}

// issue writes the Secret cert-manager would write, each time a later
// certificate, and returns its revision.
func (p *placement) issue(namespace string) string {
	p.t.Helper()
	p.issued++
	secret := managedIssuedSecretAt(p.t, issuingSecretName(p.name), namespace, p.tc, time.Now().Add(time.Duration(p.issued-20)*time.Hour))
	if err := p.service.Delete(context.Background(), secret.DeepCopy()); client.IgnoreNotFound(err) != nil {
		p.t.Fatal(err)
	}
	if err := p.service.Create(context.Background(), secret); err != nil {
		p.t.Fatal(err)
	}
	leaf, err := parseLeaf(secret.Data[corev1.TLSCertKey])
	if err != nil {
		p.t.Fatal(err)
	}
	return certificatesv1alpha1.CertificateRevision(leaf.Raw)
}

func (p *placement) mark(namespace, to string) {
	p.t.Helper()
	var anchor corev1.ConfigMap
	if err := p.service.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: p.name}, &anchor); err != nil {
		p.t.Fatal(err)
	}
	if anchor.Annotations == nil {
		anchor.Annotations = map[string]string{}
	}
	anchor.Annotations[MoveToAnnotation] = to
	if err := p.service.Update(context.Background(), &anchor); err != nil {
		p.t.Fatal(err)
	}
}

func (p *placement) ready(revision string) {
	p.t.Helper()
	c := condition(p.tc, certificatesv1alpha1.ConditionReady)
	if c == nil || c.Status != metav1.ConditionTrue || p.tc.Status.CertificateRevision != revision {
		p.t.Fatalf("want ready with revision %.8s, got %.8s, %+v", revision, p.tc.Status.CertificateRevision, c)
	}
}

// holds checks what namespace holds, as any of "certificate issuing stored
// anchor", or "" for nothing.
func (p *placement) holds(namespace, want string) {
	p.t.Helper()
	var got []string
	for _, c := range []struct {
		kind, name string
		obj        client.Object
	}{
		{"certificate", p.name, &cmv1.Certificate{}},
		{"issuing", issuingSecretName(p.name), &corev1.Secret{}},
		{"stored", p.name, &corev1.Secret{}},
		{"anchor", p.name, &corev1.ConfigMap{}},
	} {
		err := p.service.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: c.name}, c.obj)
		if client.IgnoreNotFound(err) != nil {
			p.t.Fatal(err)
		}
		if err == nil {
			got = append(got, c.kind)
		}
	}
	if s := strings.Join(got, " "); s != want {
		p.t.Fatalf("%s holds %q, want %q", namespace, s, want)
	}
}

const everything = "certificate issuing stored anchor"

func TestPlacementKeepsAnExistingCertificateWhereItIs(t *testing.T) {
	p, first := newStored(t)
	p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
	p.reconcile()
	p.ready(first)
	p.holds(placeShared, everything)
	p.holds(placeDomain, "")

	renewed := p.issue(placeShared)
	p.reconcile()
	p.ready(renewed)

	p.r.DeniedDomainSuffixes = []string{"example.com"}
	p.reconcile()
	p.holds(placeShared, "issuing stored anchor")
	p.r.DeniedDomainSuffixes = nil
	p.reconcile()
	p.ready(renewed)
	p.holds(placeShared, everything)
	p.holds(placeDomain, "")
}

func TestPlacementKeepsACertificateInItsDomainWhenTheSuffixChanges(t *testing.T) {
	p := newPlacement(t, placeSuffix)
	p.reconcile()
	revision := p.issue(placeDomain)
	p.reconcile()
	p.ready(revision)

	p.r.DomainNamespaces = []DomainNamespace{{Project: "project-a", Suffix: "eu.edge.example.com", Namespace: placeDomain}}
	p.reconcile()
	p.ready(revision)
	p.holds(placeDomain, everything)
	p.holds(placeShared, "")
}

func TestPlacementDeletionFollowsTheCertificate(t *testing.T) {
	p, _ := newStored(t)
	p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
	p.mark(placeShared, placeDomain)
	p.reconcile()
	p.holds(placeShared, "issuing stored anchor")
	p.holds(placeDomain, "certificate anchor")
	if err := p.r.finalize(context.Background(), clientOnlyManager{client: p.project}, "project-a", p.tc, p.name); err != nil {
		t.Fatal(err)
	}
	p.holds(placeShared, "")
	p.holds(placeDomain, "")
}

func TestPlacementMovesOneMarkedCertificateAndBack(t *testing.T) {
	p, _ := newStored(t)
	p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
	p.mark(placeShared, placeDomain)

	p.reconcile()
	p.holds(placeShared, "issuing stored anchor")
	p.holds(placeDomain, "certificate anchor")

	// A refusal in the middle does not strand it.
	p.r.DeniedDomainSuffixes = []string{"example.com"}
	p.reconcile()
	p.r.DeniedDomainSuffixes = nil
	p.reconcile()
	p.holds(placeShared, "issuing stored anchor")
	p.holds(placeDomain, "certificate anchor")

	moved := p.issue(placeDomain)
	p.reconcile()
	p.ready(moved)
	p.holds(placeShared, "")
	p.holds(placeDomain, everything)

	p.mark(placeDomain, placeShared)
	p.reconcile()
	p.holds(placeDomain, "issuing stored anchor")
	back := p.issue(placeShared)
	for range 3 {
		p.reconcile()
		p.ready(back)
	}
	p.holds(placeShared, everything)
	p.holds(placeDomain, "")
}

func TestPlacementTurnsAMoveAround(t *testing.T) {
	p, first := newStored(t)
	p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
	p.mark(placeShared, placeDomain)
	p.reconcile()
	p.mark(placeDomain, placeShared)
	for range 3 {
		p.reconcile()
		p.ready(first)
	}
	p.holds(placeShared, everything)
	p.holds(placeDomain, "")
}

func TestPlacementResumesAnInterruptedCleanUp(t *testing.T) {
	p, _ := newStored(t)
	p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
	p.mark(placeShared, placeDomain)
	p.reconcile()
	moved := p.issue(placeDomain)
	if err := p.service.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: placeShared, Name: p.name}}); err != nil {
		t.Fatal(err)
	}
	p.reconcile()
	p.ready(moved)
	p.holds(placeShared, "")
}

func TestPlacementIgnoresAMarkerItMayNotFollow(t *testing.T) {
	p, first := newStored(t)
	p.r.DomainNamespaces = []DomainNamespace{placeSuffix, {Project: "project-b", Suffix: "edge.example.com", Namespace: "certificates-project-b"}}

	p.tc.Annotations = map[string]string{MoveToAnnotation: placeDomain}
	p.reconcile()
	p.ready(first)
	p.holds(placeDomain, "")

	for _, to := range []string{"certificates-project-b", "elsewhere", placeShared} {
		p.mark(placeShared, to)
		p.reconcile()
		p.ready(first)
		p.holds(placeShared, everything)
		p.holds(placeDomain, "")
		p.holds("certificates-project-b", "")
	}
}

func TestPlacementCreatesNothingWhenItCannotTell(t *testing.T) {
	t.Run("domain namespace unreadable", func(t *testing.T) {
		p, _ := newStored(t)
		p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
		p.fail = placeDomain
		if p.tryReconcile() == nil {
			t.Fatal("expected an error")
		}
		p.holds(placeDomain, "")
		p.holds(placeShared, everything)
	})
	t.Run("shared namespace unreadable", func(t *testing.T) {
		p, _ := newStored(t)
		p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
		p.fail = placeShared
		if p.tryReconcile() == nil {
			t.Fatal("expected an error")
		}
		p.holds(placeDomain, "")
	})
	t.Run("cache behind", func(t *testing.T) {
		p, _ := newStored(t)
		p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
		p.hidden = placeShared
		if p.tryReconcile() == nil {
			t.Fatal("expected an error")
		}
		p.holds(placeDomain, "")
	})
	t.Run("cache behind, nothing issued yet", func(t *testing.T) {
		p := newPlacement(t)
		p.reconcile()
		if err := p.service.Delete(context.Background(), &cmv1.Certificate{ObjectMeta: metav1.ObjectMeta{Namespace: placeShared, Name: p.name}}); err != nil {
			t.Fatal(err)
		}
		p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
		p.hidden = placeShared
		if p.tryReconcile() == nil {
			t.Fatal("expected an error")
		}
		p.holds(placeDomain, "")
	})
	t.Run("anchor lost", func(t *testing.T) {
		p, first := newStored(t)
		p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
		if err := p.service.Delete(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: placeShared, Name: p.name}}); err != nil {
			t.Fatal(err)
		}
		p.reconcile()
		p.ready(first)
		p.holds(placeShared, everything)
		p.holds(placeDomain, "")
	})
	t.Run("two domain namespaces", func(t *testing.T) {
		p := newPlacement(t, placeSuffix)
		p.reconcile()
		other := DomainNamespace{Project: "project-a", Suffix: "other.example.com", Namespace: "certificates-other"}
		p.r.DomainNamespaces = append(p.r.DomainNamespaces, other)
		if err := p.service.Create(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: other.Namespace, Name: p.name, Labels: serviceLabels("project-a", p.tc)}}); err != nil {
			t.Fatal(err)
		}
		if p.tryReconcile() == nil {
			t.Fatal("expected an error")
		}
		p.holds(other.Namespace, "anchor")
		p.holds(placeShared, "")
	})
}

// With no domain namespace configured, changing the project mapping does what
// it always did: the certificate is issued again in the project's namespace
// and the old copy is left alone.
func TestPlacementLeavesTheProjectMappingAsItWas(t *testing.T) {
	p, _ := newStored(t)
	p.r.ProjectNamespaces = map[multicluster.ClusterName]string{"project-a": placeProject}
	p.reconcile()
	p.holds(placeShared, everything)
	p.holds(placeProject, "certificate anchor")
	if c := condition(p.tc, certificatesv1alpha1.ConditionReady); c.Status != metav1.ConditionFalse {
		t.Fatalf("got %+v", c)
	}
	revision := p.issue(placeProject)
	p.reconcile()
	p.ready(revision)

	// Handing the same namespace over to a domain keeps everything in place,
	// and the copy left in the shared namespace is not taken for the live one.
	p.r.ProjectNamespaces, p.r.DomainNamespaces = nil, []DomainNamespace{{Project: "project-a", Suffix: "edge.example.com", Namespace: placeProject}}
	p.reconcile()
	p.ready(revision)
	p.holds(placeProject, everything)
	p.holds(placeShared, everything)
}

func TestDomainNamespaceCheckHeld(t *testing.T) {
	check := func(p *placement, d DomainNamespace) error {
		return d.CheckHeld(context.Background(), p.service, p.service)
	}
	p := newPlacement(t, placeSuffix)
	if err := check(p, placeSuffix); err != nil {
		t.Fatalf("empty namespace refused: %v", err)
	}
	p.reconcile()
	p.issue(placeDomain)
	p.reconcile()

	narrower := DomainNamespace{Project: "project-a", Suffix: "eu.edge.example.com", Namespace: placeDomain}
	another := DomainNamespace{Project: "project-b", Suffix: "edge.example.com", Namespace: placeDomain}
	wider := DomainNamespace{Project: "project-a", Suffix: "example.com", Namespace: placeDomain}
	for _, stage := range []string{"issued", "suspended"} {
		if stage == "suspended" {
			p.r.DeniedDomainSuffixes = []string{"example.com"}
			p.reconcile()
			p.holds(placeDomain, "issuing stored anchor")
		}
		for name, d := range map[string]DomainNamespace{"same": placeSuffix, "wider": wider} {
			if err := check(p, d); err != nil {
				t.Errorf("%s, %s: %v", stage, name, err)
			}
		}
		for name, d := range map[string]DomainNamespace{"narrower": narrower, "another project": another} {
			if check(p, d) == nil {
				t.Errorf("%s, %s: accepted a certificate it does not cover", stage, name)
			}
		}
	}
}

// Setting both mappings at once must not hide the shared copy. The project
// mapping moves the certificate as it always did, and no key for it appears
// in the domain namespace.
func TestPlacementSeesTheSharedCopyWhenBothMappingsChange(t *testing.T) {
	p, _ := newStored(t)
	p.r.ProjectNamespaces = map[multicluster.ClusterName]string{"project-a": placeProject}
	p.r.DomainNamespaces = []DomainNamespace{placeSuffix}
	p.reconcile()
	p.holds(placeShared, everything)
	p.holds(placeProject, "certificate anchor")
	p.holds(placeDomain, "")

	if err := p.r.finalize(context.Background(), clientOnlyManager{client: p.project}, "project-a", p.tc, p.name); err != nil {
		t.Fatal(err)
	}
	p.holds(placeShared, "")
	p.holds(placeProject, "")
}
