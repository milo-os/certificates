// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"maps"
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
	"sigs.k8s.io/controller-runtime/pkg/cluster"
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

// projectManager serves one project control plane next to the local manager.
type projectManager struct {
	localOnlyManager
	project client.Client
}

func (m projectManager) GetCluster(context.Context, multicluster.ClusterName) (cluster.Cluster, error) {
	return projectCluster{client: m.project}, nil
}

type projectCluster struct {
	cluster.Cluster
	client client.Client
}

func (c projectCluster) GetAPIReader() client.Reader { return c.client }

// domainMove is a certificate issued and stored before a domain namespace
// applied to it.
type domainMove struct {
	t             *testing.T
	service       client.Client
	project       client.Client
	reconciler    *TLSCertificateReconciler
	tc            *certificatesv1alpha1.TLSCertificate
	name          string
	firstRevision string
	issued        int
	// deny makes every write to this namespace fail.
	deny string
}

const (
	moveShared = "certificates-system"
	moveDomain = "certificates-edge"
)

func newDomainMove(t *testing.T) *domainMove {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(scheme), cmv1.AddToScheme(scheme), acmev1.AddToScheme(scheme), certificatesv1alpha1.AddToScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	tc := &certificatesv1alpha1.TLSCertificate{
		ObjectMeta: metav1.ObjectMeta{Name: "endpoint", Namespace: "default", UID: "move-uid", Finalizers: []string{tlsCertificateFinalizer}},
		Spec:       certificatesv1alpha1.TLSCertificateSpec{DNSNames: []certificatesv1alpha1.DNSName{"a.edge.example.com"}, Issuance: certificatesv1alpha1.IssuanceModeHTTP01},
	}
	m := &domainMove{
		t:       t,
		project: fake.NewClientBuilder().WithScheme(scheme).WithObjects(tc.DeepCopy()).Build(),
		tc:      tc,
		name:    certificatesv1alpha1.StoredSecretName(tc.UID),
	}
	m.service = fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if m.deny != "" && obj.GetNamespace() == m.deny {
				return errors.New("forbidden")
			}
			return c.Create(ctx, obj, opts...)
		},
	}).Build()
	m.reconciler = &TLSCertificateReconciler{
		mgr:                  localOnlyManager{local: clientOnlyManager{client: m.service}},
		CertificateNamespace: moveShared,
		HTTP01ClusterIssuer:  "http01",
	}
	m.reconcile()
	m.issue(moveShared)
	m.reconcile()
	m.firstRevision = tc.Status.CertificateRevision
	if m.firstRevision == "" {
		t.Fatal("setup: certificate not issued")
	}

	m.reconciler.DomainNamespaces = []DomainNamespace{{Project: "project-a", Suffix: "edge.example.com", Namespace: moveDomain}}
	return m
}

func (m *domainMove) reconcile() {
	m.t.Helper()
	if _, err := m.reconciler.computeStatus(context.Background(), clientOnlyManager{client: m.project}, "project-a", m.tc, m.name); err != nil {
		m.t.Fatal(err)
	}
}

// issue writes the Secret cert-manager would write in namespace, replacing any
// earlier one, and returns its revision. Each call issues a later certificate.
func (m *domainMove) issue(namespace string) string {
	m.t.Helper()
	m.issued++
	secret := managedIssuedSecretAt(m.t, issuingSecretName(m.name), namespace, m.tc, time.Now().Add(time.Duration(m.issued-20)*time.Hour))
	if err := m.service.Delete(context.Background(), secret.DeepCopy()); client.IgnoreNotFound(err) != nil {
		m.t.Fatal(err)
	}
	if err := m.service.Create(context.Background(), secret); err != nil {
		m.t.Fatal(err)
	}
	return revisionOf(m.t, secret)
}

func revisionOf(t *testing.T, secret *corev1.Secret) string {
	t.Helper()
	leaf, err := parseLeaf(secret.Data[corev1.TLSCertKey])
	if err != nil {
		t.Fatal(err)
	}
	return certificatesv1alpha1.CertificateRevision(leaf.Raw)
}

func (m *domainMove) assertStored(namespace, revision string) {
	m.t.Helper()
	var stored corev1.Secret
	if !m.exists(namespace, m.name, &stored) {
		m.t.Fatalf("no stored Secret in %s", namespace)
	}
	if got := revisionOf(m.t, &stored); got != revision {
		m.t.Fatalf("stored revision in %s is %q, want %q", namespace, got, revision)
	}
}

// remove deletes every resource of the certificate in namespace, as an
// operator's clean-up does.
func (m *domainMove) remove(namespace string) {
	m.t.Helper()
	if err := deleteServiceResources(context.Background(), m.service, m.service, namespace, m.name); err != nil {
		m.t.Fatal(err)
	}
}

func (m *domainMove) exists(namespace, name string, obj client.Object) bool {
	m.t.Helper()
	err := m.service.Get(context.Background(), types.NamespacedName{Namespace: namespace, Name: name}, obj)
	if client.IgnoreNotFound(err) != nil {
		m.t.Fatal(err)
	}
	return err == nil
}

// assertHeld checks which of the Certificate, issuing Secret, stored Secret
// and anchor exist in namespace.
func (m *domainMove) assertHeld(namespace string, certificate, issuing, stored, anchor bool) {
	m.t.Helper()
	for _, c := range []struct {
		kind string
		name string
		obj  client.Object
		want bool
	}{
		{"Certificate", m.name, &cmv1.Certificate{}, certificate},
		{"issuing Secret", issuingSecretName(m.name), &corev1.Secret{}, issuing},
		{"stored Secret", m.name, &corev1.Secret{}, stored},
		{"anchor", m.name, &corev1.ConfigMap{}, anchor},
	} {
		if got := m.exists(namespace, c.name, c.obj); got != c.want {
			m.t.Errorf("%s in %s: exists=%v, want %v", c.kind, namespace, got, c.want)
		}
	}
}

func (m *domainMove) assertReady(revision string) {
	m.t.Helper()
	ready := condition(m.tc, certificatesv1alpha1.ConditionReady)
	if ready == nil || ready.Status != metav1.ConditionTrue {
		m.t.Fatalf("not ready: %+v", ready)
	}
	if m.tc.Status.CertificateRevision != revision {
		m.t.Fatalf("got revision %q, want %q", m.tc.Status.CertificateRevision, revision)
	}
}

func TestDomainNamespaceMovesAnExistingCertificate(t *testing.T) {
	m := newDomainMove(t)

	m.reconcile()
	m.assertReady(m.firstRevision)
	m.assertHeld(moveShared, true, true, true, true)
	m.assertHeld(moveDomain, true, false, false, true)

	m.issue(moveDomain)
	m.reconcile()
	secondRevision := m.tc.Status.CertificateRevision
	if secondRevision == m.firstRevision {
		t.Fatal("still reports the earlier certificate after the new one was stored")
	}
	m.assertReady(secondRevision)
	m.assertHeld(moveShared, true, true, true, true)
	m.assertHeld(moveDomain, true, true, true, true)

	// The sweeper runs with the same mapping and leaves both copies of a live
	// TLSCertificate alone, well past the grace period.
	now := time.Now()
	sweeper := &OrphanSweeper{
		Manager:              projectManager{localOnlyManager: localOnlyManager{local: clientOnlyManager{client: m.service}}, project: m.project},
		CertificateNamespace: moveShared,
		DomainNamespaces:     m.reconciler.DomainNamespaces,
		GracePeriod:          time.Hour,
		now:                  func() time.Time { return now },
	}
	for range 3 {
		if err := sweeper.Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
		now = now.Add(2 * time.Hour)
	}
	m.assertHeld(moveShared, true, true, true, true)
	m.assertHeld(moveDomain, true, true, true, true)

	// Retiring the namespace goes back to the certificate that was left in
	// place, and empties the retired namespace.
	m.reconciler.DomainNamespaces, m.reconciler.RetiredNamespaces = nil, []string{moveDomain}
	m.reconcile()
	m.assertReady(m.firstRevision)
	m.assertHeld(moveShared, true, true, true, true)
	m.assertHeld(moveDomain, false, false, false, false)
}

func TestDomainNamespaceDeletionRemovesBothCopies(t *testing.T) {
	m := newDomainMove(t)
	m.reconcile()
	m.issue(moveDomain)
	m.reconcile()

	if err := m.reconciler.finalize(context.Background(), clientOnlyManager{client: m.project}, "project-a", m.tc, m.name); err != nil {
		t.Fatal(err)
	}
	m.assertHeld(moveShared, false, false, false, false)
	m.assertHeld(moveDomain, false, false, false, false)
}

func TestDomainNamespaceSuspendsTheEarlierCertificateToo(t *testing.T) {
	m := newDomainMove(t)
	m.reconcile()

	m.reconciler.DeniedDomainSuffixes = []string{"example.com"}
	m.reconcile()
	m.assertHeld(moveShared, false, true, true, true)
	m.assertHeld(moveDomain, false, false, false, true)
}

func TestDomainNamespaceIgnoresAnEarlierSecretOfAnotherCertificate(t *testing.T) {
	m := newDomainMove(t)
	var stored corev1.Secret
	if !m.exists(moveShared, m.name, &stored) {
		t.Fatal("setup: no stored secret")
	}
	stored.Labels[UpstreamUIDLabel] = "someone-else"
	if err := m.service.Update(context.Background(), &stored); err != nil {
		t.Fatal(err)
	}
	m.reconcile()
	if ready := condition(m.tc, certificatesv1alpha1.ConditionReady); ready == nil || ready.Status != metav1.ConditionFalse {
		t.Fatalf("reports a certificate that is not its own: %+v", ready)
	}
}

func TestDomainNamespaceSuspendsTheEarlierCertificateWhenDelegationIsLost(t *testing.T) {
	m := newDomainMove(t)
	m.tc.Spec.Issuance = certificatesv1alpha1.IssuanceModeDNS01
	m.reconciler.DNS01ClusterIssuer = "dns01"
	m.reconciler.DNS01DelegationZone = delegationZone
	m.reconciler.Resolver = &fakeResolver{records: map[string]string{}, transient: map[string]bool{}}
	m.reconciler.SuspendAfterFailures = 2
	m.reconciler.SuspendAfter = time.Nanosecond
	if err := m.project.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: m.tc.Namespace, UID: "namespace-uid"}}); err != nil {
		t.Fatal(err)
	}

	m.reconcile()
	m.assertReady(m.firstRevision)
	m.assertHeld(moveShared, true, true, true, true)

	m.reconcile()
	m.assertReady(m.firstRevision)
	m.assertHeld(moveShared, false, true, true, true)
}

func TestDomainNamespaceReplacingTheProjectMappingKeepsTheCertificate(t *testing.T) {
	m := newDomainMove(t)
	m.reconciler.DomainNamespaces = nil
	m.reconciler.ProjectNamespaces = map[multicluster.ClusterName]string{"project-a": moveDomain}
	m.reconcile()
	m.issue(moveDomain)
	m.reconcile()
	revision := m.tc.Status.CertificateRevision

	m.reconciler.ProjectNamespaces = nil
	m.reconciler.DomainNamespaces = []DomainNamespace{{Project: "project-a", Suffix: "edge.example.com", Namespace: moveDomain}}
	m.reconcile()
	m.assertReady(revision)
	m.assertHeld(moveDomain, true, true, true, true)
}

func TestDomainNamespaceKeepsStoringRenewalsOfTheEarlierCertificate(t *testing.T) {
	m := newDomainMove(t)
	m.reconcile()

	renewed := m.issue(moveShared)
	m.reconcile()
	m.assertStored(moveShared, renewed)
	m.assertReady(renewed)

	moved := m.issue(moveDomain)
	m.reconcile()
	rekeyed := m.issue(moveShared)
	m.reconcile()
	m.assertStored(moveShared, rekeyed)
	m.assertStored(moveDomain, moved)
	m.assertReady(moved)
}

func TestDomainNamespaceDrainsACertificateThatNoLongerMatches(t *testing.T) {
	for name, domains := range map[string][]DomainNamespace{
		"narrower suffix": {{Project: "project-a", Suffix: "eu.edge.example.com", Namespace: moveDomain}},
		"another suffix":  {{Project: "project-a", Suffix: "other.example.com", Namespace: moveDomain}},
		"another project": {{Project: "project-b", Suffix: "edge.example.com", Namespace: moveDomain}},
	} {
		t.Run(name, func(t *testing.T) {
			m := newDomainMove(t)
			m.reconcile()
			moved := m.issue(moveDomain)
			m.reconcile()
			m.remove(moveShared)

			m.reconciler.DomainNamespaces = domains
			m.reconcile()
			m.assertReady(moved)
			m.assertHeld(moveShared, true, false, false, true)
			m.assertHeld(moveDomain, false, true, true, true)

			back := m.issue(moveShared)
			m.reconcile()
			m.assertReady(back)
			m.assertHeld(moveShared, true, true, true, true)
			m.assertHeld(moveDomain, false, false, false, false)
		})
	}
}

func TestDomainNamespaceDeletionReachesANamespaceThatNoLongerMatches(t *testing.T) {
	m := newDomainMove(t)
	m.reconcile()
	m.issue(moveDomain)
	m.reconcile()

	m.reconciler.DomainNamespaces = []DomainNamespace{{Project: "project-b", Suffix: "edge.example.com", Namespace: moveDomain}}
	if err := m.reconciler.finalize(context.Background(), clientOnlyManager{client: m.project}, "project-a", m.tc, m.name); err != nil {
		t.Fatal(err)
	}
	m.assertHeld(moveShared, false, false, false, false)
	m.assertHeld(moveDomain, false, false, false, false)
}

func TestDomainNamespaceSuspendsBeforeItNeedsTheNewNamespace(t *testing.T) {
	m := newDomainMove(t)
	m.deny = moveDomain
	m.reconciler.DeniedDomainSuffixes = []string{"example.com"}
	m.reconcile()
	m.assertHeld(moveShared, false, true, true, true)
	if ready := condition(m.tc, certificatesv1alpha1.ConditionReady); ready == nil || ready.Status != metav1.ConditionFalse {
		t.Fatalf("a refused certificate still reports ready: %+v", ready)
	}
}

func TestDomainNamespaceCarriesTheDelegationHistoryOver(t *testing.T) {
	m := newDomainMove(t)
	history := map[string]string{
		delegationFailuresAnnotation:      "2",
		delegationFailingSinceAnnotation:  time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		delegationLastConfirmedAnnotation: time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339),
	}
	var earlier corev1.ConfigMap
	if !m.exists(moveShared, m.name, &earlier) {
		t.Fatal("setup: no anchor")
	}
	earlier.Annotations = maps.Clone(history)
	if err := m.service.Update(context.Background(), &earlier); err != nil {
		t.Fatal(err)
	}

	m.reconcile()
	var anchor corev1.ConfigMap
	if !m.exists(moveDomain, m.name, &anchor) {
		t.Fatal("no anchor in the new namespace")
	}
	for k, want := range history {
		if got := anchor.Annotations[k]; got != want {
			t.Errorf("%s: got %q, want %q", k, got, want)
		}
	}
}

func TestDomainNamespaceFindsTheEarlierCopyWhenTheProjectMappingChangesToo(t *testing.T) {
	m := newDomainMove(t)
	m.reconciler.ProjectNamespaces = map[multicluster.ClusterName]string{"project-a": "certificates-project-a"}
	m.reconcile()
	m.assertReady(m.firstRevision)
	m.assertHeld(moveShared, true, true, true, true)
}

func TestRetiredNamespaceServesUntilTheCertificateIsStoredElsewhere(t *testing.T) {
	m := newDomainMove(t)
	m.reconcile()
	moved := m.issue(moveDomain)
	m.reconcile()
	m.remove(moveShared)

	m.reconciler.DomainNamespaces, m.reconciler.RetiredNamespaces = nil, []string{moveDomain}
	m.reconcile()
	m.assertReady(moved)
	m.assertHeld(moveShared, true, false, false, true)
	m.assertHeld(moveDomain, false, true, true, true)

	// A Secret that arrives after renewal stopped is not stored.
	m.issue(moveDomain)
	m.reconcile()
	m.assertStored(moveDomain, moved)

	back := m.issue(moveShared)
	m.reconcile()
	m.assertReady(back)
	m.assertHeld(moveDomain, false, false, false, false)
}

func TestRetiredNamespaceIsEmptiedOnDeletion(t *testing.T) {
	m := newDomainMove(t)
	m.reconcile()
	m.issue(moveDomain)
	m.reconcile()

	m.reconciler.DomainNamespaces, m.reconciler.RetiredNamespaces = nil, []string{moveDomain}
	if err := m.reconciler.finalize(context.Background(), clientOnlyManager{client: m.project}, "project-a", m.tc, m.name); err != nil {
		t.Fatal(err)
	}
	m.assertHeld(moveShared, false, false, false, false)
	m.assertHeld(moveDomain, false, false, false, false)
}

func TestDomainNamespaceReplacesAnOutdatedDelegationHistory(t *testing.T) {
	m := newDomainMove(t)
	m.reconcile()
	recent := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	for namespace, at := range map[string]string{
		moveShared: time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339),
		moveDomain: recent,
	} {
		var anchor corev1.ConfigMap
		if !m.exists(namespace, m.name, &anchor) {
			t.Fatalf("setup: no anchor in %s", namespace)
		}
		anchor.Annotations = map[string]string{delegationLastConfirmedAnnotation: at}
		if err := m.service.Update(context.Background(), &anchor); err != nil {
			t.Fatal(err)
		}
	}

	var anchor corev1.ConfigMap
	m.reconcile()
	if !m.exists(moveDomain, m.name, &anchor) || anchor.Annotations[delegationLastConfirmedAnnotation] != recent {
		t.Fatalf("took over an older record: %v", anchor.Annotations)
	}

	m.reconciler.DomainNamespaces, m.reconciler.RetiredNamespaces = nil, []string{moveDomain}
	m.reconcile()
	anchor = corev1.ConfigMap{}
	if !m.exists(moveShared, m.name, &anchor) || anchor.Annotations[delegationLastConfirmedAnnotation] != recent {
		t.Fatalf("kept an outdated record: %v", anchor.Annotations)
	}
}
