// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"fmt"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var (
	sharedReader   = CertificateReader{Project: projectB, Suffix: "edge.example.com", Namespace: serviceNamespace, Role: "edge-reader"}
	emptyReader    = CertificateReader{Project: projectB, Suffix: "unused.example.com", Namespace: serviceNamespace, Role: "empty-reader"}
	absentReader   = CertificateReader{Project: projectB, Suffix: "late.example.com", Namespace: serviceNamespace, Role: "late-reader"}
	mappedReader   = CertificateReader{Project: projectD, Suffix: "edge.example.com", Namespace: projectNamespaceD, Role: "edge-reader"}
	separateReader = CertificateReader{Project: projectC, Suffix: "edge.example.com", Namespace: serviceNamespace, Role: "edge-reader"}
	suiteReaders   = []CertificateReader{sharedReader, emptyReader, absentReader, mappedReader}
)

func TestReaderCovers(t *testing.T) {
	reader := CertificateReader{Suffix: "edge.example.com"}
	for name, tt := range map[string]struct {
		names []certificatesv1alpha1.DNSName
		want  bool
	}{
		"beneath":          {[]certificatesv1alpha1.DNSName{"a.edge.example.com"}, true},
		"several labels":   {[]certificatesv1alpha1.DNSName{"a.b.edge.example.com"}, true},
		"wildcard beneath": {[]certificatesv1alpha1.DNSName{"*.edge.example.com", "*.a.edge.example.com"}, true},
		"suffix itself":    {[]certificatesv1alpha1.DNSName{"edge.example.com"}, false},
		"parent wildcard":  {[]certificatesv1alpha1.DNSName{"*.example.com"}, false},
		"no label border":  {[]certificatesv1alpha1.DNSName{"a.notedge.example.com", "notedge.example.com"}, false},
		"suffix as prefix": {[]certificatesv1alpha1.DNSName{"edge.example.com.evil.net"}, false},
		"one other name":   {[]certificatesv1alpha1.DNSName{"a.edge.example.com", "b.example.com"}, false},
		"no names":         {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := reader.covers(tt.names); got != tt.want {
				t.Errorf("covers(%v) = %v, want %v", tt.names, got, tt.want)
			}
		})
	}
}

func TestReaderRulesNeverOmitNames(t *testing.T) {
	if got := readerRules(nil, nil); len(got) != 0 {
		t.Fatalf("no names must give no rules, got %v", got)
	}
	for _, rules := range [][]rbacv1.PolicyRule{
		readerRules([]string{"a"}, nil), readerRules(nil, []string{"b"}), readerRules([]string{"a"}, []string{"b"}),
	} {
		if len(rules) == 0 {
			t.Fatal("names must give a rule")
		}
		for _, rule := range rules {
			if len(rule.ResourceNames) == 0 || len(rule.Verbs) != 1 || rule.Verbs[0] != "get" ||
				len(rule.Resources) != 1 || rule.Resources[0] != "secrets" || len(rule.APIGroups) != 1 || rule.APIGroups[0] != "" {
				t.Errorf("rule grants more than get on named Secrets: %v", rule)
			}
		}
	}
}

func storedName(i int) string { return fmt.Sprintf("tc-%032x", i) }

type fixedReadsCluster struct {
	cluster.Cluster
	cached client.Client
	direct client.Reader
}

func (c fixedReadsCluster) GetClient() client.Client    { return c.cached }
func (c fixedReadsCluster) GetAPIReader() client.Reader { return c.direct }

type emptyCacheClient struct{ client.Client }

func (emptyCacheClient) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	return apierrors.NewNotFound(corev1.Resource("secrets"), key.Name)
}

type stubManager struct {
	mcmanager.Manager
	project cluster.Cluster
	err     error
}

func (m stubManager) GetCluster(context.Context, multicluster.ClusterName) (cluster.Cluster, error) {
	return m.project, m.err
}

var _ = Describe("Domain certificate readers", func() {
	emptyRole := func(c client.Client, reader CertificateReader, rules ...rbacv1.PolicyRule) *rbacv1.Role {
		role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: reader.Namespace, Name: reader.Role}, Rules: rules}
		Expect(c.Create(ctx, role)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(c.Delete(ctx, role))).To(Succeed()) })
		return role
	}

	userClient := func(env *envtest.Environment, base *rest.Config, admin client.Client, user, namespace, role string) client.Client {
		added, err := env.AddUser(envtest.User{Name: user}, base)
		Expect(err).NotTo(HaveOccurred())
		binding := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: user},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}},
		}
		Expect(admin.Create(ctx, binding)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(admin.Delete(ctx, binding))).To(Succeed()) })
		c, err := client.New(added.Config(), client.Options{Scheme: scheme})
		Expect(err).NotTo(HaveOccurred())
		return c
	}

	issue := func(c client.Client, namespace string, tc *certificatesv1alpha1.TLSCertificate, names ...string) {
		crt, key := selfSignedPEM(time.Now().Add(90*24*time.Hour), names...)
		Expect(c.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: namespace, Name: issuingSecretName(certNameFor(tc)),
				Labels: map[string]string{UpstreamUIDLabel: string(tc.UID)},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{corev1.TLSCertKey: crt, corev1.TLSPrivateKeyKey: key},
		})).To(Succeed())
	}

	read := func(c client.Client, namespace, name string) func() string {
		return func() string {
			err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &corev1.Secret{})
			if err == nil {
				return "read"
			}
			return string(apierrors.ReasonForError(err))
		}
	}
	const forbidden, notFound = string(metav1.StatusReasonForbidden), string(metav1.StatusReasonNotFound)

	listed := func(c client.Client, reader CertificateReader) func() []string {
		return func() []string {
			var role rbacv1.Role
			if err := c.Get(ctx, types.NamespacedName{Namespace: reader.Namespace, Name: reader.Role}, &role); err != nil {
				return []string{err.Error()}
			}
			names := []string{}
			for _, rule := range role.Rules {
				names = append(names, rule.ResourceNames...)
			}
			return names
		}
	}

	It("lets a reader get one project's keys beneath a domain and no others", func() {
		role := emptyRole(k8sClient, sharedReader)
		reader := userClient(testEnv, cfg, k8sClient, "shared-reader", serviceNamespace, sharedReader.Role)
		ns, nsA := newProjectNamespace(k8sClientB), newProjectNamespace(k8sClient)

		create := func(c client.Client, namespace, name string, dnsNames ...certificatesv1alpha1.DNSName) *certificatesv1alpha1.TLSCertificate {
			tc := newTLSCertificate(namespace, name, certificatesv1alpha1.IssuanceModeAuto, dnsNames...)
			Expect(c.Create(ctx, tc)).To(Succeed())
			return tc
		}
		mine := create(k8sClientB, ns, "mine", "a.edge.example.com")
		mixed := create(k8sClientB, ns, "mixed", "b.edge.example.com", "b.example.com")
		other := create(k8sClientB, ns, "other", "c.example.com")
		foreign := create(k8sClient, nsA, "foreign", "d.edge.example.com")

		By("listing the name before the key is stored")
		Eventually(listed(k8sClient, sharedReader)).Should(ConsistOf(certNameFor(mine)))
		Eventually(read(reader, serviceNamespace, certNameFor(mine))).Should(Equal(notFound))

		issue(k8sClient, serviceNamespace, mine, "a.edge.example.com")
		issue(k8sClient, serviceNamespace, mixed, "b.edge.example.com", "b.example.com")
		issue(k8sClient, serviceNamespace, other, "c.example.com")
		issue(k8sClient, serviceNamespace, foreign, "d.edge.example.com")
		for c, tcs := range map[client.Client][]*certificatesv1alpha1.TLSCertificate{k8sClientB: {mine, mixed, other}, k8sClient: {foreign}} {
			for _, tc := range tcs {
				Eventually(getFrom(c, tc)).Should(hasCondition(certificatesv1alpha1.ConditionReady, metav1.ConditionTrue, "Issued"))
			}
		}

		Expect(read(reader, serviceNamespace, certNameFor(mine))()).To(Equal("read"))
		for _, name := range []string{certNameFor(mixed), certNameFor(other), certNameFor(foreign), issuingSecretName(certNameFor(mine))} {
			Consistently(read(reader, serviceNamespace, name), "1500ms", "300ms").Should(Equal(forbidden))
		}
		Expect(apierrors.IsForbidden(reader.List(ctx, &corev1.SecretList{}, client.InNamespace(serviceNamespace)))).To(BeTrue())

		By("removing a name nobody requested")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(role), role)).To(Succeed())
		role.Rules[0].ResourceNames = append(role.Rules[0].ResourceNames, certNameFor(foreign))
		Expect(k8sClient.Update(ctx, role)).To(Succeed())
		Eventually(listed(k8sClient, sharedReader)).Should(ConsistOf(certNameFor(mine)))

		By("restoring the rules after something else reset them")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(role), role)).To(Succeed())
		role.Rules = nil
		Expect(k8sClient.Update(ctx, role)).To(Succeed())
		Eventually(listed(k8sClient, sharedReader)).Should(ConsistOf(certNameFor(mine)))

		By("answering NotFound, not Forbidden, once the certificate is deleted")
		Expect(k8sClientB.Delete(ctx, mine)).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClientB.Get(ctx, client.ObjectKeyFromObject(mine), &certificatesv1alpha1.TLSCertificate{}))
		}).Should(BeTrue())
		Consistently(read(reader, serviceNamespace, certNameFor(mine)), "2500ms", "200ms").Should(Equal(notFound))
	})

	gauge := func(name string, reader CertificateReader) func(Gomega) float64 {
		return func(g Gomega) float64 {
			families, err := metrics.Registry.Gather()
			g.Expect(err).NotTo(HaveOccurred())
			for _, family := range families {
				if family.GetName() != name {
					continue
				}
				for _, metric := range family.GetMetric() {
					labels := map[string]string{}
					for _, label := range metric.GetLabel() {
						labels[label.GetName()] = label.GetValue()
					}
					if labels["namespace"] == reader.Namespace && labels["role"] == reader.Role {
						return metric.GetGauge().GetValue()
					}
				}
			}
			return -1
		}
	}

	It("grants nothing when no certificate matches", func() {
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: serviceNamespace, Name: "tc-unrelated"}}
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, secret)).To(Succeed()) })

		By("showing that a rule without names grants every Secret")
		open := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: serviceNamespace, Name: "open"},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: []string{}}},
		}
		Expect(k8sClient.Create(ctx, open)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, open)).To(Succeed()) })
		Eventually(read(userClient(testEnv, cfg, k8sClient, "open-reader", serviceNamespace, "open"), serviceNamespace, secret.Name)).Should(Equal("read"))

		emptyRole(k8sClient, emptyReader)
		reader := userClient(testEnv, cfg, k8sClient, "no-match-reader", serviceNamespace, emptyReader.Role)
		Eventually(func(g Gomega) {
			var role rbacv1.Role
			g.Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: serviceNamespace, Name: emptyReader.Role}, &role)).To(Succeed())
			g.Expect(role.Rules).To(BeEmpty())
		}).Should(Succeed())
		Eventually(gauge("certificates_reader_role_synced", emptyReader)).Should(Equal(1.0))
		Consistently(read(reader, serviceNamespace, secret.Name), "1500ms", "300ms").Should(Equal(forbidden))
	})

	It("issues as usual while the Role cannot be written, and reports it", func() {
		synced := gauge("certificates_reader_role_synced", absentReader)
		tc := newTLSCertificate(newProjectNamespace(k8sClientB), "late", certificatesv1alpha1.IssuanceModeAuto, "a.late.example.com")
		Expect(k8sClientB.Create(ctx, tc)).To(Succeed())
		issue(k8sClient, serviceNamespace, tc, "a.late.example.com")
		Eventually(getFrom(k8sClientB, tc)).Should(hasCondition(certificatesv1alpha1.ConditionReady, metav1.ConditionTrue, "Issued"))
		Eventually(synced).Should(BeZero())

		emptyRole(k8sClient, absentReader)
		Eventually(listed(k8sClient, absentReader)).Should(ConsistOf(certNameFor(tc)))
		Eventually(synced).Should(Equal(1.0))
		Eventually(gauge("certificates_reader_role_names", absentReader)).Should(Equal(1.0))
	})

	It("keeps the Role in the project's own namespace", func() {
		emptyRole(k8sClient, mappedReader)
		tc := newTLSCertificate(newProjectNamespace(k8sClientD), "mapped", certificatesv1alpha1.IssuanceModeAuto, "a.edge.example.com")
		Expect(k8sClientD.Create(ctx, tc)).To(Succeed())
		Eventually(listed(k8sClient, mappedReader)).Should(ConsistOf(certNameFor(tc)))
	})

	It("writes the Role on the separate cert-manager cluster", func() {
		emptyRole(certManagerCl, separateReader)
		emptyRole(k8sClientC, separateReader)
		tc := newTLSCertificate(newProjectNamespace(k8sClientC), "separate", certificatesv1alpha1.IssuanceModeAuto, "a.edge.example.com")
		Expect(k8sClientC.Create(ctx, tc)).To(Succeed())
		Eventually(listed(certManagerCl, separateReader)).Should(ConsistOf(certNameFor(tc)))
		Expect(listed(k8sClientC, separateReader)()).To(BeEmpty())
	})

	It("leaves the Role alone when the project cannot be listed", func() {
		reader := CertificateReader{Project: "away", Suffix: "edge.example.com", Namespace: serviceNamespace, Role: "away-reader"}
		emptyRole(certManagerCl, reader, readerRules([]string{storedName(1)}, nil)...)
		Expect(listed(certManagerCl, reader)()).To(ConsistOf(storedName(1)))

		down, err := cluster.New(&rest.Config{Host: "127.0.0.1:1"}, func(o *cluster.Options) { o.Scheme = scheme })
		Expect(err).NotTo(HaveOccurred())
		for _, mgr := range []stubManager{{err: multicluster.ErrClusterNotFound}, {project: down}} {
			r := &CertificateReaderReconciler{Readers: []CertificateReader{reader}, CertManager: certManagerSetup, mgr: mgr}
			Expect(r.sync(ctx, reader)).NotTo(Succeed())
			Expect(listed(certManagerCl, reader)()).To(ConsistOf(storedName(1)))
		}
	})

	It("keeps deleted names in order and only so many of them", func() {
		reader := CertificateReader{Project: projectC, Suffix: "gone.example.com", Namespace: serviceNamespace, Role: "gone-reader"}
		names := make([]string, maxRetiredNames+1)
		for i := range names {
			names[i] = storedName(i)
		}
		emptyRole(certManagerCl, reader, readerRules(names[maxRetiredNames:], names[:maxRetiredNames])...)
		r := &CertificateReaderReconciler{CertManager: certManagerSetup, mgr: certManagerMgr}
		Expect(r.sync(ctx, reader)).To(Succeed())
		Expect(listed(certManagerCl, reader)()).To(Equal(names[1:]))
	})

	It("follows the project while its cache is out of date", func() {
		reader := CertificateReader{Project: projectC, Suffix: "stale.example.com", Namespace: serviceNamespace, Role: "stale-reader"}
		emptyRole(certManagerCl, reader)
		tc := newTLSCertificate(newProjectNamespace(k8sClientC), "stale", certificatesv1alpha1.IssuanceModeAuto, "a.stale.example.com")
		Expect(k8sClientC.Create(ctx, tc)).To(Succeed())
		stale := fixedReadsCluster{cached: fake.NewClientBuilder().WithScheme(scheme).Build(), direct: k8sClientC}
		r := &CertificateReaderReconciler{CertManager: certManagerSetup, mgr: stubManager{project: stale}}
		Expect(r.sync(ctx, reader)).To(Succeed())
		Expect(listed(certManagerCl, reader)()).To(ConsistOf(certNameFor(tc)))
	})

	It("does not grant a key whose certificate is gone, and lists its name once the key is gone too", func() {
		reader := CertificateReader{Project: projectC, Suffix: "orphan.example.com", Namespace: serviceNamespace, Role: "orphan-reader"}
		store := func(name string) *corev1.Secret {
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: serviceNamespace, Name: name}}
			Expect(certManagerCl.Create(ctx, secret)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(certManagerCl.Delete(ctx, secret))).To(Succeed()) })
			Eventually(func() error {
				return certManagerSetup.GetClient().Get(ctx, client.ObjectKeyFromObject(secret), &corev1.Secret{})
			}).Should(Succeed())
			return secret
		}
		syncWith := func(mgr mcmanager.Manager) error {
			return (&CertificateReaderReconciler{CertManager: certManagerSetup, mgr: mgr}).sync(ctx, reader)
		}
		tc := newTLSCertificate(newProjectNamespace(k8sClientC), "orphan", certificatesv1alpha1.IssuanceModeAuto, "a.orphan.example.com")
		Expect(k8sClientC.Create(ctx, tc)).To(Succeed())
		live, first, second := certNameFor(tc), storedName(0xa1), storedName(0xa2)
		store(live)
		firstSecret, secondSecret := store(first), store(second)
		emptyRole(certManagerCl, reader, readerRules([]string{first, second, live}, nil)...)

		By("withdrawing every name while the project answers with an empty list")
		nothing := fake.NewClientBuilder().WithScheme(scheme).Build()
		Expect(syncWith(stubManager{project: fixedReadsCluster{cached: nothing, direct: nothing}})).To(Succeed())
		Expect(listed(certManagerCl, reader)()).To(BeEmpty())

		By("granting the certificates that come back")
		Expect(syncWith(certManagerMgr)).To(Succeed())
		Expect(listed(certManagerCl, reader)()).To(ConsistOf(live))

		By("listing an orphan's name after its key is deleted")
		Expect(certManagerCl.Delete(ctx, firstSecret)).To(Succeed())
		Expect(syncWith(certManagerMgr)).To(Succeed())
		Expect(listed(certManagerCl, reader)()).To(Equal([]string{live, first}))

		By("doing so when the project is gone, and keeping the rest")
		Expect(certManagerCl.Delete(ctx, secondSecret)).To(Succeed())
		Expect(syncWith(stubManager{err: multicluster.ErrClusterNotFound})).NotTo(Succeed())
		Expect(listed(certManagerCl, reader)()).To(Equal([]string{live, first, second}))
	})

	It("does not grant an orphaned key that the cache misses", func() {
		reader := CertificateReader{Project: projectC, Suffix: "missed.example.com", Namespace: serviceNamespace, Role: "missed-reader"}
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: serviceNamespace, Name: storedName(0xb1)}}
		Expect(certManagerCl.Create(ctx, secret)).To(Succeed())
		DeferCleanup(func() { Expect(certManagerCl.Delete(ctx, secret)).To(Succeed()) })
		emptyRole(certManagerCl, reader, readerRules([]string{secret.Name}, nil)...)
		stale := fixedReadsCluster{cached: emptyCacheClient{certManagerCl}, direct: certManagerCl}
		Expect((&CertificateReaderReconciler{CertManager: stale, mgr: certManagerMgr}).sync(ctx, reader)).To(Succeed())
		Expect(listed(certManagerCl, reader)()).To(BeEmpty())
	})

	It("does not list a requested certificate outside the suffix, even without a key", func() {
		reader := CertificateReader{Project: projectC, Suffix: "narrow.example.com", Namespace: serviceNamespace, Role: "narrow-reader"}
		tc := newTLSCertificate(newProjectNamespace(k8sClientC), "outside", certificatesv1alpha1.IssuanceModeAuto, "a.wide.example.com")
		Expect(k8sClientC.Create(ctx, tc)).To(Succeed())
		emptyRole(certManagerCl, reader, readerRules([]string{certNameFor(tc)}, nil)...)
		Expect((&CertificateReaderReconciler{CertManager: certManagerSetup, mgr: certManagerMgr}).sync(ctx, reader)).To(Succeed())
		Expect(listed(certManagerCl, reader)()).To(BeEmpty())
	})

	It("refuses a Role that holds anything but get on named Secrets", func() {
		named := readerRules([]string{storedName(1)}, nil)[0]
		for i, change := range []func(*rbacv1.PolicyRule){
			func(rule *rbacv1.PolicyRule) { rule.ResourceNames = nil },
			func(rule *rbacv1.PolicyRule) { rule.Verbs = []string{"get", "list"} },
			func(rule *rbacv1.PolicyRule) { rule.Verbs = []string{"delete"} },
			func(rule *rbacv1.PolicyRule) { rule.Resources = []string{"configmaps"} },
			func(rule *rbacv1.PolicyRule) { rule.APIGroups = []string{"apps"} },
		} {
			reader := CertificateReader{Project: projectC, Suffix: "refused.example.com", Namespace: serviceNamespace, Role: fmt.Sprintf("refused-%d", i)}
			rule := *named.DeepCopy()
			change(&rule)
			role := emptyRole(certManagerCl, reader, named, rule)
			before := role.DeepCopy()
			r := &CertificateReaderReconciler{Readers: []CertificateReader{reader}, CertManager: certManagerSetup, mgr: certManagerMgr}
			_, err := r.Reconcile(ctx, reader.request())
			Expect(err).NotTo(HaveOccurred())
			Expect(gauge("certificates_reader_role_synced", reader)(Default)).To(BeZero())
			Expect(certManagerCl.Get(ctx, client.ObjectKeyFromObject(role), role)).To(Succeed())
			Expect(role.Rules).To(Equal(before.Rules))
		}
	})

	It("looks up stored keys across several pages", func() {
		ns := newProjectNamespace(certManagerCl)
		names := make([]string, 1100)
		for i := range names {
			names[i] = storedName(i)
			Expect(certManagerCl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: names[i]}})).To(Succeed())
		}
		found, err := storedAmong(ctx, certManagerCl, ns, []string{names[0], names[700], names[1099], storedName(5000)})
		Expect(err).NotTo(HaveOccurred())
		for name, want := range map[string]bool{names[0]: true, names[700]: true, names[1099]: true, storedName(5000): false} {
			Expect(found[name]).To(Equal(want), name)
		}
	})

	It("drops names the service does not give to stored keys", func() {
		reader := CertificateReader{Project: projectC, Suffix: "form.example.com", Namespace: serviceNamespace, Role: "form-reader"}
		emptyRole(certManagerCl, reader, readerRules([]string{"database", "tc-short", storedName(7) + "-issuing", storedName(7)}, nil)...)
		Expect((&CertificateReaderReconciler{CertManager: certManagerSetup, mgr: certManagerMgr}).sync(ctx, reader)).To(Succeed())
		Expect(listed(certManagerCl, reader)()).To(ConsistOf(storedName(7)))
	})

	It("needs only the documented rights, and they reach no other Role", func() {
		reader := CertificateReader{Project: projectC, Suffix: "rights.example.com", Namespace: serviceNamespace, Role: "rights-reader"}
		role := emptyRole(certManagerCl, reader)
		other := emptyRole(certManagerCl, CertificateReader{Namespace: serviceNamespace, Role: "other-role"})
		secrets := rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}}
		emptyRole(certManagerCl, CertificateReader{Namespace: serviceNamespace, Role: "service"}, secrets, rbacv1.PolicyRule{
			APIGroups: []string{rbacv1.GroupName}, Resources: []string{"roles"}, ResourceNames: []string{reader.Role}, Verbs: []string{"get", "update"},
		})
		userClient(testEnvCM, cfgCM, certManagerCl, "certificate-service", serviceNamespace, "service")
		added, err := testEnvCM.AddUser(envtest.User{Name: "certificate-service"}, cfgCM)
		Expect(err).NotTo(HaveOccurred())
		limited, err := cluster.New(added.Config(), func(o *cluster.Options) {
			o.Scheme = scheme
			o.Cache.DefaultNamespaces = map[string]cache.Config{serviceNamespace: {}}
		})
		Expect(err).NotTo(HaveOccurred())
		go func() {
			defer GinkgoRecover()
			Expect(limited.Start(ctx)).To(Succeed())
		}()

		tc := newTLSCertificate(newProjectNamespace(k8sClientC), "rights", certificatesv1alpha1.IssuanceModeAuto, "a.rights.example.com")
		Expect(k8sClientC.Create(ctx, tc)).To(Succeed())
		r := &CertificateReaderReconciler{CertManager: limited, mgr: certManagerMgr}
		Eventually(func(g Gomega) {
			g.Expect(r.sync(ctx, reader)).To(Succeed())
			g.Expect(listed(certManagerCl, reader)()).To(ConsistOf(certNameFor(tc)))
		}).Should(Succeed())

		c := limited.GetClient()
		other.Rules = readerRules([]string{storedName(1)}, nil)
		Expect(apierrors.IsForbidden(c.Update(ctx, other))).To(BeTrue())
		Expect(certManagerCl.Get(ctx, client.ObjectKeyFromObject(role), role)).To(Succeed())
		role.Rules = []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}
		Expect(apierrors.IsForbidden(c.Update(ctx, role))).To(BeTrue())
	})
})
