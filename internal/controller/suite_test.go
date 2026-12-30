// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	acmev1 "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcclusters "sigs.k8s.io/multicluster-runtime/providers/clusters"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
	"go.miloapis.com/certificates/internal/managedissuance"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	serviceNamespace = "certificates-system"
	http01Issuer     = "letsencrypt-http01"
	dns01Issuer      = "letsencrypt-dns01"
	delegationZone   = "acme-dns.example.net"
	projectA         = "project-a"
	projectB         = "project-b"
	projectC         = "project-c"
	projectE         = "project-e"
	// projectD keeps its service-side resources in projectNamespaceD.
	projectD          = "project-d"
	projectNamespaceD = "certificates-project-d"
)

var (
	cfg        *rest.Config
	k8sClient  client.Client
	k8sClientB client.Client
	k8sClientD client.Client
	testEnv    *envtest.Environment
	testEnvB   *envtest.Environment
	testEnvD   *envtest.Environment
	ctx        context.Context
	cancel     context.CancelFunc
	scheme     = runtime.NewScheme()
	resolver   = &fakeResolver{records: map[string]string{}, transient: map[string]bool{}}
	mcMgr      mcmanager.Manager

	// The slow-recheck controller has hour-long intervals, so only watch
	// events and the post-signal schedule can make it look again.
	testEnvE    *envtest.Environment
	k8sClientE  client.Client
	slowResolver = &fakeResolver{records: map[string]string{}, transient: map[string]bool{}}

	testEnvC         *envtest.Environment
	testEnvCM        *envtest.Environment
	cfgCM            *rest.Config
	k8sClientC       client.Client
	certManagerCl    client.Client
	certManagerMgr   mcmanager.Manager
	certManagerSetup cluster.Cluster
)

type fakeResolver struct {
	mu        sync.Mutex
	records   map[string]string
	transient map[string]bool
	calls     map[string]int
}

// lookups reports how many times host has been looked up.
func (f *fakeResolver) lookups(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[host]
}

func (f *fakeResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	host = strings.TrimSuffix(host, ".")
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[host]++
	if f.transient[host] {
		return "", &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
	}
	if target, ok := f.records[host]; ok {
		return target + ".", nil
	}
	return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f *fakeResolver) set(host, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[host] = target
	delete(f.transient, host)
}

func (f *fakeResolver) remove(host string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.records, host)
	delete(f.transient, host)
}

func (f *fakeResolver) fail(host string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.transient[host] = true
}

func TestControllers(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Controller Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	ctx, cancel = context.WithCancel(context.TODO())
	SetDefaultEventuallyTimeout(15 * time.Second)
	SetDefaultEventuallyPollingInterval(100 * time.Millisecond)

	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(certificatesv1alpha1.AddToScheme(scheme))
	utilruntime.Must(cmv1.AddToScheme(scheme))
	utilruntime.Must(acmev1.AddToScheme(scheme))

	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "base", "crd", "bases"),
			filepath.Join("testdata", "crds"),
		},
		ErrorIfCRDPathMissing: true,
	}

	var err error
	cfg, err = testEnv.Start()
	Expect(err).NotTo(HaveOccurred())

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())

	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: serviceNamespace}})).To(Succeed())
	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: projectNamespaceD}})).To(Succeed())

	testEnvB = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "base", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfgB, err := testEnvB.Start()
	Expect(err).NotTo(HaveOccurred())
	k8sClientB, err = client.New(cfgB, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())

	testEnvD = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "base", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfgD, err := testEnvD.Start()
	Expect(err).NotTo(HaveOccurred())
	k8sClientD, err = client.New(cfgD, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())

	provider := mcclusters.New()
	for name, c := range map[string]*rest.Config{projectA: cfg, projectB: cfgB, projectD: cfgD} {
		cl, err := cluster.New(c, func(o *cluster.Options) { o.Scheme = scheme })
		Expect(err).NotTo(HaveOccurred())
		Expect(provider.Add(ctx, multicluster.ClusterName(name), cl)).To(Succeed())
	}

	ns := map[string]cache.Config{serviceNamespace: {}, projectNamespaceD: {}}
	mcMgr, err = mcmanager.New(cfg, provider, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Cache: cache.Options{ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}:    {Namespaces: ns},
			&corev1.ConfigMap{}: {Namespaces: ns},
			&cmv1.Certificate{}: {Namespaces: ns},
			&acmev1.Order{}:     {Namespaces: ns},
			&acmev1.Challenge{}: {Namespaces: ns},
		}},
	})
	Expect(err).NotTo(HaveOccurred())

	Expect((&TLSCertificateReconciler{
		CertificateNamespace:      serviceNamespace,
		ProjectNamespaces:         map[multicluster.ClusterName]string{projectD: projectNamespaceD},
		HTTP01ClusterIssuer:       http01Issuer,
		DNS01ClusterIssuer:        dns01Issuer,
		DNS01DelegationZone:       delegationZone,
		DeniedDomainSuffixes:      []string{"datumproxy.net"},
		ManagedIssuance:           suiteManagedIssuance(),
		MaxConcurrentReconciles:   2,
		Resolver:                  resolver,
		DelegationRecheckInterval: 200 * time.Millisecond,
		DelegatedRecheckInterval:  200 * time.Millisecond,
		SuspendAfterFailures:      3,
		SuspendAfter:              2 * time.Second,
	}).SetupWithManager(mcMgr)).To(Succeed())
	Expect((&CertificateReaderReconciler{
		Readers:  suiteReaders,
		Interval: time.Second,
		Retry:    200 * time.Millisecond,
	}).SetupWithManager(mcMgr)).To(Succeed())

	go func() {
		defer GinkgoRecover()
		Expect(mcMgr.Start(ctx)).To(Succeed())
	}()

	startSeparateCertManager()
	startSlowRecheckController()
})

func startSlowRecheckController() {
	testEnvE = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "base", "crd", "bases"),
			filepath.Join("testdata", "crds"),
		},
		ErrorIfCRDPathMissing: true,
	}
	cfgE, err := testEnvE.Start()
	Expect(err).NotTo(HaveOccurred())
	k8sClientE, err = client.New(cfgE, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClientE.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: serviceNamespace}})).To(Succeed())

	provider := mcclusters.New()
	cl, err := cluster.New(cfgE, func(o *cluster.Options) { o.Scheme = scheme })
	Expect(err).NotTo(HaveOccurred())
	Expect(provider.Add(ctx, multicluster.ClusterName(projectE), cl)).To(Succeed())

	ns := map[string]cache.Config{serviceNamespace: {}}
	mgr, err := mcmanager.New(cfgE, provider, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Cache: cache.Options{ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}:    {Namespaces: ns},
			&corev1.ConfigMap{}: {Namespaces: ns},
			&cmv1.Certificate{}: {Namespaces: ns},
			&acmev1.Order{}:     {Namespaces: ns},
			&acmev1.Challenge{}: {Namespaces: ns},
		}},
	})
	Expect(err).NotTo(HaveOccurred())

	Expect((&TLSCertificateReconciler{
		CertificateNamespace:      serviceNamespace,
		HTTP01ClusterIssuer:       http01Issuer,
		DNS01ClusterIssuer:        dns01Issuer,
		DNS01DelegationZone:       delegationZone,
		MaxConcurrentReconciles:   2,
		Resolver:                  slowResolver,
		DelegationRecheckInterval: time.Hour,
		DelegatedRecheckInterval:  time.Hour,
		ResyncInterval:            time.Hour,
		skipNameValidation:        true,
	}).SetupWithManager(mgr)).To(Succeed())

	go func() {
		defer GinkgoRecover()
		Expect(mgr.Start(ctx)).To(Succeed())
	}()
}

func startSeparateCertManager() {
	testEnvC = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "base", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfgC, err := testEnvC.Start()
	Expect(err).NotTo(HaveOccurred())
	k8sClientC, err = client.New(cfgC, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClientC.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: serviceNamespace}})).To(Succeed())

	testEnvCM = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("testdata", "crds")},
		ErrorIfCRDPathMissing: true,
	}
	cfgCM, err = testEnvCM.Start()
	Expect(err).NotTo(HaveOccurred())
	certManagerCl, err = client.New(cfgCM, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(certManagerCl.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: serviceNamespace}})).To(Succeed())

	certManagerSetup, err = cluster.New(cfgCM, func(o *cluster.Options) {
		o.Scheme = scheme
		o.Cache.DefaultNamespaces = map[string]cache.Config{serviceNamespace: {}}
	})
	Expect(err).NotTo(HaveOccurred())

	provider := mcclusters.New()
	projectCluster, err := cluster.New(cfgC, func(o *cluster.Options) { o.Scheme = scheme })
	Expect(err).NotTo(HaveOccurred())
	Expect(provider.Add(ctx, multicluster.ClusterName(projectC), projectCluster)).To(Succeed())

	certManagerMgr, err = mcmanager.New(cfgC, provider, ctrl.Options{
		Scheme:     scheme,
		Metrics:    metricsserver.Options{BindAddress: "0"},
		Cache: cache.Options{ByObject: map[client.Object]cache.ByObject{
			&corev1.ConfigMap{}: {Namespaces: map[string]cache.Config{serviceNamespace: {}}},
		}},
	})
	Expect(err).NotTo(HaveOccurred())
	Expect(certManagerMgr.GetLocalManager().Add(certManagerSetup)).To(Succeed())

	Expect((&TLSCertificateReconciler{
		CertificateNamespace:      serviceNamespace,
		HTTP01ClusterIssuer:       http01Issuer,
		DNS01ClusterIssuer:        dns01Issuer,
		DNS01DelegationZone:       delegationZone,
		DeniedDomainSuffixes:      []string{"datumproxy.net"},
		ManagedIssuance:           suiteManagedIssuance(),
		MaxConcurrentReconciles:   2,
		Resolver:                  resolver,
		DelegationRecheckInterval: 200 * time.Millisecond,
		DelegatedRecheckInterval:  200 * time.Millisecond,
		SuspendAfterFailures:      3,
		SuspendAfter:              2 * time.Second,
		CertManager:               certManagerSetup,
		skipNameValidation:        true,
	}).SetupWithManager(certManagerMgr)).To(Succeed())
	Expect((&CertificateReaderReconciler{
		Readers:            []CertificateReader{separateReader},
		CertManager:        certManagerSetup,
		Interval:           time.Second,
		Retry:              200 * time.Millisecond,
		skipNameValidation: true,
	}).SetupWithManager(certManagerMgr)).To(Succeed())

	go func() {
		defer GinkgoRecover()
		Expect(certManagerMgr.Start(ctx)).To(Succeed())
	}()
}

var _ = AfterSuite(func() {
	cancel()
	By("tearing down the test environment")
	Expect(testEnv.Stop()).To(Succeed())
	Expect(testEnvB.Stop()).To(Succeed())
	Expect(testEnvD.Stop()).To(Succeed())
	Expect(testEnvC.Stop()).To(Succeed())
	Expect(testEnvCM.Stop()).To(Succeed())
	Expect(testEnvE.Stop()).To(Succeed())
})

// managedSuffix is the hostname boundary the suite reserves for managed
// issuance. No managed writer exists in the suite, so managed certificates are
// refused; ordinary certificates under the suffix must be refused too.
const managedSuffix = "connect.example.net"

func suiteManagedIssuance() *managedissuance.Authorizer {
	return &managedissuance.Authorizer{
		Reviews: fake.NewClientBuilder().Build(), Writers: []managedissuance.Writer{{Identity: "managed-writer", UID: "suite-writer-uid"}},
		ClusterName: "no-such-project", Namespace: "no-such-namespace", DomainSuffix: managedSuffix, DelegationZone: delegationZone,
	}
}
