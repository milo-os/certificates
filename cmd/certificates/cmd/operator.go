// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	_ "k8s.io/client-go/plugin/pkg/client/auth"

	acmev1 "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/spf13/cobra"
	multiclusterproviders "go.miloapis.com/milo/pkg/multicluster-runtime"
	milomulticluster "go.miloapis.com/milo/pkg/multicluster-runtime/milo"
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	kvalidation "k8s.io/apimachinery/pkg/util/validation"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcsingle "sigs.k8s.io/multicluster-runtime/providers/single"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
	"go.miloapis.com/certificates/internal/config"
	"go.miloapis.com/certificates/internal/controller"
	"go.miloapis.com/certificates/internal/managedissuance"
	webhookv1alpha1 "go.miloapis.com/certificates/internal/webhook/v1alpha1"
)

var (
	scheme = runtime.NewScheme()
	codecs = serializer.NewCodecFactory(scheme, serializer.EnableStrict)
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(config.AddToScheme(scheme))
	utilruntime.Must(config.RegisterDefaults(scheme))
	utilruntime.Must(certificatesv1alpha1.AddToScheme(scheme))
	utilruntime.Must(cmv1.AddToScheme(scheme))
	utilruntime.Must(acmev1.AddToScheme(scheme))
}

type issuanceFlags struct {
	managedIssuanceKubeconfig string
	managedIssuance           managedissuance.Authorizer
	managedWriters            []string
	legacyWriterIdentities    []string
	legacyWriterUIDs          []string
	certificateNamespace      string
	projectNamespaces         []string
	domainNamespaces          []string
	retiredNamespaces         []string
	http01ClusterIssuer       string
	dns01ClusterIssuer        string
	dns01DelegationZone       string
	dnsResolverAddress        string
	deniedDomainSuffixes      []string
	writerIdentities          []string
	serviceIdentities         []string
	deleterIdentities         []string
	maxConcurrent             int
	maxUnconfirmed            time.Duration
}

func (f issuanceFlags) denied() []string {
	if f.dns01DelegationZone == "" {
		return f.deniedDomainSuffixes
	}
	return append(slices.Clone(f.deniedDomainSuffixes), f.dns01DelegationZone)
}

// projects parses --project-certificate-namespace. Each value is
// <project>=<namespace>, naming a namespace no other project and not
// --certificate-namespace uses.
func (f issuanceFlags) projects() (map[multicluster.ClusterName]string, error) {
	projects := map[multicluster.ClusterName]string{}
	used := map[string]string{}
	for _, value := range f.projectNamespaces {
		project, namespace, ok := strings.Cut(value, "=")
		if !ok || project == "" {
			return nil, fmt.Errorf("--project-certificate-namespace %q: want <project>=<namespace>", value)
		}
		if errs := kvalidation.IsDNS1123Label(namespace); len(errs) > 0 {
			return nil, fmt.Errorf("--project-certificate-namespace %q: namespace: %s", value, strings.Join(errs, "; "))
		}
		if namespace == f.certificateNamespace {
			return nil, fmt.Errorf("--project-certificate-namespace %q: namespace is --certificate-namespace, which every other project shares", value)
		}
		if _, ok := projects[multicluster.ClusterName(project)]; ok {
			return nil, fmt.Errorf("--project-certificate-namespace: project %q is listed twice", project)
		}
		if other, ok := used[namespace]; ok {
			return nil, fmt.Errorf("--project-certificate-namespace: namespace %q is given to both %q and %q", namespace, other, project)
		}
		projects[multicluster.ClusterName(project)] = namespace
		used[namespace] = project
	}
	return projects, nil
}

// domains parses --domain-certificate-namespace. Each value is
// <project>/<suffix>=<namespace>, naming a namespace nothing else uses. One
// project's suffixes may not overlap, so at most one applies to a certificate.
func (f issuanceFlags) domains() ([]controller.DomainNamespace, error) {
	projects, err := f.projects()
	if err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, namespace := range projects {
		used[namespace] = true
	}
	var domains []controller.DomainNamespace
	for _, value := range f.domainNamespaces {
		match, namespace, ok := strings.Cut(value, "=")
		slash := strings.LastIndex(match, "/")
		if !ok || slash <= 0 {
			return nil, fmt.Errorf("--domain-certificate-namespace %q: want <project>/<suffix>=<namespace>", value)
		}
		project, suffix := multicluster.ClusterName(match[:slash]), match[slash+1:]
		if len(kvalidation.IsDNS1123Subdomain(suffix)) > 0 || !strings.Contains(suffix, ".") {
			return nil, fmt.Errorf("--domain-certificate-namespace %q: suffix must be a lowercase DNS domain with at least two labels, without a wildcard or a leading or trailing dot", value)
		}
		if errs := kvalidation.IsDNS1123Label(namespace); len(errs) > 0 {
			return nil, fmt.Errorf("--domain-certificate-namespace %q: namespace: %s", value, strings.Join(errs, "; "))
		}
		if namespace == f.certificateNamespace || used[namespace] {
			return nil, fmt.Errorf("--domain-certificate-namespace %q: namespace already holds other certificates", value)
		}
		for _, other := range domains {
			if other.Project == project && (strings.HasSuffix("."+suffix, "."+other.Suffix) || strings.HasSuffix("."+other.Suffix, "."+suffix)) {
				return nil, fmt.Errorf("--domain-certificate-namespace %q: suffix overlaps %q of the same project", value, other.Suffix)
			}
		}
		domains = append(domains, controller.DomainNamespace{Project: project, Suffix: suffix, Namespace: namespace})
		used[namespace] = true
	}
	return domains, nil
}

// checkRetired validates --retired-certificate-namespace: namespaces no other
// flag uses.
func (f issuanceFlags) checkRetired(inUse []string) error {
	for i, namespace := range f.retiredNamespaces {
		if errs := kvalidation.IsDNS1123Label(namespace); len(errs) > 0 {
			return fmt.Errorf("--retired-certificate-namespace %q: %s", namespace, strings.Join(errs, "; "))
		}
		if slices.Contains(inUse, namespace) {
			return fmt.Errorf("--retired-certificate-namespace %q: another flag still uses this namespace", namespace)
		}
		if slices.Contains(f.retiredNamespaces[:i], namespace) {
			return fmt.Errorf("--retired-certificate-namespace %q is listed twice", namespace)
		}
	}
	return nil
}

func (f issuanceFlags) validate() error {
	managed := f.managedIssuance
	writers, err := f.writers()
	if err != nil {
		return err
	}
	if f.managedIssuanceKubeconfig != "" || managed.ClusterName != "" || managed.Namespace != "" || managed.DomainSuffix != "" || len(f.managedWriters) != 0 || len(f.legacyWriterIdentities) != 0 || len(f.legacyWriterUIDs) != 0 {
		if f.managedIssuanceKubeconfig == "" || managed.ClusterName == "" || managed.Namespace == "" || managed.DomainSuffix == "" || len(writers) == 0 {
			return errors.New("all --managed-issuance-* flags are required together")
		}
		if f.dns01ClusterIssuer == "" || f.dns01DelegationZone == "" {
			return errors.New("managed service issuance requires the DNS01 issuer and delegation zone")
		}
		if len(kvalidation.IsDNS1123Subdomain(managed.DomainSuffix)) != 0 || !strings.Contains(managed.DomainSuffix, ".") {
			return errors.New("managed service domain suffix must be a lowercase DNS domain with at least two labels")
		}
		if len(kvalidation.IsDNS1123Label(managed.Namespace)) != 0 {
			return errors.New("managed service namespace must be a valid namespace name")
		}
	}
	if f.certificateNamespace == "" {
		return errors.New("--certificate-namespace is required")
	}
	projects, err := f.projects()
	if err != nil {
		return err
	}
	domains, err := f.domains()
	if err != nil {
		return err
	}
	if err := f.checkRetired(controller.CertificateNamespaces(f.certificateNamespace, projects, domains, nil)); err != nil {
		return err
	}
	if (f.dns01ClusterIssuer == "") != (f.dns01DelegationZone == "") {
		return errors.New("--dns01-cluster-issuer and --dns01-delegation-zone must be set together")
	}
	return nil
}

func (f issuanceFlags) validateWebhook(enabled bool) error {
	if enabled && len(f.serviceIdentities) == 0 {
		return errors.New("--service-identities is required when the admission webhook is enabled: only those identities may write TLSCertificate status, so without it the service cannot write status")
	}
	return nil
}

func newOperatorCommand(info BuildInfo) *cobra.Command {
	var (
		enableLeaderElection    bool
		leaderElectionNamespace string
		probeAddr               string
		serverConfigFile        string
		issuance                issuanceFlags
	)

	opts := zap.Options{
		Development: true,
	}

	cmd := &cobra.Command{
		Use:   "operator",
		Short: "Run the certificates operator (controller-runtime manager)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

			setupLog := ctrl.Log.WithName("setup")
			setupLog.Info("starting certificates operator",
				"version", info.Version,
				"gitCommit", info.GitCommit,
				"gitTreeState", info.GitTreeState,
				"buildDate", info.BuildDate,
			)

			if err := issuance.validate(); err != nil {
				return err
			}

			var serverConfig config.TLSCertificateOperator
			var configData []byte
			if len(serverConfigFile) > 0 {
				var err error
				configData, err = os.ReadFile(serverConfigFile)
				if err != nil {
					return fmt.Errorf("reading server config from %q: %w", serverConfigFile, err)
				}
			}

			if err := runtime.DecodeInto(codecs.UniversalDecoder(), configData, &serverConfig); err != nil {
				return fmt.Errorf("decoding server config: %w", err)
			}
			config.SetObjectDefaults_TLSCertificateOperator(&serverConfig)

			setupLog.Info("server config loaded",
				"kubeconfigPath", serverConfig.KubeconfigPath,
				"certManagerKubeconfigPath", serverConfig.CertManagerKubeconfigPath,
				"discoveryMode", serverConfig.Discovery.Mode,
			)

			if err := issuance.validateWebhook(serverConfig.WebhookServer != nil); err != nil {
				return err
			}

			cfg, err := serverConfig.RestConfig()
			if err != nil {
				return fmt.Errorf("loading rest config: %w", err)
			}

			ctx := ctrl.SetupSignalHandler()

			bootstrapClient, err := client.New(cfg, client.Options{Scheme: scheme})
			if err != nil {
				return fmt.Errorf("creating bootstrap client: %w", err)
			}

			metricsServerOptions := serverConfig.MetricsServer.Options(ctx, bootstrapClient)

			var webhookServer webhook.Server
			if serverConfig.WebhookServer != nil {
				webhookServer = webhook.NewServer(
					serverConfig.WebhookServer.Options(ctx, bootstrapClient),
				)
			} else {
				setupLog.Info("webhookServer not configured; admission webhook server disabled")
			}

			deploymentCluster, err := cluster.New(cfg, func(o *cluster.Options) {
				o.Scheme = scheme
			})
			if err != nil {
				return fmt.Errorf("creating local cluster: %w", err)
			}

			runnables, provider, projects, err := initializeClusterDiscovery(serverConfig, deploymentCluster)
			if err != nil {
				return fmt.Errorf("initializing cluster discovery: %w", err)
			}

			projectNamespaces, err := issuance.projects()
			if err != nil {
				return err
			}
			domainNamespaces, err := issuance.domains()
			if err != nil {
				return err
			}
			namespaces := controller.CertificateNamespaces(issuance.certificateNamespace, projectNamespaces, domainNamespaces, issuance.retiredNamespaces)
			if err := requireAnchorAccess(ctx, bootstrapClient, namespaces[1:]); err != nil {
				return err
			}

			certManager, err := newCertManagerCluster(ctx, serverConfig.CertManagerKubeconfigPath, namespaces)
			if err != nil {
				return err
			}

			mgrOpts := ctrl.Options{
				Scheme:                  scheme,
				Metrics:                 metricsServerOptions,
				WebhookServer:           webhookServer,
				HealthProbeBindAddress:  probeAddr,
				LeaderElection:          enableLeaderElection,
				LeaderElectionID:        "certificates.miloapis.com",
				LeaderElectionNamespace: leaderElectionNamespace,
				Cache: cache.Options{
					ByObject: localCacheObjects(namespaces, certManager != nil),
				},
			}

			var mgr mcmanager.Manager
			if p, ok := provider.(*milomulticluster.Provider); ok {
				mgr, err = mcmanager.New(cfg, milomulticluster.WithoutAutoStart(p), mgrOpts)
				if err == nil {
					err = milomulticluster.EngageAlways(mgr, p)
				}
			} else {
				mgr, err = mcmanager.New(cfg, provider, mgrOpts)
			}
			if err != nil {
				return fmt.Errorf("creating multicluster manager: %w", err)
			}

			if certManager != nil {
				if err := mgr.GetLocalManager().Add(certManager); err != nil {
					return fmt.Errorf("adding cert-manager cluster: %w", err)
				}
			}

			managedIssuance, err := issuance.managedAuthorizer()
			if err != nil {
				return err
			}
			if err := (&controller.TLSCertificateReconciler{
				ManagedIssuance:         managedIssuance,
				CertificateNamespace:    issuance.certificateNamespace,
				ProjectNamespaces:       projectNamespaces,
				DomainNamespaces:        domainNamespaces,
				RetiredNamespaces:       issuance.retiredNamespaces,
				HTTP01ClusterIssuer:     issuance.http01ClusterIssuer,
				DNS01ClusterIssuer:      issuance.dns01ClusterIssuer,
				DNS01DelegationZone:     issuance.dns01DelegationZone,
				DeniedDomainSuffixes:    issuance.deniedDomainSuffixes,
				Resolver:                controller.NewAuthoritativeResolver(issuance.dnsResolverAddress),
				MaxConcurrentReconciles: issuance.maxConcurrent,
				MaxUnconfirmed:          issuance.maxUnconfirmed,
				CertManager:             certManager,
			}).SetupWithManager(mgr); err != nil {
				return fmt.Errorf("creating TLSCertificate controller: %w", err)
			}

			if err := mgr.GetLocalManager().Add(&controller.OrphanSweeper{
				Manager:              mgr,
				Projects:             projects,
				CertificateNamespace: issuance.certificateNamespace,
				ProjectNamespaces:    projectNamespaces,
				DomainNamespaces:     domainNamespaces,
				RetiredNamespaces:    issuance.retiredNamespaces,
				CertManager:          certManager,
			}); err != nil {
				return fmt.Errorf("adding orphan sweeper: %w", err)
			}

			if serverConfig.WebhookServer != nil {
				if err := webhookv1alpha1.SetupWebhookWithManager(mgr.GetLocalManager(), &webhookv1alpha1.Validator{
					ManagedIssuance:      managedIssuance,
					DeniedDomainSuffixes: issuance.denied(),
					WriterIdentities:     issuance.writerIdentities,
					ServiceIdentities:    issuance.serviceIdentities,
					DeleterIdentities:    issuance.deleterIdentities,
				}); err != nil {
					return fmt.Errorf("creating TLSCertificate webhook: %w", err)
				}
			}

			if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
				return fmt.Errorf("setting up health check: %w", err)
			}
			if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
				return fmt.Errorf("setting up ready check: %w", err)
			}

			g, ctx := errgroup.WithContext(ctx)
			for _, runnable := range runnables {
				g.Go(func() error {
					return ignoreCanceled(runnable.Start(ctx))
				})
			}

			setupLog.Info("starting multicluster manager")
			g.Go(func() error {
				return ignoreCanceled(mgr.Start(ctx))
			})

			return g.Wait()
		},
	}

	cmd.Flags().StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	cmd.Flags().BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	cmd.Flags().StringVar(&leaderElectionNamespace, "leader-elect-namespace", "", "The namespace to use for leader election.")
	cmd.Flags().StringVar(&serverConfigFile, "server-config", "", "Path to the server config file.")
	cmd.Flags().StringVar(&issuance.certificateNamespace, "certificate-namespace", "certificates-system",
		"Namespace that holds the cert-manager Certificates and issued Secrets backing every TLSCertificate on the cert-manager cluster, and delegation anchors on the local cluster, except for those given another namespace with --project-certificate-namespace or --domain-certificate-namespace.")
	cmd.Flags().StringArrayVar(&issuance.projectNamespaces, "project-certificate-namespace", nil,
		"<project>=<namespace>: keep that project's cert-manager Certificates and issued Secrets on the cert-manager cluster, and their anchors on the local cluster, in a namespace of its own, so access to the project's keys does not reach any other project's. Repeat for each project. Delegation anchors stay in --certificate-namespace. The namespace must exist on both clusters. Certificates already stored elsewhere are issued again there, all at once.")
	cmd.Flags().StringArrayVar(&issuance.domainNamespaces, "domain-certificate-namespace", nil,
		"<project>/<suffix>=<namespace>: keep that project's certificates in a namespace of their own when every name is beneath the suffix, ahead of --project-certificate-namespace. Certificates with any other name, and other projects' certificates, are not affected. Repeat for each suffix. The namespace must exist on both clusters. Matching certificates already stored elsewhere are issued again there, all at once. When you remove or rename the namespace, list it in --retired-certificate-namespace.")
	cmd.Flags().StringArrayVar(&issuance.retiredNamespaces, "retired-certificate-namespace", nil,
		"A namespace that --project-certificate-namespace or --domain-certificate-namespace named before. Repeat for each. Renewal stops there at once, and each certificate is removed from it once it is stored in its present namespace. The service does not know about a namespace that no flag names, and leaves its certificates renewing.")
	cmd.Flags().StringVar(&issuance.http01ClusterIssuer, "http01-cluster-issuer", "",
		"cert-manager ClusterIssuer used for HTTP01 issuance. HTTP01 TLSCertificates are not accepted when empty.")
	cmd.Flags().StringVar(&issuance.dns01ClusterIssuer, "dns01-cluster-issuer", "",
		"cert-manager ClusterIssuer used for DNS01 issuance. It must follow CNAMEs into --dns01-delegation-zone. DNS01 TLSCertificates are not accepted when empty.")
	cmd.Flags().StringVar(&issuance.dns01DelegationZone, "dns01-delegation-zone", "",
		"DNS zone the DNS01 issuer writes challenge records into. Each name's _acme-challenge record must be a CNAME to the random target listed in the TLSCertificate's status.requiredDNSRecords, under this zone.")
	cmd.Flags().StringSliceVar(&issuance.deniedDomainSuffixes, "denied-domain-suffixes", []string{"datumproxy.net", "datum.net", "datum-staging.net", "datumdomains.net", "miloapis.com", "datumapis.com"},
		"Protected domains, including names beneath them. Only Project-scoped managed issuance can receive an exception; the DNS01 delegation zone is always denied.")
	cmd.Flags().StringSliceVar(&issuance.writerIdentities, "allowed-writer-identities", []string{"system:control@networking.datumapis.com"},
		"Ordinary TLSCertificate writer usernames. Empty disables ordinary identity checks, but not status or managed issuance checks.")
	cmd.Flags().StringSliceVar(&issuance.serviceIdentities, "service-identities", nil,
		"Usernames this service uses in project control planes. Only they may write TLSCertificate status. Required when the admission webhook is enabled.")
	cmd.Flags().StringSliceVar(&issuance.deleterIdentities, "allowed-deleter-identities",
		[]string{"system:control@platform.miloapis.com", "system:serviceaccount:kube-system:namespace-controller", "system:serviceaccount:kube-system:generic-garbage-collector"},
		"Usernames allowed to delete TLSCertificates and make metadata-only changes to them, in addition to the writer and service identities: the identities project control planes use for namespace deletion and garbage collection. Milo's controller manager uses system:control@platform.miloapis.com (preview environments use control@platform.miloapis.com, without the system: prefix, and must override this flag); the kube-system ServiceAccounts cover a stock kube-controller-manager.")
	cmd.Flags().DurationVar(&issuance.maxUnconfirmed, "dns01-max-unconfirmed", 48*time.Hour,
		"How long DNS01 renewal continues while delegation lookups keep failing without a definitive answer. Alert on certificates_dns01_delegation_unconfirmed_seconds well before this.")
	cmd.Flags().IntVar(&issuance.maxConcurrent, "max-concurrent-reconciles", 8, "Number of TLSCertificates reconciled in parallel.")
	cmd.Flags().StringVar(&issuance.dnsResolverAddress, "dns-resolver-address", "",
		"host:port of the DNS server used to find the authoritative nameservers that DNS01 delegation is checked against, and to check when they cannot be reached. Checking them needs egress to public nameservers on UDP and TCP port 53; when that is blocked the check falls back to this server and sees its cache. Uses the system resolvers when empty.")

	cmd.Flags().StringVar(&issuance.managedIssuanceKubeconfig, "managed-issuance-kubeconfig", "", "Access-review kubeconfig pinned to the trusted service Project.")
	cmd.Flags().StringVar(&issuance.managedIssuance.ClusterName, "managed-issuance-cluster-name", "", "Exact trusted service Project name in Milo discovery and admission context.")
	cmd.Flags().StringVar(&issuance.managedIssuance.Namespace, "managed-issuance-namespace", "", "Trusted service Project namespace.")
	cmd.Flags().StringVar(&issuance.managedIssuance.DomainSuffix, "managed-issuance-domain-suffix", "", "Managed service hostname boundary; live writer authorization is also required.")
	cmd.Flags().StringArrayVar(&issuance.managedWriters, "managed-issuance-writer", nil, "Dedicated service Project writer as <identity>=<uid>: the exact authenticated username and the UID it authenticates with, always used together. Repeat the flag for several writers.")
	cmd.Flags().StringSliceVar(&issuance.legacyWriterIdentities, "managed-issuance-writer-identities", nil, "Deprecated: use --managed-issuance-writer. Accepts exactly one username, paired with --managed-issuance-writer-uid.")
	cmd.Flags().StringSliceVar(&issuance.legacyWriterUIDs, "managed-issuance-writer-uid", nil, "Deprecated: use --managed-issuance-writer. Accepts exactly one UID, paired with --managed-issuance-writer-identities.")

	zapFlags := flag.NewFlagSet("zap", flag.ContinueOnError)
	opts.BindFlags(zapFlags)
	cmd.Flags().AddGoFlagSet(zapFlags)

	return cmd
}

func (f issuanceFlags) managedAuthorizer() (*managedissuance.Authorizer, error) {
	if f.managedIssuanceKubeconfig == "" {
		return nil, nil
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", f.managedIssuanceKubeconfig)
	if err != nil {
		return nil, errors.New("loading managed service reader kubeconfig failed")
	}
	cfg.Timeout = 10 * time.Second
	reader, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return nil, errors.New("creating managed service authorization reviewer failed")
	}
	writers, err := f.writers()
	if err != nil {
		return nil, err
	}
	authorizer := f.managedIssuance
	authorizer.Writers = writers

	authorizer.Reviews = reader
	authorizer.DelegationZone = f.dns01DelegationZone
	return &authorizer, nil
}

func localCacheObjects(namespaces []string, separateCertManager bool) map[client.Object]cache.ByObject {
	serviceNamespace := cacheNamespaces(namespaces)
	objects := map[client.Object]cache.ByObject{
		&corev1.ConfigMap{}: {Namespaces: serviceNamespace},
	}
	if separateCertManager {
		return objects
	}
	objects[&corev1.Secret{}] = cache.ByObject{Namespaces: serviceNamespace}
	objects[&cmv1.Certificate{}] = cache.ByObject{Namespaces: serviceNamespace}
	objects[&acmev1.Order{}] = cache.ByObject{Namespaces: serviceNamespace}
	objects[&acmev1.Challenge{}] = cache.ByObject{Namespaces: serviceNamespace}
	return objects
}

func cacheNamespaces(namespaces []string) map[string]cache.Config {
	configs := make(map[string]cache.Config, len(namespaces))
	for _, ns := range namespaces {
		configs[ns] = cache.Config{}
	}
	return configs
}

func newCertManagerCluster(ctx context.Context, kubeconfigPath string, namespaces []string) (cluster.Cluster, error) {
	if kubeconfigPath == "" {
		return nil, nil
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, fmt.Errorf("loading cert-manager kubeconfig %q: %w", kubeconfigPath, err)
	}
	cl, err := cluster.New(cfg, func(o *cluster.Options) {
		o.Scheme = scheme
		o.Cache.DefaultNamespaces = cacheNamespaces(namespaces)
	})
	if err != nil {
		return nil, fmt.Errorf("creating cert-manager cluster: %w", err)
	}
	for _, namespace := range namespaces {
		if err := requireNamespace(ctx, cl.GetAPIReader(), namespace); err != nil {
			return nil, err
		}
	}
	return cl, nil
}

func requireNamespace(ctx context.Context, reader client.Reader, namespace string) error {
	var ns corev1.Namespace
	err := reader.Get(ctx, client.ObjectKey{Name: namespace}, &ns)
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("namespace %q does not exist on the cert-manager cluster", namespace)
	}
	if err != nil {
		return fmt.Errorf("checking namespace %q on the cert-manager cluster: %w", namespace, err)
	}
	return nil
}

// requireAnchorAccess checks that each namespace exists on the local cluster
// and that the service may write its anchors there. A dry run needs no
// permission beyond the ones the service uses anyway.
func requireAnchorAccess(ctx context.Context, c client.Client, namespaces []string) error {
	for _, namespace := range namespaces {
		probe := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{GenerateName: "certificates-startup-check-", Namespace: namespace}}
		if err := c.Create(ctx, probe, client.DryRunAll); err != nil {
			return fmt.Errorf("checking access to certificate namespace %q on the local cluster: %w", namespace, err)
		}
	}
	return nil
}

func initializeClusterDiscovery(
	serverConfig config.TLSCertificateOperator,
	deploymentCluster cluster.Cluster,
) (runnables []manager.Runnable, provider multicluster.Provider, projects controller.ProjectChecker, err error) {
	switch serverConfig.Discovery.Mode {
	case multiclusterproviders.ProviderSingle:
		runnables = append(runnables, deploymentCluster)
		provider = mcsingle.New("single", deploymentCluster)

	case multiclusterproviders.ProviderMilo:
		discoveryRestConfig, err := serverConfig.Discovery.DiscoveryRestConfig()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("unable to get discovery rest config: %w", err)
		}

		projectRestConfig, err := serverConfig.Discovery.ProjectRestConfig()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("unable to get project rest config: %w", err)
		}

		discoveryManager, err := manager.New(discoveryRestConfig, manager.Options{
			Client: client.Options{
				Cache: &client.CacheOptions{
					Unstructured: true,
				},
			},
			Metrics: metricsserver.Options{BindAddress: "0"},
		})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("unable to set up discovery manager: %w", err)
		}

		provider, err = milomulticluster.New(discoveryManager, milomulticluster.Options{
			ClusterOptions: []cluster.Option{
				func(o *cluster.Options) {
					o.Scheme = scheme
				},
			},
			InternalServiceDiscovery: serverConfig.Discovery.InternalServiceDiscovery,
			ProjectRestConfig:        projectRestConfig,
		})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("unable to create milo project provider: %w", err)
		}

		runnables = append(runnables, discoveryManager)
		projects = projectChecker(discoveryManager.GetAPIReader(), serverConfig.Discovery.InternalServiceDiscovery)

	default:
		return nil, nil, nil, fmt.Errorf("unsupported cluster discovery mode %s", serverConfig.Discovery.Mode)
	}

	return runnables, provider, projects, nil
}

func projectChecker(reader client.Reader, internalServiceDiscovery bool) controller.ProjectChecker {
	gvk := schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}
	if internalServiceDiscovery {
		gvk = schema.GroupVersionKind{Group: "infrastructure.miloapis.com", Version: "v1alpha1", Kind: "ProjectControlPlane"}
	}
	return controller.ProjectCheckerFunc(func(ctx context.Context, clusterName multicluster.ClusterName) (bool, error) {
		var project unstructured.Unstructured
		project.SetGroupVersionKind(gvk)
		err := reader.Get(ctx, client.ObjectKey{Name: string(clusterName)}, &project)
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return err == nil, err
	})
}

func ignoreCanceled(err error) error {
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// writers resolves the writer flags into explicit identity and UID pairs.
// --managed-issuance-writer is the form for any number of writers. The two
// deprecated flags still work, but only for one writer, so they can only ever
// describe one pair; several values on them could not say which UID belongs to
// which identity.
func (f issuanceFlags) writers() ([]managedissuance.Writer, error) {
	legacy := len(f.legacyWriterIdentities) != 0 || len(f.legacyWriterUIDs) != 0
	var writers []managedissuance.Writer
	switch {
	case len(f.managedWriters) != 0 && legacy:
		return nil, errors.New("--managed-issuance-writer cannot be combined with --managed-issuance-writer-identities or --managed-issuance-writer-uid")
	case legacy:
		if len(f.legacyWriterIdentities) > 1 || len(f.legacyWriterUIDs) > 1 {
			return nil, errors.New("--managed-issuance-writer-identities and --managed-issuance-writer-uid accept exactly one value each; use --managed-issuance-writer=<identity>=<uid> once per writer")
		}
		if len(f.legacyWriterIdentities) != 1 || len(f.legacyWriterUIDs) != 1 {
			return nil, errors.New("--managed-issuance-writer-identities and --managed-issuance-writer-uid are required together")
		}
		writers = append(writers, managedissuance.Writer{Identity: f.legacyWriterIdentities[0], UID: f.legacyWriterUIDs[0]})
	default:
		for _, value := range f.managedWriters {
			i := strings.LastIndex(value, "=")
			if i < 0 {
				return nil, fmt.Errorf("--managed-issuance-writer %q: want <identity>=<uid>", value)
			}
			writers = append(writers, managedissuance.Writer{Identity: value[:i], UID: value[i+1:]})
		}
	}
	identities, uids := map[string]bool{}, map[string]bool{}
	for _, w := range writers {
		if strings.TrimSpace(w.Identity) == "" || strings.TrimSpace(w.UID) == "" {
			return nil, errors.New("managed service writer identity and UID must not be empty")
		}
		if identities[w.Identity] {
			return nil, fmt.Errorf("managed service writer identity %q is listed twice", w.Identity)
		}
		if uids[w.UID] {
			return nil, fmt.Errorf("managed service writer UID %q is listed twice", w.UID)
		}
		identities[w.Identity], uids[w.UID] = true, true
	}
	return writers, nil
}
