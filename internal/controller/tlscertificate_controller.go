// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	acmev1 "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"go.miloapis.com/milo/pkg/downstreamclient"
	milosource "go.miloapis.com/milo/pkg/multicluster-runtime/source"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	mcbuilder "sigs.k8s.io/multicluster-runtime/pkg/builder"
	mchandler "sigs.k8s.io/multicluster-runtime/pkg/handler"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
	"go.miloapis.com/certificates/internal/managedissuance"
	"go.miloapis.com/certificates/internal/validation"
)

const (
	tlsCertificateFinalizer = "certificates.miloapis.com/tlscertificate"
	issuingSecretSuffix     = "-issuing"

	// UpstreamUIDLabel binds every service-side resource to the UID of the
	// TLSCertificate it was created for.
	UpstreamUIDLabel = "certificates.miloapis.com/upstream-uid"

	ManagedByLabel = "app.kubernetes.io/managed-by"
	managedBy      = "certificates.miloapis.com"

	defaultDelegationRecheckInterval = time.Minute
	defaultDelegatedRecheckInterval  = 15 * time.Minute
	defaultResyncInterval            = time.Hour
	defaultMaxConcurrentReconciles   = 8
	defaultSuspendAfterFailures      = 3
	defaultSuspendAfter              = 30 * time.Minute
	defaultMaxUnconfirmed            = 48 * time.Hour
	maxConditionMessage              = 512
)

var knownConditions = []string{
	certificatesv1alpha1.ConditionAccepted,
	certificatesv1alpha1.ConditionDNSDelegationReady,
	certificatesv1alpha1.ConditionIssuing,
	certificatesv1alpha1.ConditionReady,
}

// TLSCertificateReconciler issues certificates for TLSCertificates in every
// engaged project control plane. Each TLSCertificate is backed by a
// cert-manager Certificate on the cert-manager cluster, which is CertManager
// when set and the local cluster otherwise, in the namespace from
// DomainNamespaces, else the one from ProjectNamespaces, else
// CertificateNamespace. The issued key pair stays on the cert-manager cluster
// and is never written to a project.
type TLSCertificateReconciler struct {
	ManagedIssuance      *managedissuance.Authorizer
	CertificateNamespace string
	// ProjectNamespaces gives a project its own namespace for its Certificates,
	// issued key pairs and anchors. Delegation anchors stay in
	// CertificateNamespace. Set a project's entry before it issues
	// certificates: resources already stored in another namespace are not
	// moved.
	ProjectNamespaces map[multicluster.ClusterName]string
	// DomainNamespaces gives one project's names beneath a suffix their own
	// namespace, ahead of ProjectNamespaces. A certificate stored before its
	// entry was set is issued again there; the earlier one keeps being
	// reported until then and is left in place.
	DomainNamespaces     []DomainNamespace
	HTTP01ClusterIssuer  string
	DNS01ClusterIssuer   string
	DNS01DelegationZone  string
	DeniedDomainSuffixes []string
	Resolver             CNAMEResolver

	DelegationRecheckInterval time.Duration
	DelegatedRecheckInterval  time.Duration
	ResyncInterval            time.Duration
	MaxConcurrentReconciles   int
	SuspendAfterFailures      int
	SuspendAfter              time.Duration
	MaxUnconfirmed            time.Duration

	CertManager cluster.Cluster

	mgr                mcmanager.Manager
	skipNameValidation bool
}

func (r *TLSCertificateReconciler) namespaceFor(clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate) string {
	for _, d := range r.DomainNamespaces {
		if d.matches(clusterName, tc.Spec.DNSNames) {
			return d.Namespace
		}
	}
	return certificateNamespace(r.CertificateNamespace, r.ProjectNamespaces, clusterName)
}

// previousNamespaceFor returns the namespace that held tc's resources before
// an entry in DomainNamespaces applied to it, or an empty string when none
// does.
func (r *TLSCertificateReconciler) previousNamespaceFor(clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate) string {
	previous := certificateNamespace(r.CertificateNamespace, r.ProjectNamespaces, clusterName)
	if previous == r.namespaceFor(clusterName, tc) {
		return ""
	}
	return previous
}

func (r *TLSCertificateReconciler) certManagerCluster() cluster.Cluster {
	if r.CertManager != nil {
		return r.CertManager
	}
	return r.mgr.GetLocalManager()
}

// +kubebuilder:rbac:groups=certificates.miloapis.com,resources=tlscertificates,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=certificates.miloapis.com,resources=tlscertificates/status,verbs=update;patch
// +kubebuilder:rbac:groups=certificates.miloapis.com,resources=tlscertificates/finalizers,verbs=update
// +kubebuilder:rbac:groups=core,resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=get;list;watch;create;update;patch;delete,namespace=certificates-system
// +kubebuilder:rbac:groups=acme.cert-manager.io,resources=orders;challenges,verbs=get;list;watch,namespace=certificates-system
// +kubebuilder:rbac:groups=core,resources=secrets;configmaps,verbs=get;list;watch;create;update;patch;delete,namespace=certificates-system

func (r *TLSCertificateReconciler) Reconcile(ctx context.Context, req mcreconcile.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("cluster", req.ClusterName)
	ctx = log.IntoContext(ctx, logger)

	cl, err := r.mgr.GetCluster(ctx, req.ClusterName)
	if err != nil {
		return ctrl.Result{}, err
	}
	projectClient := cl.GetClient()

	var tc certificatesv1alpha1.TLSCertificate
	if err := projectClient.Get(ctx, req.NamespacedName, &tc); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	certName := certificatesv1alpha1.StoredSecretName(tc.UID)

	if !tc.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.finalize(ctx, cl, req.ClusterName, &tc, certName)
	}

	if !controllerutil.ContainsFinalizer(&tc, tlsCertificateFinalizer) {
		base := tc.DeepCopy()
		controllerutil.AddFinalizer(&tc, tlsCertificateFinalizer)
		if err := projectClient.Patch(ctx, &tc, client.MergeFrom(base)); err != nil {
			return ctrl.Result{}, fmt.Errorf("adding finalizer: %w", err)
		}
	}

	desired := tc.DeepCopy()
	result, err := r.computeStatus(ctx, cl, req.ClusterName, desired, certName)
	if err != nil {
		return ctrl.Result{}, err
	}

	if !equality.Semantic.DeepEqual(tc.Status, desired.Status) {
		if err := projectClient.Status().Update(ctx, desired); err != nil {
			return ctrl.Result{}, fmt.Errorf("updating status: %w", err)
		}
	}
	return result, nil
}

// computeStatus rebuilds tc.Status from tc.Spec and service-side state. It
// reads nothing from the existing status except condition transition times.
func (r *TLSCertificateReconciler) computeStatus(
	ctx context.Context,
	cl cluster.Cluster,
	clusterName multicluster.ClusterName,
	tc *certificatesv1alpha1.TLSCertificate,
	certName string,
) (ctrl.Result, error) {
	cmClient := r.certManagerCluster().GetClient()
	namespace := r.namespaceFor(clusterName, tc)
	previous := r.previousNamespaceFor(clusterName, tc)

	mode := validation.ResolveIssuance(tc.Spec)
	var conditions []metav1.Condition
	for _, c := range tc.Status.Conditions {
		if slices.Contains(knownConditions, c.Type) {
			conditions = append(conditions, c)
		}
	}
	tc.Status = certificatesv1alpha1.TLSCertificateStatus{
		Issuance:           mode,
		Conditions:         conditions,
		ObservedGeneration: tc.Generation,
	}
	result := ctrl.Result{RequeueAfter: r.resyncInterval()}

	cert := &cmv1.Certificate{ObjectMeta: metav1.ObjectMeta{Name: certName, Namespace: namespace}}
	if err := cmClient.Get(ctx, client.ObjectKeyFromObject(cert), cert); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, fmt.Errorf("getting certificate %s: %w", certName, err)
		}
		cert = nil
	}
	if cert != nil && cert.Labels[UpstreamUIDLabel] != string(tc.UID) {
		r.setCondition(tc, certificatesv1alpha1.ConditionAccepted, metav1.ConditionFalse, "CertificateConflict",
			"A service-side certificate with this name belongs to another TLSCertificate.")
		apimeta.RemoveStatusCondition(&tc.Status.Conditions, certificatesv1alpha1.ConditionDNSDelegationReady)
		r.setCondition(tc, certificatesv1alpha1.ConditionIssuing, metav1.ConditionFalse, "CertificateConflict", "Issuance is blocked.")
		r.setCondition(tc, certificatesv1alpha1.ConditionReady, metav1.ConditionFalse, "CertificateConflict", "Issuance is blocked.")
		return result, nil
	}

	anchor, err := r.ensureAnchor(ctx, clusterName, tc, namespace, certName)
	if err != nil {
		return ctrl.Result{}, err
	}

	issuer, reason, msg := r.issuerFor(tc, mode)
	if tc.Spec.ManagedWriterUID != "" {
		result.RequeueAfter = r.delegationRecheckInterval()
		if err := r.ManagedIssuance.Verify(ctx, tc, string(clusterName), true); err != nil {
			issuer, reason, msg = "", managedDenialReason(ctx, err), err.Error()
		} else {
			issuer, reason, msg = r.issuerForSuffixes(tc, mode, []string{r.DNS01DelegationZone})
		}
	}
	if issuer == "" {
		if err := r.suspend(ctx, cert); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.suspendPrevious(ctx, tc, previous, certName); err != nil {
			return ctrl.Result{}, err
		}
		r.setCondition(tc, certificatesv1alpha1.ConditionAccepted, metav1.ConditionFalse, reason, msg)
		apimeta.RemoveStatusCondition(&tc.Status.Conditions, certificatesv1alpha1.ConditionDNSDelegationReady)
		r.setCondition(tc, certificatesv1alpha1.ConditionIssuing, metav1.ConditionFalse, "NotAccepted", "Issuance and renewal are suspended because the spec was not accepted.")
		r.setCondition(tc, certificatesv1alpha1.ConditionReady, metav1.ConditionFalse, "NotAccepted", "The spec was not accepted.")
		return result, nil
	}
	r.setCondition(tc, certificatesv1alpha1.ConditionAccepted, metav1.ConditionTrue, "Accepted", fmt.Sprintf("Issuing with %s.", mode))

	issue := true
	if mode == certificatesv1alpha1.ChallengeTypeDNS01 {
		targets, err := r.delegationTargets(ctx, cl, clusterName, tc)
		if err != nil {
			return ctrl.Result{}, err
		}
		tc.Status.RequiredDNSRecords = requiredDNS01Records(tc.Spec.DNSNames, targets)
		if len(targets) == 1 {
			tc.Status.DelegationTarget = tc.Status.RequiredDNSRecords[0].Content
		}

		// A client that has published the records says so through an
		// annotation. Right after that, a failed check is probably the
		// authoritative servers catching up, so look again soon.
		sinceSignal, signalled, changed := observePublication(anchor, tc.Annotations[certificatesv1alpha1.DNSRecordsPublishedAnnotation], time.Now())
		if changed {
			if err := r.mgr.GetLocalManager().GetClient().Update(ctx, anchor); err != nil {
				return ctrl.Result{}, fmt.Errorf("recording publication signal on %s: %w", anchor.Name, err)
			}
		}

		state, problems := checkDelegation(ctx, r.Resolver, tc.Status.RequiredDNSRecords)
		suspend, unconfirmed, err := r.recordDelegation(ctx, anchor, state)
		if err != nil {
			return ctrl.Result{}, err
		}
		delegationUnconfirmedSeconds.WithLabelValues(string(clusterName), tc.Namespace, tc.Name).Set(unconfirmed.Seconds())
		if suspend {
			if err := r.suspendPrevious(ctx, tc, previous, certName); err != nil {
				return ctrl.Result{}, err
			}
		}
		switch state {
		case delegationOK:
			r.setCondition(tc, certificatesv1alpha1.ConditionDNSDelegationReady, metav1.ConditionTrue, "CNAMEResolved",
				"Every _acme-challenge record resolves to its delegation target.")
			result.RequeueAfter = min(result.RequeueAfter, r.delegatedRecheckInterval())
		case delegationUnknown:
			issue = cert != nil && !suspend
			reason, prefix := "LookupFailed", "Delegation could not be checked: "
			if suspend {
				reason, prefix = "DelegationUnconfirmed", "Renewal is suspended because delegation has not been confirmed for "+unconfirmed.Truncate(time.Minute).String()+": "
			}
			r.setCondition(tc, certificatesv1alpha1.ConditionDNSDelegationReady, metav1.ConditionUnknown, reason,
				truncate(prefix+strings.Join(problems, "; ")))
			result.RequeueAfter = r.delegationRecheckInterval()
		case delegationBroken:
			issue = cert != nil && !suspend
			r.setCondition(tc, certificatesv1alpha1.ConditionDNSDelegationReady, metav1.ConditionFalse, "CNAMENotFound",
				truncate("Publish the records in status.requiredDNSRecords: "+strings.Join(problems, "; ")))
			result.RequeueAfter = r.delegationRecheckInterval()
		}
		if signalled && state != delegationOK {
			if wait, ok := nextPostSignalCheck(sinceSignal); ok {
				result.RequeueAfter = min(result.RequeueAfter, wait)
			}
		}
	} else {
		if clearPublication(anchor) {
			if err := r.mgr.GetLocalManager().GetClient().Update(ctx, anchor); err != nil {
				return ctrl.Result{}, fmt.Errorf("clearing publication signal on %s: %w", anchor.Name, err)
			}
		}
		apimeta.RemoveStatusCondition(&tc.Status.Conditions, certificatesv1alpha1.ConditionDNSDelegationReady)
		delegationUnconfirmedSeconds.DeleteLabelValues(string(clusterName), tc.Namespace, tc.Name)
	}

	if issue {
		if cert, err = r.ensureCertificate(ctx, clusterName, tc, namespace, certName, issuer); err != nil {
			return ctrl.Result{}, err
		}
		acmeErr, err := r.observeChallenges(ctx, tc, namespace, certName)
		if err != nil {
			return ctrl.Result{}, err
		}
		r.observeCertificate(tc, cert, acmeErr)
	} else {
		if err := r.suspend(ctx, cert); err != nil {
			return ctrl.Result{}, err
		}
		r.setCondition(tc, certificatesv1alpha1.ConditionIssuing, metav1.ConditionFalse, "WaitingForDNSDelegation",
			"Issuance and renewal start once the DNS delegation records resolve.")
	}

	notAfter, err := r.syncIssued(ctx, tc, namespace, previous, certName)
	if err != nil {
		return ctrl.Result{}, err
	}
	if notAfter != nil {
		if until := time.Until(notAfter.Time); until > 0 && until < result.RequeueAfter {
			result.RequeueAfter = until
		}
	}
	return result, nil
}

func (r *TLSCertificateReconciler) issuerFor(tc *certificatesv1alpha1.TLSCertificate, mode certificatesv1alpha1.ChallengeType) (string, string, string) {
	denied := r.deniedSuffixes()
	if r.ManagedIssuance != nil {
		denied = append(slices.Clone(denied), r.ManagedIssuance.DomainSuffix)
	}
	return r.issuerForSuffixes(tc, mode, denied)
}

func (r *TLSCertificateReconciler) issuerForSuffixes(tc *certificatesv1alpha1.TLSCertificate, mode certificatesv1alpha1.ChallengeType, denied []string) (string, string, string) {
	if errs := validation.ValidateSpec(tc.Spec, field.NewPath("spec"), denied); len(errs) > 0 {
		return "", "InvalidSpec", truncate(errs.ToAggregate().Error())
	}
	switch mode {
	case certificatesv1alpha1.ChallengeTypeDNS01:
		if r.DNS01ClusterIssuer == "" || r.DNS01DelegationZone == "" {
			return "", "IssuanceModeUnavailable", "DNS01 issuance is not available."
		}
		return r.DNS01ClusterIssuer, "", ""
	default:
		if r.HTTP01ClusterIssuer == "" {
			return "", "IssuanceModeUnavailable", "HTTP01 issuance is not available."
		}
		return r.HTTP01ClusterIssuer, "", ""
	}
}

// suspend deletes the service-side cert-manager Certificate so cert-manager
// stops issuing and renewing it. The service's own copy of the issued key pair
// is kept, whatever cert-manager does with the Secret it wrote.
func (r *TLSCertificateReconciler) suspend(ctx context.Context, cert *cmv1.Certificate) error {
	if cert == nil {
		return nil
	}
	if err := client.IgnoreNotFound(r.certManagerCluster().GetClient().Delete(ctx, cert)); err != nil {
		return fmt.Errorf("suspending certificate %s: %w", cert.Name, err)
	}
	log.FromContext(ctx).Info("suspended certificate", "certificate", cert.Name)
	return nil
}

// suspendPrevious suspends the cert-manager Certificate tc left in previous,
// so issuance that is no longer allowed does not go on there.
func (r *TLSCertificateReconciler) suspendPrevious(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, previous, certName string) error {
	if previous == "" {
		return nil
	}
	var cert cmv1.Certificate
	if err := r.certManagerCluster().GetClient().Get(ctx, types.NamespacedName{Namespace: previous, Name: certName}, &cert); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("getting previous certificate %s: %w", certName, err)
	}
	if cert.Labels[UpstreamUIDLabel] != string(tc.UID) {
		return nil
	}
	return r.suspend(ctx, &cert)
}

func (r *TLSCertificateReconciler) ensureCertificate(
	ctx context.Context,
	clusterName multicluster.ClusterName,
	tc *certificatesv1alpha1.TLSCertificate,
	namespace, certName, issuer string,
) (*cmv1.Certificate, error) {
	labels := serviceLabels(clusterName, tc)
	dnsNames := make([]string, 0, len(tc.Spec.DNSNames))
	for _, n := range tc.Spec.DNSNames {
		dnsNames = append(dnsNames, string(n))
	}

	cert := &cmv1.Certificate{ObjectMeta: metav1.ObjectMeta{Name: certName, Namespace: namespace}}
	op, err := controllerutil.CreateOrUpdate(ctx, r.certManagerCluster().GetClient(), cert, func() error {
		if !cert.CreationTimestamp.IsZero() && cert.Labels[UpstreamUIDLabel] != string(tc.UID) {
			return fmt.Errorf("certificate %s belongs to another TLSCertificate", certName)
		}
		if cert.Labels == nil {
			cert.Labels = map[string]string{}
		}
		for k, v := range labels {
			cert.Labels[k] = v
		}
		cert.Spec.SecretName = issuingSecretName(certName)
		cert.Spec.SecretTemplate = &cmv1.CertificateSecretTemplate{
			Labels: map[string]string{UpstreamUIDLabel: string(tc.UID), ManagedByLabel: managedBy},
		}
		cert.Spec.DNSNames = dnsNames
		cert.Spec.IssuerRef = cmmeta.ObjectReference{
			Name:  issuer,
			Kind:  cmv1.ClusterIssuerKind,
			Group: "cert-manager.io",
		}
		cert.Spec.PrivateKey = &cmv1.CertificatePrivateKey{RotationPolicy: cmv1.RotationPolicyAlways}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ensuring certificate %s: %w", certName, err)
	}
	if op != controllerutil.OperationResultNone {
		log.FromContext(ctx).Info("certificate reconciled", "certificate", certName, "operation", op)
	}
	return cert, nil
}

func (r *TLSCertificateReconciler) observeChallenges(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, namespace, certName string) (string, error) {
	cmClient := r.certManagerCluster().GetClient()

	var orders acmev1.OrderList
	if err := cmClient.List(ctx, &orders, client.InNamespace(namespace)); err != nil {
		return "", fmt.Errorf("listing orders: %w", err)
	}
	orderUIDs := map[types.UID]bool{}
	var latest *acmev1.Order
	for i := range orders.Items {
		order := &orders.Items[i]
		if order.Annotations[cmv1.CertificateNameKey] != certName {
			continue
		}
		orderUIDs[order.UID] = true
		if latest == nil || latest.CreationTimestamp.Before(&order.CreationTimestamp) {
			latest = order
		}
	}

	var challenges acmev1.ChallengeList
	if err := cmClient.List(ctx, &challenges, client.InNamespace(namespace)); err != nil {
		return "", fmt.Errorf("listing challenges: %w", err)
	}

	var acmeErr string
	var observed []certificatesv1alpha1.ACMEChallenge
	for i := range challenges.Items {
		ch := &challenges.Items[i]
		owner := metav1.GetControllerOf(ch)
		if owner == nil || !orderUIDs[owner.UID] {
			continue
		}
		dnsName := ch.Spec.DNSName
		if ch.Spec.Wildcard {
			dnsName = "*." + dnsName
		}
		chType := certificatesv1alpha1.ChallengeTypeHTTP01
		if ch.Spec.Type == acmev1.ACMEChallengeTypeDNS01 {
			chType = certificatesv1alpha1.ChallengeTypeDNS01
		}
		observed = append(observed, certificatesv1alpha1.ACMEChallenge{
			DNSName: dnsName,
			Type:    chType,
			Token:   ch.Spec.Token,
			Key:     ch.Spec.Key,
			State:   challengeState(ch.Status.State),
		})
		if reason := failureReason(ch.Status.State, ch.Status.Reason); reason != "" {
			acmeErr = reason
		}
	}
	slices.SortFunc(observed, func(a, b certificatesv1alpha1.ACMEChallenge) int {
		return strings.Compare(a.DNSName+"/"+a.Token, b.DNSName+"/"+b.Token)
	})
	tc.Status.Challenges = observed

	if acmeErr == "" && latest != nil {
		acmeErr = failureReason(latest.Status.State, latest.Status.Reason)
	}
	return truncate(acmeErr), nil
}

func failureReason(state acmev1.State, reason string) string {
	if state == acmev1.Invalid || state == acmev1.Errored || state == acmev1.Expired {
		return reason
	}
	return ""
}

func challengeState(s acmev1.State) certificatesv1alpha1.ChallengeState {
	switch s {
	case acmev1.Valid:
		return certificatesv1alpha1.ChallengeStateValid
	case acmev1.Invalid, acmev1.Errored, acmev1.Expired:
		return certificatesv1alpha1.ChallengeStateInvalid
	default:
		return certificatesv1alpha1.ChallengeStatePending
	}
}

func (r *TLSCertificateReconciler) observeCertificate(tc *certificatesv1alpha1.TLSCertificate, cert *cmv1.Certificate, acmeErr string) {
	tc.Status.RenewalTime = cert.Status.RenewalTime

	issuing := certManagerCondition(cert, cmv1.CertificateConditionIssuing)
	msg := acmeErr
	switch {
	case issuing != nil && issuing.Status == cmmeta.ConditionTrue:
		r.setCondition(tc, certificatesv1alpha1.ConditionIssuing, metav1.ConditionTrue, "OrderInFlight", msg)
	case issuing != nil && issuing.Reason == "Failed":
		if msg == "" {
			msg = truncate(issuing.Message)
		}
		r.setCondition(tc, certificatesv1alpha1.ConditionIssuing, metav1.ConditionFalse, "IssuanceFailed", msg)
	default:
		r.setCondition(tc, certificatesv1alpha1.ConditionIssuing, metav1.ConditionFalse, "NoOrderInFlight", "No ACME order is in flight.")
	}
}

func certManagerCondition(cert *cmv1.Certificate, t cmv1.CertificateConditionType) *cmv1.CertificateCondition {
	for i := range cert.Status.Conditions {
		if cert.Status.Conditions[i].Type == t {
			return &cert.Status.Conditions[i]
		}
	}
	return nil
}

// storeIssued copies the key pair cert-manager issued into a Secret the service
// owns, named certName and owned by nothing, so cert-manager or garbage
// collection removing its own Secret never takes the certificate with it. The
// copy is replaced only by a valid certificate for tc that covers every
// requested name exactly, whose key matches, and that was issued after the
// one already stored. Ordering by issue time lets an emergency re-key with a
// shorter lifetime replace a compromised key straight away.
func (r *TLSCertificateReconciler) storeIssued(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, namespace, certName string) (*corev1.Secret, error) {
	c := r.certManagerCluster().GetClient()

	stored := &corev1.Secret{}
	err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: certName}, stored)
	if client.IgnoreNotFound(err) != nil {
		return nil, fmt.Errorf("getting stored secret: %w", err)
	}
	if err != nil {
		stored = nil
	}

	var issuing corev1.Secret
	err = c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: issuingSecretName(certName)}, &issuing)
	if client.IgnoreNotFound(err) != nil {
		return nil, fmt.Errorf("getting issued secret: %w", err)
	}
	if err != nil {
		return stored, nil
	}
	candidate, ok := validIssued(&issuing, tc)
	if !ok {
		return stored, nil
	}
	if stored != nil {
		if equality.Semantic.DeepEqual(stored.Data, tlsData(&issuing)) {
			return stored, nil
		}
		if current, ok := validIssued(stored, tc); ok && !candidate.NotBefore.After(current.NotBefore) {
			return stored, nil
		}
	}

	next := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      certName,
			Labels:    map[string]string{UpstreamUIDLabel: string(tc.UID), ManagedByLabel: managedBy},
		},
		Type: corev1.SecretTypeTLS,
		Data: tlsData(&issuing),
	}
	if stored == nil {
		err = c.Create(ctx, next)
	} else {
		next.ResourceVersion = stored.ResourceVersion
		err = c.Update(ctx, next)
	}
	if err != nil {
		return nil, fmt.Errorf("storing issued certificate %s: %w", certName, err)
	}
	return next, nil
}

func validIssued(secret *corev1.Secret, tc *certificatesv1alpha1.TLSCertificate) (*x509.Certificate, bool) {
	if secret.Labels[UpstreamUIDLabel] != string(tc.UID) ||
		len(secret.Data[corev1.TLSCertKey]) == 0 || len(secret.Data[corev1.TLSPrivateKeyKey]) == 0 {
		return nil, false
	}
	if _, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey]); err != nil {
		return nil, false
	}
	leaf, err := parseLeaf(secret.Data[corev1.TLSCertKey])
	if err != nil || !sameNames(leaf.DNSNames, tc.Spec.DNSNames) {
		return nil, false
	}
	return leaf, true
}

func sameNames(sans []string, names []certificatesv1alpha1.DNSName) bool {
	want := make([]string, 0, len(names))
	for _, n := range names {
		want = append(want, string(n))
	}
	got := slices.Clone(sans)
	slices.Sort(got)
	slices.Sort(want)
	return slices.Equal(slices.Compact(got), slices.Compact(want))
}

// syncIssued stores the latest valid issuance on the service side and reports
// readiness. Until namespace holds one, it reports the certificate already
// stored in previous, if any, so a move does not make tc unready. It returns
// the leaf's expiry.
func (r *TLSCertificateReconciler) syncIssued(
	ctx context.Context,
	tc *certificatesv1alpha1.TLSCertificate,
	namespace, previous, certName string,
) (*metav1.Time, error) {
	stored, err := r.storeIssued(ctx, tc, namespace, certName)
	if err != nil {
		return nil, err
	}
	if stored == nil && previous != "" {
		if stored, err = r.previouslyStored(ctx, tc, previous, certName); err != nil {
			return nil, err
		}
	}
	if stored == nil || stored.Labels[UpstreamUIDLabel] != string(tc.UID) {
		r.setCondition(tc, certificatesv1alpha1.ConditionReady, metav1.ConditionFalse, "Pending", "The certificate has not been issued yet.")
		return nil, nil
	}
	leaf, err := parseLeaf(stored.Data[corev1.TLSCertKey])
	if err != nil {
		r.setCondition(tc, certificatesv1alpha1.ConditionReady, metav1.ConditionFalse, "InvalidCertificate", "The stored certificate could not be parsed.")
		return nil, nil
	}
	if missing := uncoveredNames(leaf, tc.Spec.DNSNames); len(missing) > 0 {
		r.setCondition(tc, certificatesv1alpha1.ConditionReady, metav1.ConditionFalse, "Pending",
			"The issued certificate does not cover "+strings.Join(missing, ", ")+".")
		return nil, nil
	}

	notBefore, notAfter := metav1.NewTime(leaf.NotBefore), metav1.NewTime(leaf.NotAfter)
	tc.Status.NotBefore, tc.Status.NotAfter = &notBefore, &notAfter
	tc.Status.CertificateRevision = certificatesv1alpha1.CertificateRevision(leaf.Raw)

	if !time.Now().Before(leaf.NotAfter) {
		r.setCondition(tc, certificatesv1alpha1.ConditionReady, metav1.ConditionFalse, "Expired", "The certificate has expired.")
		return nil, nil
	}

	r.setCondition(tc, certificatesv1alpha1.ConditionReady, metav1.ConditionTrue, "Issued", "The certificate has been issued.")
	return &notAfter, nil
}

// previouslyStored returns the valid certificate for tc stored in previous, or
// nil. It only reads: a key pair is never copied between namespaces.
func (r *TLSCertificateReconciler) previouslyStored(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, previous, certName string) (*corev1.Secret, error) {
	var secret corev1.Secret
	if err := r.certManagerCluster().GetClient().Get(ctx, types.NamespacedName{Namespace: previous, Name: certName}, &secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("getting previously stored secret: %w", err)
	}
	if _, ok := validIssued(&secret, tc); !ok {
		return nil, nil
	}
	return &secret, nil
}

func parseLeaf(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("no PEM certificate found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func uncoveredNames(leaf *x509.Certificate, names []certificatesv1alpha1.DNSName) []string {
	var missing []string
	for _, n := range names {
		if !slices.Contains(leaf.DNSNames, string(n)) {
			missing = append(missing, string(n))
		}
	}
	return missing
}

func tlsData(issued *corev1.Secret) map[string][]byte {
	data := map[string][]byte{
		corev1.TLSCertKey:       issued.Data[corev1.TLSCertKey],
		corev1.TLSPrivateKeyKey: issued.Data[corev1.TLSPrivateKeyKey],
	}
	if ca := issued.Data[cmmeta.TLSCAKey]; len(ca) > 0 {
		data[cmmeta.TLSCAKey] = ca
	}
	return data
}

// finalize removes the service-side resources, including any left in the
// namespace that held them before.
func (r *TLSCertificateReconciler) finalize(ctx context.Context, cl cluster.Cluster, clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate, certName string) error {
	if !controllerutil.ContainsFinalizer(tc, tlsCertificateFinalizer) {
		return nil
	}
	namespaces := []string{r.namespaceFor(clusterName, tc)}
	if previous := r.previousNamespaceFor(clusterName, tc); previous != "" {
		namespaces = append(namespaces, previous)
	}
	for _, namespace := range namespaces {
		if err := deleteServiceResources(ctx, r.certManagerCluster().GetClient(), r.mgr.GetLocalManager().GetClient(), namespace, certName); err != nil {
			return err
		}
	}
	delegationUnconfirmedSeconds.DeleteLabelValues(string(clusterName), tc.Namespace, tc.Name)

	base := tc.DeepCopy()
	controllerutil.RemoveFinalizer(tc, tlsCertificateFinalizer)
	if err := cl.GetClient().Patch(ctx, tc, client.MergeFrom(base)); err != nil {
		return fmt.Errorf("removing finalizer: %w", err)
	}
	return nil
}

func deleteServiceResources(ctx context.Context, certManager, local client.Client, namespace, certName string) error {
	meta := metav1.ObjectMeta{Name: certName, Namespace: namespace}
	for _, del := range []struct {
		c   client.Client
		obj client.Object
	}{
		{certManager, &cmv1.Certificate{ObjectMeta: meta}},
		{certManager, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: issuingSecretName(certName), Namespace: namespace}}},
		{certManager, &corev1.Secret{ObjectMeta: meta}},
		{local, &corev1.ConfigMap{ObjectMeta: meta}},
	} {
		if err := client.IgnoreNotFound(del.c.Delete(ctx, del.obj)); err != nil {
			return fmt.Errorf("deleting %T %s/%s: %w", del.obj, namespace, certName, err)
		}
	}
	return nil
}

func (r *TLSCertificateReconciler) setCondition(tc *certificatesv1alpha1.TLSCertificate, t string, status metav1.ConditionStatus, reason, msg string) {
	apimeta.SetStatusCondition(&tc.Status.Conditions, metav1.Condition{
		Type:               t,
		Status:             status,
		Reason:             reason,
		Message:            msg,
		ObservedGeneration: tc.Generation,
	})
}

func truncate(msg string) string {
	if len(msg) > maxConditionMessage {
		return msg[:maxConditionMessage]
	}
	return msg
}

func (r *TLSCertificateReconciler) delegationRecheckInterval() time.Duration {
	if r.DelegationRecheckInterval > 0 {
		return r.DelegationRecheckInterval
	}
	return defaultDelegationRecheckInterval
}

func (r *TLSCertificateReconciler) delegatedRecheckInterval() time.Duration {
	if r.DelegatedRecheckInterval > 0 {
		return r.DelegatedRecheckInterval
	}
	return defaultDelegatedRecheckInterval
}

func (r *TLSCertificateReconciler) resyncInterval() time.Duration {
	if r.ResyncInterval > 0 {
		return r.ResyncInterval
	}
	return defaultResyncInterval
}

// issuingSecretName names the Secret cert-manager writes for certName. The
// service copies it into a Secret named certName that it owns.
func issuingSecretName(certName string) string {
	return certName + issuingSecretSuffix
}

func clusterLabel(clusterName multicluster.ClusterName) string {
	return "cluster-" + strings.ReplaceAll(string(clusterName), "/", "_")
}

func serviceLabels(clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate) map[string]string {
	return map[string]string{
		downstreamclient.UpstreamOwnerClusterNameLabel: clusterLabel(clusterName),
		downstreamclient.UpstreamOwnerGroupLabel:       certificatesv1alpha1.GroupVersion.Group,
		downstreamclient.UpstreamOwnerKindLabel:        "TLSCertificate",
		downstreamclient.UpstreamOwnerNameLabel:        tc.Name,
		downstreamclient.UpstreamOwnerNamespaceLabel:   tc.Namespace,
		UpstreamUIDLabel: string(tc.UID),
		ManagedByLabel:   managedBy,
	}
}

// SetupWithManager registers the reconciler, watching TLSCertificates in every
// engaged project control plane and the cert-manager resources that back them
// on the cert-manager cluster.
func (r *TLSCertificateReconciler) SetupWithManager(mgr mcmanager.Manager) error {
	r.mgr = mgr
	certManager := r.certManagerCluster()
	anchors := mgr.GetLocalManager().GetClient()

	workers := r.MaxConcurrentReconciles
	if workers <= 0 {
		workers = defaultMaxConcurrentReconciles
	}

	opts := controller.TypedOptions[mcreconcile.Request]{MaxConcurrentReconciles: workers}
	if r.skipNameValidation {
		opts.SkipNameValidation = &r.skipNameValidation
	}

	return mcbuilder.ControllerManagedBy(mgr).
		For(&certificatesv1alpha1.TLSCertificate{}, mcbuilder.WithPredicates(tlsCertificateChanged())).
		WithOptions(opts).
		WatchesRawSource(milosource.MustNewClusterSource(
			certManager,
			&cmv1.Certificate{},
			downstreamclient.TypedEnqueueRequestsForUpstreamOwner[*cmv1.Certificate](&certificatesv1alpha1.TLSCertificate{}),
		)).
		WatchesRawSource(milosource.MustNewClusterSource(
			certManager,
			&corev1.Secret{},
			enqueueForCertificateOf(anchors, func(_ context.Context, _ client.Client, s *corev1.Secret) string {
				if s.Labels[UpstreamUIDLabel] == "" {
					return ""
				}
				return strings.TrimSuffix(s.Name, issuingSecretSuffix)
			}),
		)).
		WatchesRawSource(milosource.MustNewClusterSource(
			certManager,
			&acmev1.Order{},
			enqueueForCertificateOf(anchors, func(_ context.Context, _ client.Client, o *acmev1.Order) string {
				return o.Annotations[cmv1.CertificateNameKey]
			}),
		)).
		WatchesRawSource(milosource.MustNewClusterSource(
			certManager,
			&acmev1.Challenge{},
			enqueueForCertificateOf(anchors, func(ctx context.Context, c client.Client, ch *acmev1.Challenge) string {
				owner := metav1.GetControllerOf(ch)
				if owner == nil || owner.Kind != "Order" {
					return ""
				}
				var order acmev1.Order
				if err := c.Get(ctx, types.NamespacedName{Namespace: ch.Namespace, Name: owner.Name}, &order); err != nil {
					return ""
				}
				return order.Annotations[cmv1.CertificateNameKey]
			}),
		)).
		Named("tlscertificate").
		Complete(r)
}

// enqueueForCertificateOf maps a cert-manager cluster object to the
// TLSCertificate that owns the named service-side resource, reading the
// upstream labels from the Certificate or, when renewal is suspended, the
// delegation anchor on the local cluster.
func enqueueForCertificateOf[T client.Object](anchors client.Reader, certificateName func(context.Context, client.Client, T) string) mchandler.TypedEventHandlerFunc[T, mcreconcile.Request] {
	return func(_ multicluster.ClusterName, cl cluster.Cluster) handler.TypedEventHandler[T, mcreconcile.Request] {
		return handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, obj T) []mcreconcile.Request {
			name := certificateName(ctx, cl.GetClient(), obj)
			if name == "" {
				return nil
			}
			if req, ok := ownerOf(ctx, cl.GetClient(), anchors, types.NamespacedName{Namespace: obj.GetNamespace(), Name: name}); ok {
				return []mcreconcile.Request{req}
			}
			return nil
		})
	}
}

func ownerOf(ctx context.Context, certs, anchors client.Reader, key types.NamespacedName) (mcreconcile.Request, bool) {
	var cert cmv1.Certificate
	if err := certs.Get(ctx, key, &cert); err == nil {
		if req, ok := upstreamRequest(cert.Labels); ok {
			return req, true
		}
	}
	var anchor corev1.ConfigMap
	if err := anchors.Get(ctx, key, &anchor); err == nil {
		if req, ok := upstreamRequest(anchor.Labels); ok {
			return req, true
		}
	}
	return mcreconcile.Request{}, false
}

func upstreamRequest(labels map[string]string) (mcreconcile.Request, bool) {
	if labels[downstreamclient.UpstreamOwnerGroupLabel] != certificatesv1alpha1.GroupVersion.Group ||
		labels[downstreamclient.UpstreamOwnerKindLabel] != "TLSCertificate" {
		return mcreconcile.Request{}, false
	}
	clusterName := strings.TrimPrefix(strings.ReplaceAll(labels[downstreamclient.UpstreamOwnerClusterNameLabel], "_", "/"), "cluster-")
	return mcreconcile.Request{
		ClusterName: multicluster.ClusterName(clusterName),
		Request: reconcile.Request{NamespacedName: types.NamespacedName{
			Namespace: labels[downstreamclient.UpstreamOwnerNamespaceLabel],
			Name:      labels[downstreamclient.UpstreamOwnerNameLabel],
		}},
	}, true
}

// managedDenialReason names the Accepted=False reason for a failed managed
// authorization and logs it at a level that fits the cause. A withdrawn
// writer is an expected outcome; an unreachable or failing review is not.
// Issuance is suspended in every case.
func managedDenialReason(ctx context.Context, err error) string {
	var review *managedissuance.ReviewError
	if !errors.As(err, &review) {
		return "ManagedAuthorizationDenied"
	}
	logger := log.FromContext(ctx)
	switch review.Class {
	case managedissuance.ReviewUnavailable:
		logger.Error(review.Cause, "managed writer access review unavailable; issuance suspended")
		return "ManagedAuthorizationUnavailable"
	case managedissuance.ReviewEvaluationFailed:
		logger.Error(review.Cause, "managed writer access review failed to evaluate; issuance suspended")
		return "ManagedAuthorizationEvaluationFailed"
	default:
		logger.Info("managed writer is no longer authorized; issuance suspended", "reason", review.Cause.Error())
		return "ManagedAuthorizationDenied"
	}
}
