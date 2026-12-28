// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

// A TLSCertificate's resources have the same UID-derived name in every
// namespace. When the namespace settings change, copies stay behind in the
// namespaces used before. The functions here find them in every configured
// namespace and decide what happens to them:
//
//   - A copy in the shared namespace or the project's own is kept, and its
//     renewals are still stored, until someone removes it.
//   - A copy anywhere else is outside what that namespace is for. Its
//     cert-manager Certificate is deleted at once, and the rest once the
//     certificate is stored where it belongs.

// allNamespaces returns every configured certificate namespace.
func (r *TLSCertificateReconciler) allNamespaces() []string {
	return CertificateNamespaces(r.CertificateNamespace, r.ProjectNamespaces, r.DomainNamespaces, r.RetiredNamespaces)
}

// otherNamespaces returns every configured certificate namespace but
// namespace.
func (r *TLSCertificateReconciler) otherNamespaces(namespace string) []string {
	return slices.DeleteFunc(r.allNamespaces(), func(ns string) bool { return ns == namespace })
}

// mayKeep reports whether a copy the project's certificate left in namespace
// may stay there.
func (r *TLSCertificateReconciler) mayKeep(clusterName multicluster.ClusterName, namespace string) bool {
	return namespace == r.CertificateNamespace || namespace == r.ProjectNamespaces[clusterName]
}

// suspendIn deletes tc's cert-manager Certificate in each of namespaces, and
// carries on past a failure so one namespace cannot keep another renewing.
func (r *TLSCertificateReconciler) suspendIn(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, certName string, namespaces []string) error {
	var errs []error
	for _, namespace := range namespaces {
		cert, err := r.certificateIn(ctx, tc, namespace, certName)
		if err == nil {
			err = r.suspend(ctx, cert)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// suspendMisplaced stops renewal of tc wherever its copy may not stay.
func (r *TLSCertificateReconciler) suspendMisplaced(ctx context.Context, clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate, namespace, certName string) error {
	return r.suspendIn(ctx, tc, certName, slices.DeleteFunc(r.otherNamespaces(namespace), func(ns string) bool {
		return r.mayKeep(clusterName, ns)
	}))
}

// settleCopies stores renewals of the copies that may stay and, when stored
// says namespace holds a usable certificate, removes the ones that may not.
func (r *TLSCertificateReconciler) settleCopies(ctx context.Context, clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate, namespace, certName string, stored bool) error {
	certManager, local := r.certManagerCluster().GetClient(), r.mgr.GetLocalManager().GetClient()
	for _, ns := range r.otherNamespaces(namespace) {
		if r.mayKeep(clusterName, ns) {
			cert, err := r.certificateIn(ctx, tc, ns, certName)
			if err != nil {
				return err
			}
			if cert != nil {
				if _, err := r.storeIssued(ctx, tc, ns, certName); err != nil {
					return err
				}
			}
			continue
		}
		if !stored {
			continue
		}
		held, err := holdsAny(ctx, certManager, local, ns, certName)
		if err != nil {
			return err
		}
		if held {
			if err := deleteServiceResources(ctx, certManager, local, ns, certName); err != nil {
				return err
			}
		}
	}
	return nil
}

// newestCopy returns the latest usable certificate stored for tc in a
// namespace other than namespace, or nil. It only reads: a key pair is never
// copied between namespaces.
func (r *TLSCertificateReconciler) newestCopy(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, namespace, certName string) (*corev1.Secret, error) {
	var newest *corev1.Secret
	var issued time.Time
	for _, ns := range r.otherNamespaces(namespace) {
		var secret corev1.Secret
		if err := r.certManagerCluster().GetClient().Get(ctx, types.NamespacedName{Namespace: ns, Name: certName}, &secret); err != nil {
			if client.IgnoreNotFound(err) != nil {
				return nil, fmt.Errorf("getting stored secret in %s: %w", ns, err)
			}
			continue
		}
		if notBefore, ok := usable(&secret, tc); ok && (newest == nil || notBefore.After(issued)) {
			newest, issued = &secret, notBefore
		}
	}
	return newest, nil
}

// usable reports whether secret holds an unexpired certificate for tc, and
// when it was issued.
func usable(secret *corev1.Secret, tc *certificatesv1alpha1.TLSCertificate) (time.Time, bool) {
	if secret == nil {
		return time.Time{}, false
	}
	leaf, ok := validIssued(secret, tc)
	if !ok || !time.Now().Before(leaf.NotAfter) {
		return time.Time{}, false
	}
	return leaf.NotBefore, true
}

// certificateIn returns tc's cert-manager Certificate in namespace, or nil.
func (r *TLSCertificateReconciler) certificateIn(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, namespace, certName string) (*cmv1.Certificate, error) {
	var cert cmv1.Certificate
	if err := r.certManagerCluster().GetClient().Get(ctx, types.NamespacedName{Namespace: namespace, Name: certName}, &cert); err != nil {
		if client.IgnoreNotFound(err) != nil {
			return nil, fmt.Errorf("getting certificate %s in %s: %w", certName, namespace, err)
		}
		return nil, nil
	}
	if cert.Labels[UpstreamUIDLabel] != string(tc.UID) {
		return nil, nil
	}
	return &cert, nil
}

func holdsAny(ctx context.Context, certManager, local client.Client, namespace, certName string) (bool, error) {
	for _, get := range []struct {
		c    client.Client
		name string
		obj  client.Object
	}{
		{certManager, certName, &cmv1.Certificate{}},
		{certManager, issuingSecretName(certName), &corev1.Secret{}},
		{certManager, certName, &corev1.Secret{}},
		{local, certName, &corev1.ConfigMap{}},
	} {
		err := get.c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: get.name}, get.obj)
		if err == nil {
			return true, nil
		}
		if client.IgnoreNotFound(err) != nil {
			return false, fmt.Errorf("getting %T %s/%s: %w", get.obj, namespace, get.name, err)
		}
	}
	return false, nil
}

// adoptDelegationHistory copies the most recent delegation record of tc's
// anchors in the other namespaces to anchor when anchor's own is older or
// absent, and reports whether it did. Without it a change of namespace would
// restart the failure count, or bring back a count that is long out of date.
func (r *TLSCertificateReconciler) adoptDelegationHistory(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, anchor *corev1.ConfigMap) (bool, error) {
	var from *corev1.ConfigMap
	latest := lastConfirmedAt(anchor)
	for _, ns := range r.otherNamespaces(anchor.Namespace) {
		var other corev1.ConfigMap
		if err := r.mgr.GetLocalManager().GetClient().Get(ctx, types.NamespacedName{Namespace: ns, Name: anchor.Name}, &other); err != nil {
			if client.IgnoreNotFound(err) != nil {
				return false, fmt.Errorf("getting anchor %s in %s: %w", anchor.Name, ns, err)
			}
			continue
		}
		if at := lastConfirmedAt(&other); other.Labels[UpstreamUIDLabel] == string(tc.UID) && at.After(latest) {
			from, latest = &other, at
		}
	}
	if from == nil {
		return false, nil
	}
	readDelegationRecord(from).write(anchor)
	return true, nil
}

func lastConfirmedAt(anchor *corev1.ConfigMap) time.Time {
	at, _ := time.Parse(time.RFC3339, anchor.Annotations[delegationLastConfirmedAnnotation])
	return at
}
