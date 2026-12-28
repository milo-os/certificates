// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"fmt"
	"strings"

	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

// MoveToAnnotation, set by an operator on a certificate's anchor, moves that
// certificate to the named namespace. Anchors are on the service cluster, out
// of reach of whoever requests certificates.
const MoveToAnnotation = "certificates.miloapis.com/move-to"

// DomainNamespace keeps one project's certificates for names beneath Suffix in
// Namespace. The project is part of the match because a hostname alone does
// not show who asked for the certificate.
type DomainNamespace struct {
	Project   multicluster.ClusterName
	Suffix    string
	Namespace string
}

// covers reports whether every name is beneath the suffix, on a label
// boundary. The suffix itself is not beneath it, and *.suffix is. One name
// elsewhere is enough to fail, because the key is then valid for that name
// too. The comparison is exact: the API accepts names only in lower case and
// without a trailing dot.
func (d DomainNamespace) covers(clusterName multicluster.ClusterName, names []string) bool {
	if clusterName != d.Project || len(names) == 0 {
		return false
	}
	for _, name := range names {
		if !strings.HasSuffix(name, "."+d.Suffix) {
			return false
		}
	}
	return true
}

// CheckHeld returns an error when the namespace holds a certificate that d
// does not cover, which happens when the namespace is given to another project
// or suffix before it is empty. The readers must not be caches.
func (d DomainNamespace) CheckHeld(ctx context.Context, certManager, local client.Reader) error {
	refuse := func(name string) error {
		return fmt.Errorf("namespace %q still holds %s, which project %q and suffix %q do not cover: move or delete it first", d.Namespace, name, d.Project, d.Suffix)
	}
	opts := []client.ListOption{client.InNamespace(d.Namespace), client.HasLabels{UpstreamUIDLabel}}

	var anchors corev1.ConfigMapList
	if err := local.List(ctx, &anchors, opts...); err != nil {
		return fmt.Errorf("listing anchors in %q: %w", d.Namespace, err)
	}
	for i := range anchors.Items {
		if req, ok := upstreamRequest(anchors.Items[i].Labels); !ok || req.ClusterName != d.Project {
			return refuse(anchors.Items[i].Name)
		}
	}
	var certs cmv1.CertificateList
	if err := certManager.List(ctx, &certs, opts...); err != nil {
		return fmt.Errorf("listing certificates in %q: %w", d.Namespace, err)
	}
	for i := range certs.Items {
		if req, ok := upstreamRequest(certs.Items[i].Labels); !ok || !d.covers(req.ClusterName, certs.Items[i].Spec.DNSNames) {
			return refuse(certs.Items[i].Name)
		}
	}
	// A suspended certificate has no Certificate, only the stored key pair.
	var secrets corev1.SecretList
	if err := certManager.List(ctx, &secrets, opts...); err != nil {
		return fmt.Errorf("listing secrets in %q: %w", d.Namespace, err)
	}
	for i := range secrets.Items {
		leaf, err := parseLeaf(secrets.Items[i].Data[corev1.TLSCertKey])
		if err != nil {
			continue
		}
		if !d.covers(d.Project, leaf.DNSNames) {
			return refuse(secrets.Items[i].Name)
		}
	}
	return nil
}

// home is where a certificate's service-side resources are. movingFrom names
// the namespace an operator is moving it out of, if any.
type home struct {
	namespace  string
	movingFrom string
}

// candidates returns every namespace that may hold a certificate of the
// project: its base namespace, which is the project's own or the shared one,
// and with domain namespaces configured also those and the shared one.
func (r *TLSCertificateReconciler) candidates(clusterName multicluster.ClusterName) []string {
	base := r.namespaceFor(clusterName)
	namespaces := []string{base}
	if len(r.DomainNamespaces) > 0 && base != r.CertificateNamespace {
		namespaces = append(namespaces, r.CertificateNamespace)
	}
	for _, d := range r.DomainNamespaces {
		namespaces = append(namespaces, d.Namespace)
	}
	return namespaces
}

// place finds the namespace of tc's service-side resources. It chooses one
// only for a certificate that has none yet: a domain namespace that covers
// it, or else the base namespace. After that the certificate stays where its
// anchor is, whatever the settings become, until an operator marks the anchor
// with MoveToAnnotation. An error means it cannot tell, and nothing may be
// created then.
//
// With no domain namespaces the answer is always the base namespace.
func (r *TLSCertificateReconciler) place(ctx context.Context, clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate, certName string) (home, error) {
	base := r.namespaceFor(clusterName)
	if len(r.DomainNamespaces) == 0 {
		return home{namespace: base}, nil
	}

	allowed := map[string]bool{base: true}
	covering := ""
	for _, d := range r.DomainNamespaces {
		if d.covers(clusterName, namesOf(tc)) {
			allowed[d.Namespace], covering = true, d.Namespace
		}
	}

	anchored, err := r.anchoredIn(ctx, r.mgr.GetLocalManager().GetClient(), clusterName, tc, certName)
	if err != nil {
		return home{}, err
	}
	if len(anchored) == 0 {
		if covering == "" {
			return home{namespace: base}, nil
		}
		return r.placeNew(ctx, clusterName, tc, certName, covering)
	}

	// An anchor in a domain namespace outranks one in the base namespace,
	// where an earlier project mapping may have left a copy. A marked anchor
	// gives way to the namespace it names.
	var settled, leaving []string
	moveTo := map[string]string{}
	for _, anchor := range anchored {
		if to := anchor.Annotations[MoveToAnnotation]; allowed[to] && to != anchor.Namespace {
			moveTo[anchor.Namespace] = to
		} else if to != "" {
			log.FromContext(ctx).Info("ignoring a move to a namespace this certificate may not use", "certificate", certName, "from", anchor.Namespace, "to", to)
		}
		switch {
		case anchor.Namespace == base || anchor.Namespace == r.CertificateNamespace:
		case moveTo[anchor.Namespace] == "":
			settled = append(settled, anchor.Namespace)
		default:
			leaving = append(leaving, anchor.Namespace)
		}
	}
	switch {
	case len(settled) == 1:
		for from, to := range moveTo {
			if to == settled[0] {
				return home{namespace: to, movingFrom: from}, nil
			}
		}
		return home{namespace: settled[0]}, nil
	case len(settled) == 0 && len(leaving) == 1:
		return home{namespace: moveTo[leaving[0]], movingFrom: leaving[0]}, nil
	case len(settled) == 0 && len(leaving) == 0:
		for from, to := range moveTo {
			return home{namespace: to, movingFrom: from}, nil
		}
		return home{namespace: base}, nil
	}
	return home{}, fmt.Errorf("certificate %s has anchors in several domain namespaces: %s", certName, strings.Join(append(settled, leaving...), ", "))
}

// placeNew returns covering for a certificate that has no anchor, after
// asking the API servers rather than the caches whether it has resources
// somewhere after all.
func (r *TLSCertificateReconciler) placeNew(ctx context.Context, clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate, certName, covering string) (home, error) {
	anchored, err := r.anchoredIn(ctx, r.mgr.GetLocalManager().GetAPIReader(), clusterName, tc, certName)
	if err != nil {
		return home{}, err
	}
	if len(anchored) > 0 {
		return home{}, fmt.Errorf("anchor of certificate %s in %s is not in the cache yet", certName, anchored[0].Namespace)
	}
	var held []string
	for _, namespace := range r.candidates(clusterName) {
		for _, obj := range []client.Object{&cmv1.Certificate{}, &corev1.Secret{}} {
			ok, err := getOwned(ctx, r.certManagerCluster().GetAPIReader(), tc, namespace, certName, obj)
			if err != nil {
				return home{}, err
			}
			if ok {
				held = append(held, namespace)
				break
			}
		}
	}
	switch len(held) {
	case 0:
		return home{namespace: covering}, nil
	case 1:
		if held[0] == r.CertificateNamespace {
			return home{namespace: r.namespaceFor(clusterName)}, nil
		}
		return home{namespace: held[0]}, nil
	}
	return home{}, fmt.Errorf("certificate %s has no anchor and resources in several namespaces: %s", certName, strings.Join(held, ", "))
}

// anchoredIn returns tc's anchors in the namespaces that may hold them.
func (r *TLSCertificateReconciler) anchoredIn(ctx context.Context, reader client.Reader, clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate, certName string) ([]corev1.ConfigMap, error) {
	var anchors []corev1.ConfigMap
	for _, namespace := range r.candidates(clusterName) {
		var anchor corev1.ConfigMap
		ok, err := getOwned(ctx, reader, tc, namespace, certName, &anchor)
		if err != nil {
			return nil, err
		}
		if ok {
			anchors = append(anchors, anchor)
		}
	}
	return anchors, nil
}

// getOwned reads obj and reports whether it exists and belongs to tc.
func getOwned(ctx context.Context, reader client.Reader, tc *certificatesv1alpha1.TLSCertificate, namespace, name string, obj client.Object) (bool, error) {
	if err := reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, obj); err != nil {
		if client.IgnoreNotFound(err) == nil {
			return false, nil
		}
		return false, fmt.Errorf("getting %T %s/%s: %w", obj, namespace, name, err)
	}
	return obj.GetLabels()[UpstreamUIDLabel] == string(tc.UID), nil
}

// startMove takes over from the namespace tc is moving out of, once its anchor
// in the new one exists. The old cert-manager Certificate goes, so only one
// renews, and the old key pair stays until finishMove.
func (r *TLSCertificateReconciler) startMove(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, h home, anchor *corev1.ConfigMap, certName string) error {
	if h.movingFrom == "" {
		return nil
	}
	if _, ok := anchor.Annotations[MoveToAnnotation]; ok {
		// Left from an earlier move the other way.
		delete(anchor.Annotations, MoveToAnnotation)
		if err := r.mgr.GetLocalManager().GetClient().Update(ctx, anchor); err != nil {
			return fmt.Errorf("clearing the move of %s: %w", certName, err)
		}
	}
	var cert cmv1.Certificate
	ok, err := getOwned(ctx, r.certManagerCluster().GetClient(), tc, h.movingFrom, certName, &cert)
	if err != nil || !ok {
		return err
	}
	return r.suspend(ctx, &cert)
}

// finishMove removes what is left in the namespace a certificate moved out of.
// Call it only when the certificate is stored in its new one. The anchor goes
// last, so an interrupted removal is taken up again.
func (r *TLSCertificateReconciler) finishMove(ctx context.Context, h home, certName string) error {
	if h.movingFrom == "" {
		return nil
	}
	if err := deleteServiceResources(ctx, r.certManagerCluster().GetClient(), r.mgr.GetLocalManager().GetClient(), h.movingFrom, certName); err != nil {
		return err
	}
	log.FromContext(ctx).Info("moved certificate", "certificate", certName, "from", h.movingFrom, "to", h.namespace)
	return nil
}

func namesOf(tc *certificatesv1alpha1.TLSCertificate) []string {
	names := make([]string, 0, len(tc.Spec.DNSNames))
	for _, n := range tc.Spec.DNSNames {
		names = append(names, string(n))
	}
	return names
}
