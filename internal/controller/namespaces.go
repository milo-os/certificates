// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"slices"
	"strings"

	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

// DomainNamespace keeps one project's TLSCertificates for names beneath
// Suffix in Namespace. It never applies to another project: a hostname alone
// does not show who asked for the certificate.
type DomainNamespace struct {
	Project   multicluster.ClusterName
	Suffix    string
	Namespace string
}

// matches reports whether every name is beneath the suffix, on a label
// boundary. The suffix itself is not beneath it, and *.suffix is. One name
// elsewhere is enough to fail, so a key that is also valid for another name
// never reaches the readers of Namespace. The comparison is exact because
// TLSCertificate names are lowercase without a trailing dot; any other
// spelling is refused, and does not match here.
func (d DomainNamespace) matches(clusterName multicluster.ClusterName, names []certificatesv1alpha1.DNSName) bool {
	if d.Suffix == "" || clusterName != d.Project || len(names) == 0 {
		return false
	}
	for _, name := range names {
		if !strings.HasSuffix(string(name), "."+d.Suffix) {
			return false
		}
	}
	return true
}

// certificateNamespace returns the namespace that holds the service-side
// resources of the project's TLSCertificates: the cert-manager Certificate and
// the issuing and stored Secrets on the cert-manager cluster, and the
// per-certificate anchor on the local cluster. A project listed in projects
// gets its own namespace, so read access to that namespace reaches only that
// project's keys. Every other project shares namespace.
func certificateNamespace(namespace string, projects map[multicluster.ClusterName]string, clusterName multicluster.ClusterName) string {
	if ns, ok := projects[clusterName]; ok {
		return ns
	}
	return namespace
}

// CertificateNamespaces returns namespace followed by every namespace in
// projects, domains and retired, sorted and without duplicates.
func CertificateNamespaces(namespace string, projects map[multicluster.ClusterName]string, domains []DomainNamespace, retired []string) []string {
	mapped := make([]string, 0, len(projects)+len(domains)+len(retired))
	for _, ns := range projects {
		if ns != namespace {
			mapped = append(mapped, ns)
		}
	}
	for _, d := range domains {
		if d.Namespace != namespace {
			mapped = append(mapped, d.Namespace)
		}
	}
	for _, ns := range retired {
		if ns != namespace {
			mapped = append(mapped, ns)
		}
	}
	slices.Sort(mapped)
	return append([]string{namespace}, slices.Compact(mapped)...)
}
