// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"slices"

	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
)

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
// projects and domains, sorted and without duplicates.
func CertificateNamespaces(namespace string, projects map[multicluster.ClusterName]string, domains []DomainNamespace) []string {
	mapped := make([]string, 0, len(projects)+len(domains))
	for _, ns := range projects {
		if ns != namespace {
			mapped = append(mapped, ns)
		}
	}
	for _, d := range domains {
		mapped = append(mapped, d.Namespace)
	}
	slices.Sort(mapped)
	return append([]string{namespace}, slices.Compact(mapped)...)
}
