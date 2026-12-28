// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"slices"
	"testing"

	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

func TestCertificateNamespace(t *testing.T) {
	projects := map[multicluster.ClusterName]string{"project-a": "certs-a"}
	if got := certificateNamespace("shared", projects, "project-a"); got != "certs-a" {
		t.Errorf("mapped project got %q", got)
	}
	if got := certificateNamespace("shared", projects, "project-b"); got != "shared" {
		t.Errorf("unmapped project got %q", got)
	}
	if got := certificateNamespace("shared", nil, "project-a"); got != "shared" {
		t.Errorf("no mapping got %q", got)
	}
}

func TestCertificateNamespaces(t *testing.T) {
	got := CertificateNamespaces("shared", map[multicluster.ClusterName]string{"b": "certs-b", "a": "certs-a", "c": "shared"},
		[]DomainNamespace{{Namespace: "certs-edge"}, {Namespace: "certs-a"}, {Namespace: "shared"}}, []string{"certs-old", "shared"})
	if want := []string{"shared", "certs-a", "certs-b", "certs-edge", "certs-old"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDomainNamespaceMatches(t *testing.T) {
	d := DomainNamespace{Project: "project-a", Suffix: "edge.example.com", Namespace: "certs-edge"}
	tests := []struct {
		name    string
		project multicluster.ClusterName
		names   []certificatesv1alpha1.DNSName
		want    bool
	}{
		{name: "name beneath the suffix", names: []certificatesv1alpha1.DNSName{"a.edge.example.com"}, want: true},
		{name: "deeper name", names: []certificatesv1alpha1.DNSName{"b.a.edge.example.com"}, want: true},
		{name: "every name beneath", names: []certificatesv1alpha1.DNSName{"a.edge.example.com", "b.edge.example.com"}, want: true},
		{name: "wildcard of the suffix", names: []certificatesv1alpha1.DNSName{"*.edge.example.com"}, want: true},
		{name: "wildcard beneath the suffix", names: []certificatesv1alpha1.DNSName{"*.a.edge.example.com"}, want: true},
		{name: "wildcard that covers the suffix itself", names: []certificatesv1alpha1.DNSName{"*.example.com"}},
		{name: "the suffix itself", names: []certificatesv1alpha1.DNSName{"edge.example.com"}},
		{name: "not on a label boundary", names: []certificatesv1alpha1.DNSName{"a.myedge.example.com"}},
		{name: "suffix in the middle", names: []certificatesv1alpha1.DNSName{"a.edge.example.com.example.net"}},
		{name: "one other name last", names: []certificatesv1alpha1.DNSName{"a.edge.example.com", "www.example.net"}},
		{name: "one other name first", names: []certificatesv1alpha1.DNSName{"www.example.net", "a.edge.example.com"}},
		{name: "upper case", names: []certificatesv1alpha1.DNSName{"a.EDGE.example.com"}},
		{name: "trailing dot", names: []certificatesv1alpha1.DNSName{"a.edge.example.com."}},
		{name: "no names"},
		{name: "another project", project: "project-b", names: []certificatesv1alpha1.DNSName{"a.edge.example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			project := tt.project
			if project == "" {
				project = d.Project
			}
			if got := d.matches(project, tt.names); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}
