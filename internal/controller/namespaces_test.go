// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"slices"
	"testing"

	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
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
		[]DomainNamespace{{Namespace: "certs-edge"}, {Namespace: "certs-a"}})
	if want := []string{"shared", "certs-a", "certs-b", "certs-edge"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDomainNamespaceCovers(t *testing.T) {
	d := DomainNamespace{Project: "project-a", Suffix: "edge.example.com", Namespace: "certs-edge"}
	tests := []struct {
		name    string
		project multicluster.ClusterName
		names   []string
		want    bool
	}{
		{name: "name beneath the suffix", names: []string{"a.edge.example.com"}, want: true},
		{name: "deeper name", names: []string{"b.a.edge.example.com"}, want: true},
		{name: "every name beneath", names: []string{"a.edge.example.com", "b.edge.example.com"}, want: true},
		{name: "wildcard of the suffix", names: []string{"*.edge.example.com"}, want: true},
		{name: "wildcard beneath the suffix", names: []string{"*.a.edge.example.com"}, want: true},
		{name: "wildcard that covers the suffix itself", names: []string{"*.example.com"}},
		{name: "the suffix itself", names: []string{"edge.example.com"}},
		{name: "not on a label boundary", names: []string{"a.myedge.example.com"}},
		{name: "suffix in the middle", names: []string{"a.edge.example.com.example.net"}},
		{name: "one other name last", names: []string{"a.edge.example.com", "www.example.net"}},
		{name: "one other name first", names: []string{"www.example.net", "a.edge.example.com"}},
		{name: "upper case", names: []string{"a.EDGE.example.com"}},
		{name: "trailing dot", names: []string{"a.edge.example.com."}},
		{name: "no names"},
		{name: "another project", project: "project-b", names: []string{"a.edge.example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			project := tt.project
			if project == "" {
				project = d.Project
			}
			if got := d.covers(project, tt.names); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}
