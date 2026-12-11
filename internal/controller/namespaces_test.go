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
	got := CertificateNamespaces("shared", map[multicluster.ClusterName]string{"b": "certs-b", "a": "certs-a", "c": "shared"})
	if want := []string{"shared", "certs-a", "certs-b"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
