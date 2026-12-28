// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	acmev1 "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	"go.miloapis.com/certificates/internal/config"
	"go.miloapis.com/certificates/internal/controller"
	"go.miloapis.com/certificates/internal/managedissuance"
)

func TestDefaultFlagsRequireServiceIdentitiesWithWebhook(t *testing.T) {
	cmd := newOperatorCommand(BuildInfo{})
	if err := cmd.Flags().Parse(nil); err != nil {
		t.Fatal(err)
	}
	writers, _ := cmd.Flags().GetStringSlice("allowed-writer-identities")
	services, _ := cmd.Flags().GetStringSlice("service-identities")
	deleters, _ := cmd.Flags().GetStringSlice("allowed-deleter-identities")
	denied, _ := cmd.Flags().GetStringSlice("denied-domain-suffixes")
	f := issuanceFlags{
		certificateNamespace: "certificates-system",
		writerIdentities:     writers,
		serviceIdentities:    services,
		deleterIdentities:    deleters,
		deniedDomainSuffixes: denied,
	}

	if err := f.validateWebhook(true); err == nil {
		t.Fatal("expected default flags to be refused when the webhook is enabled")
	}
	if err := f.validateWebhook(false); err != nil {
		t.Fatalf("expected default flags to be accepted without the webhook, got %v", err)
	}
	f.serviceIdentities = []string{"system:control@certificates.miloapis.com"}
	if err := f.validateWebhook(true); err != nil {
		t.Fatalf("expected service identities to satisfy the webhook check, got %v", err)
	}

	if len(deleters) == 0 || deleters[0] != "system:control@platform.miloapis.com" {
		t.Errorf("default --allowed-deleter-identities must include Milo's controller manager, got %v", deleters)
	}

	for _, want := range []string{"datumproxy.net", "datum.net", "datum-staging.net", "datumdomains.net", "miloapis.com", "datumapis.com"} {
		found := false
		for _, d := range denied {
			found = found || d == want
		}
		if !found {
			t.Errorf("default --denied-domain-suffixes is missing %s", want)
		}
	}
}

func TestDNS01FlagsMustBeSetTogether(t *testing.T) {
	f := issuanceFlags{certificateNamespace: "certificates-system", dns01ClusterIssuer: "dns01"}
	if err := f.validate(); err == nil {
		t.Fatal("expected an error when the delegation zone is missing")
	}
	f.dns01DelegationZone = "acme-dns.example.net"
	if err := f.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestManagedIssuanceFlags(t *testing.T) {
	flags := issuanceFlags{certificateNamespace: "certificates-system", dns01ClusterIssuer: "dns01", dns01DelegationZone: "acme.example.net"}
	if err := flags.validate(); err != nil {
		t.Fatal(err)
	}
	flags.managedIssuanceKubeconfig = "/etc/certificates/managed-issuance/kubeconfig.yaml"
	if err := flags.validate(); err == nil {
		t.Fatal("partial managed configuration accepted")
	}
	flags.managedIssuance = managedissuance.Authorizer{ClusterName: "service-project", Namespace: "connect", DomainSuffix: "connect.example.com"}
	flags.managedWriters = []string{"system:managed-writer@example.com=writer-uid"}
	if err := flags.validate(); err != nil {
		t.Fatal(err)
	}
	flags.managedIssuance.DomainSuffix = "*.example.com"
	if err := flags.validate(); err == nil {
		t.Fatal("wildcard domain boundary accepted")
	}
	command := newOperatorCommand(BuildInfo{})
	if err := command.Flags().Parse([]string{"--server-config=config.yaml", "--managed-issuance-kubeconfig=reader.yaml", "--managed-issuance-cluster-name=project", "--managed-issuance-namespace=connect", "--managed-issuance-domain-suffix=connect.example.com", "--managed-issuance-writer-identities=system:managed-writer@example.com"}); err != nil {
		t.Fatal(err)
	}
}

type stubReader struct {
	client.Reader
	err error
	got client.ObjectKey
	gvk schema.GroupVersionKind
}

func (r *stubReader) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	r.got = key
	r.gvk = obj.GetObjectKind().GroupVersionKind()
	return r.err
}

func TestProjectChecker(t *testing.T) {
	gr := schema.GroupResource{Group: "resourcemanager.miloapis.com", Resource: "projects"}
	tests := []struct {
		name    string
		err     error
		exists  bool
		wantErr bool
	}{
		{name: "found", exists: true},
		{name: "not found", err: apierrors.NewNotFound(gr, "p")},
		{name: "timeout", err: apierrors.NewTimeoutError("slow", 1), exists: false, wantErr: true},
		{name: "forbidden", err: apierrors.NewForbidden(gr, "p", errors.New("denied")), exists: false, wantErr: true},
		{name: "context deadline", err: context.DeadlineExceeded, exists: false, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := &stubReader{err: tt.err}
			exists, err := projectChecker(reader, false).ProjectExists(context.Background(), multicluster.ClusterName("p"))
			if exists != tt.exists || (err != nil) != tt.wantErr {
				t.Fatalf("got exists=%v err=%v, want exists=%v wantErr=%v", exists, err, tt.exists, tt.wantErr)
			}
			if reader.got != (client.ObjectKey{Name: "p"}) || reader.gvk.Kind != "Project" {
				t.Fatalf("looked up %v %v", reader.gvk, reader.got)
			}
		})
	}

	reader := &stubReader{}
	if _, err := projectChecker(reader, true).ProjectExists(context.Background(), "p"); err != nil || reader.gvk.Kind != "ProjectControlPlane" {
		t.Fatalf("internal discovery looked up %v (err %v)", reader.gvk, err)
	}
}

func TestCertManagerClusterUnsetKeepsLocalCluster(t *testing.T) {
	cl, err := newCertManagerCluster(context.Background(), "", []string{"certificates-system"})
	if err != nil || cl != nil {
		t.Fatalf("expected no separate cluster without a kubeconfig, got %v (err %v)", cl, err)
	}

	objects := localCacheObjects([]string{"certificates-system", "certificates-project-a"}, false)
	for _, obj := range []client.Object{&corev1.ConfigMap{}, &corev1.Secret{}, &cmv1.Certificate{}, &acmev1.Order{}, &acmev1.Challenge{}} {
		if !cachesType(objects, obj, "certificates-system", "certificates-project-a") {
			t.Errorf("local cache must scope %T to exactly the certificate namespaces", obj)
		}
	}
}

func TestProjectCertificateNamespaces(t *testing.T) {
	tests := []struct {
		name    string
		values  []string
		want    map[multicluster.ClusterName]string
		wantErr bool
	}{
		{name: "none", want: map[multicluster.ClusterName]string{}},
		{name: "two projects", values: []string{"project-a=certs-a", "project-b=certs-b"},
			want: map[multicluster.ClusterName]string{"project-a": "certs-a", "project-b": "certs-b"}},
		{name: "missing separator", values: []string{"project-a"}, wantErr: true},
		{name: "empty project", values: []string{"=certs-a"}, wantErr: true},
		{name: "invalid namespace", values: []string{"project-a=Certs_A"}, wantErr: true},
		{name: "shared namespace", values: []string{"project-a=certificates-system"}, wantErr: true},
		{name: "project listed twice", values: []string{"project-a=certs-a", "project-a=certs-b"}, wantErr: true},
		{name: "namespace given twice", values: []string{"project-a=certs-a", "project-b=certs-a"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := issuanceFlags{certificateNamespace: "certificates-system", projectNamespaces: tt.values}
			got, err := f.projects()
			if (err != nil) != tt.wantErr {
				t.Fatalf("got err %v, wantErr %v", err, tt.wantErr)
			}
			if (f.validate() != nil) != tt.wantErr {
				t.Fatalf("validate disagrees with projects for %v", tt.values)
			}
			if !tt.wantErr && !maps.Equal(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDomainCertificateNamespaces(t *testing.T) {
	tests := []struct {
		name     string
		projects []string
		values   []string
		want     []controller.DomainNamespace
		wantErr  bool
	}{
		{name: "none"},
		{name: "one suffix in two projects", values: []string{"project-a/edge.example.com=certs-a", "project-b/edge.example.com=certs-b"},
			want: []controller.DomainNamespace{
				{Project: "project-a", Suffix: "edge.example.com", Namespace: "certs-a"},
				{Project: "project-b", Suffix: "edge.example.com", Namespace: "certs-b"},
			}},
		{name: "alongside the project's own namespace", projects: []string{"project-a=certs-a"}, values: []string{"project-a/edge.example.com=certs-edge"},
			want: []controller.DomainNamespace{{Project: "project-a", Suffix: "edge.example.com", Namespace: "certs-edge"}}},
		{name: "suffixes that only look alike", values: []string{"project-a/edge.example.com=certs-a", "project-a/myedge.example.com=certs-b"},
			want: []controller.DomainNamespace{
				{Project: "project-a", Suffix: "edge.example.com", Namespace: "certs-a"},
				{Project: "project-a", Suffix: "myedge.example.com", Namespace: "certs-b"},
			}},
		{name: "empty value", values: []string{""}, wantErr: true},
		{name: "missing namespace", values: []string{"project-a/edge.example.com"}, wantErr: true},
		{name: "missing project", values: []string{"edge.example.com=certs-a"}, wantErr: true},
		{name: "empty project", values: []string{"/edge.example.com=certs-a"}, wantErr: true},
		{name: "empty suffix", values: []string{"project-a/=certs-a"}, wantErr: true},
		{name: "single-label suffix", values: []string{"project-a/com=certs-a"}, wantErr: true},
		{name: "upper-case suffix", values: []string{"project-a/Edge.example.com=certs-a"}, wantErr: true},
		{name: "suffix with a trailing dot", values: []string{"project-a/edge.example.com.=certs-a"}, wantErr: true},
		{name: "suffix with a leading dot", values: []string{"project-a/.edge.example.com=certs-a"}, wantErr: true},
		{name: "wildcard suffix", values: []string{"project-a/*.edge.example.com=certs-a"}, wantErr: true},
		{name: "invalid namespace", values: []string{"project-a/edge.example.com=Certs_A"}, wantErr: true},
		{name: "shared namespace", values: []string{"project-a/edge.example.com=certificates-system"}, wantErr: true},
		{name: "namespace of a project", projects: []string{"project-a=certs-a"}, values: []string{"project-a/edge.example.com=certs-a"}, wantErr: true},
		{name: "namespace given twice", values: []string{"project-a/edge.example.com=certs-a", "project-b/edge.example.com=certs-a"}, wantErr: true},
		{name: "suffix listed twice", values: []string{"project-a/edge.example.com=certs-a", "project-a/edge.example.com=certs-b"}, wantErr: true},
		{name: "narrower suffix second", values: []string{"project-a/edge.example.com=certs-a", "project-a/eu.edge.example.com=certs-b"}, wantErr: true},
		{name: "narrower suffix first", values: []string{"project-a/eu.edge.example.com=certs-a", "project-a/edge.example.com=certs-b"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := issuanceFlags{certificateNamespace: "certificates-system", projectNamespaces: tt.projects, domainNamespaces: tt.values}
			got, err := f.domains()
			if (err != nil) != tt.wantErr {
				t.Fatalf("got err %v, wantErr %v", err, tt.wantErr)
			}
			if (f.validate() != nil) != tt.wantErr {
				t.Fatalf("validate disagrees with domains for %v", tt.values)
			}
			if !tt.wantErr && !slices.Equal(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRetiredCertificateNamespaces(t *testing.T) {
	tests := []struct {
		name    string
		values  []string
		wantErr bool
	}{
		{name: "none"},
		{name: "two namespaces", values: []string{"certs-old", "certs-older"}},
		{name: "empty", values: []string{""}, wantErr: true},
		{name: "invalid", values: []string{"Certs_Old"}, wantErr: true},
		{name: "shared namespace", values: []string{"certificates-system"}, wantErr: true},
		{name: "namespace of a project", values: []string{"certs-a"}, wantErr: true},
		{name: "namespace of a domain", values: []string{"certs-edge"}, wantErr: true},
		{name: "listed twice", values: []string{"certs-old", "certs-old"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := issuanceFlags{
				certificateNamespace: "certificates-system",
				projectNamespaces:    []string{"project-a=certs-a"},
				domainNamespaces:     []string{"project-a/edge.example.com=certs-edge"},
				retiredNamespaces:    tt.values,
			}
			if err := f.validate(); (err != nil) != tt.wantErr {
				t.Fatalf("got err %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestCertManagerClusterSetMovesIssuanceOffTheLocalCache(t *testing.T) {
	objects := localCacheObjects([]string{"certificates-system"}, true)
	if !cachesType(objects, &corev1.ConfigMap{}, "certificates-system") {
		t.Error("delegation anchors must stay in the local cache")
	}
	for _, obj := range []client.Object{&corev1.Secret{}, &cmv1.Certificate{}, &acmev1.Order{}, &acmev1.Challenge{}} {
		if cachesType(objects, obj) {
			t.Errorf("local cache must not watch %T when cert-manager runs elsewhere", obj)
		}
	}

	if _, err := newCertManagerCluster(context.Background(), filepath.Join(t.TempDir(), "missing"), []string{"certificates-system"}); err == nil {
		t.Fatal("expected an unreadable cert-manager kubeconfig to fail startup")
	}
}

func TestCertManagerKubeconfigPathDecodes(t *testing.T) {
	data := []byte("apiVersion: apiserver.config.miloapis.com/v1alpha1\nkind: TLSCertificateOperator\ncertManagerKubeconfigPath: /etc/karmada/kubeconfig\n")
	var cfg config.TLSCertificateOperator
	if err := runtime.DecodeInto(codecs.UniversalDecoder(), data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.CertManagerKubeconfigPath != "/etc/karmada/kubeconfig" {
		t.Fatalf("got %q", cfg.CertManagerKubeconfigPath)
	}
}

func TestRequireNamespace(t *testing.T) {
	gr := schema.GroupResource{Resource: "namespaces"}
	tests := []struct {
		name    string
		err     error
		wantErr bool
	}{
		{name: "present"},
		{name: "missing", err: apierrors.NewNotFound(gr, "certificates-system"), wantErr: true},
		{name: "forbidden", err: apierrors.NewForbidden(gr, "certificates-system", errors.New("denied")), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := &stubReader{err: tt.err}
			err := requireNamespace(context.Background(), reader, "certificates-system")
			if (err != nil) != tt.wantErr {
				t.Fatalf("got err=%v, wantErr=%v", err, tt.wantErr)
			}
			if reader.got != (client.ObjectKey{Name: "certificates-system"}) {
				t.Fatalf("looked up %v", reader.got)
			}
		})
	}
}

// cachesType reports whether objects caches want, scoped to exactly
// namespaces, or to anything when namespaces is empty.
func cachesType(objects map[client.Object]cache.ByObject, want client.Object, namespaces ...string) bool {
	for obj, by := range objects {
		if reflect.TypeOf(obj) != reflect.TypeOf(want) {
			continue
		}
		if len(namespaces) == 0 {
			return true
		}
		if len(by.Namespaces) != len(namespaces) {
			return false
		}
		for _, ns := range namespaces {
			if _, ok := by.Namespaces[ns]; !ok {
				return false
			}
		}
		return true
	}
	return false
}

func TestManagedIssuanceWriterFlags(t *testing.T) {
	base := []string{"--server-config=config.yaml", "--managed-issuance-kubeconfig=reader.yaml", "--managed-issuance-cluster-name=project", "--managed-issuance-namespace=connect", "--managed-issuance-domain-suffix=connect.example.com"}
	pair := func(identity, uid string) managedissuance.Writer {
		return managedissuance.Writer{Identity: identity, UID: uid}
	}
	for _, tt := range []struct {
		name    string
		args    []string
		want    []managedissuance.Writer
		wantErr string
	}{
		{name: "one pair", args: []string{"--managed-issuance-writer=a@example.com=uid-a"}, want: []managedissuance.Writer{pair("a@example.com", "uid-a")}},
		{name: "repeated pairs", args: []string{"--managed-issuance-writer=a@example.com=uid-a", "--managed-issuance-writer=b@example.com=uid-b"}, want: []managedissuance.Writer{pair("a@example.com", "uid-a"), pair("b@example.com", "uid-b")}},
		{name: "legacy singular", args: []string{"--managed-issuance-writer-identities=a@example.com", "--managed-issuance-writer-uid=uid-a"}, want: []managedissuance.Writer{pair("a@example.com", "uid-a")}},
		{name: "legacy several identities", args: []string{"--managed-issuance-writer-identities=a@example.com,b@example.com", "--managed-issuance-writer-uid=uid-a"}, wantErr: "--managed-issuance-writer="},
		{name: "legacy several uids", args: []string{"--managed-issuance-writer-identities=a@example.com", "--managed-issuance-writer-uid=uid-a", "--managed-issuance-writer-uid=uid-b"}, wantErr: "--managed-issuance-writer="},
		{name: "legacy identity without uid", args: []string{"--managed-issuance-writer-identities=a@example.com"}, wantErr: "required together"},
		{name: "mixed old and new", args: []string{"--managed-issuance-writer=a@example.com=uid-a", "--managed-issuance-writer-uid=uid-b"}, wantErr: "cannot be combined"},
		{name: "duplicate identity", args: []string{"--managed-issuance-writer=a@example.com=uid-a", "--managed-issuance-writer=a@example.com=uid-b"}, wantErr: "listed twice"},
		{name: "duplicate uid", args: []string{"--managed-issuance-writer=a@example.com=uid-a", "--managed-issuance-writer=b@example.com=uid-a"}, wantErr: "listed twice"},
		{name: "missing uid", args: []string{"--managed-issuance-writer=a@example.com"}, wantErr: "<identity>=<uid>"},
		{name: "empty uid", args: []string{"--managed-issuance-writer=a@example.com="}, wantErr: "must not be empty"},
		{name: "no writers", args: nil, wantErr: "required together"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var captured issuanceFlags
			command := newOperatorCommand(BuildInfo{})
			if err := command.Flags().Parse(append(slices.Clone(base), tt.args...)); err != nil {
				t.Fatal(err)
			}
			get := func(name string) []string {
				v, err := command.Flags().GetStringArray(name)
				if err != nil {
					v, err = command.Flags().GetStringSlice(name)
				}
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			captured = issuanceFlags{certificateNamespace: "certificates-system", dns01ClusterIssuer: "dns01", dns01DelegationZone: "acme.example.net", managedIssuanceKubeconfig: "reader.yaml",
				managedIssuance: managedissuance.Authorizer{ClusterName: "project", Namespace: "connect", DomainSuffix: "connect.example.com"},
				managedWriters:  get("managed-issuance-writer"), legacyWriterIdentities: get("managed-issuance-writer-identities"), legacyWriterUIDs: get("managed-issuance-writer-uid")}
			err := captured.validate()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("validate: %v, want error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := captured.writers()
			if err != nil || !slices.Equal(got, tt.want) {
				t.Fatalf("writers %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}
