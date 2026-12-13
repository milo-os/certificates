package managedissuance

import (
	"context"
	"errors"
	"slices"
	"strings"

	certificates "go.miloapis.com/certificates/api/v1alpha1"
	"go.miloapis.com/certificates/internal/validation"
)

type Authorizer struct {
	Reviews          reviewClient
	WriterUIDs       []string
	ClusterName      string
	Namespace        string
	DomainSuffix     string
	DelegationZone   string
	WriterIdentities []string
}

func (a *Authorizer) Verify(ctx context.Context, tc *certificates.TLSCertificate, clusterName string, renew bool) error {
	if a == nil || a.Reviews == nil || a.DelegationZone == "" || a.ClusterName == "" || a.Namespace == "" || a.DomainSuffix == "" {
		return errors.New("managed issuance is disabled")
	}
	if clusterName != a.ClusterName || tc.Namespace != a.Namespace {
		return errors.New("managed certificate must belong to the configured service Project and namespace")
	}
	if tc.Spec.ManagedWriterUID == "" || !slices.Contains(a.WriterUIDs, tc.Spec.ManagedWriterUID) {
		return errors.New("managed writer identity has changed")
	}
	if tc.Spec.Issuance != certificates.IssuanceModeDNS01 || len(tc.Spec.DNSNames) != 1 {
		return errors.New("managed certificate requires explicit DNS01 and exactly one hostname")
	}
	hostname := string(tc.Spec.DNSNames[0])
	if validation.IsWildcard(hostname) || !strings.HasSuffix(hostname, "."+a.DomainSuffix) || validation.IsDenied(hostname, []string{a.DelegationZone}) {
		return errors.New("hostname is outside the managed issuance boundary")
	}
	if renew {
		return a.checkWriter(ctx, tc.Spec.ManagedWriterUID)
	}
	return nil
}
