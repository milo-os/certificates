package managedissuance

import (
	"context"
	"errors"
	"strings"

	certificates "go.miloapis.com/certificates/api/v1alpha1"
	"go.miloapis.com/certificates/internal/validation"
)

type Authorizer struct {
	Reviews        reviewClient
	ClusterName    string
	Namespace      string
	DomainSuffix   string
	DelegationZone string
	Writers        []Writer
}

func (a *Authorizer) Verify(ctx context.Context, tc *certificates.TLSCertificate, clusterName string, renew bool) error {
	if a == nil || a.Reviews == nil || a.DelegationZone == "" || a.ClusterName == "" || a.Namespace == "" || a.DomainSuffix == "" {
		return errors.New("managed issuance is disabled")
	}
	if clusterName != a.ClusterName || tc.Namespace != a.Namespace {
		return errors.New("managed certificate must belong to the configured service Project and namespace")
	}
	if tc.Spec.ManagedWriterUID == "" || !a.hasUID(tc.Spec.ManagedWriterUID) {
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

// Writer is one dedicated service writer: the authenticated username and the
// UID it is authenticated with. They are one identity and are only ever
// accepted, and reviewed, together.
type Writer struct {
	Identity string
	UID      string
}

func (a *Authorizer) hasUID(uid string) bool {
	_, ok := a.writerForUID(uid)
	return ok
}

// writerForUID returns the single writer owning uid. UIDs are unique across
// writers, so a certificate names exactly one identity to review.
func (a *Authorizer) writerForUID(uid string) (Writer, bool) {
	if uid == "" {
		return Writer{}, false
	}
	for _, w := range a.Writers {
		if w.UID == uid {
			return w, true
		}
	}
	return Writer{}, false
}

// IsWriter reports whether the authenticated username and UID are exactly one
// configured pair.
func (a *Authorizer) IsWriter(username, uid string) bool {
	if username == "" || uid == "" {
		return false
	}
	for _, w := range a.Writers {
		if w.Identity == username && w.UID == uid {
			return true
		}
	}
	return false
}

// IsWriterIdentity reports whether username is any configured writer's
// username, whatever UID it presents.
func (a *Authorizer) IsWriterIdentity(username string) bool {
	if username == "" {
		return false
	}
	for _, w := range a.Writers {
		if w.Identity == username {
			return true
		}
	}
	return false
}
