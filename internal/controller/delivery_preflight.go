package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strings"
	"time"

	certificates "go.miloapis.com/certificates/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type DeliveryPin struct {
	CertificateUID   types.UID
	Revision         string
	Hostname         string
	DelegationTarget string
	StorageNamespace string
}

func MatchesDeliveryPin(ctx context.Context, resolver CNAMEResolver, pin DeliveryPin, tc *certificates.TLSCertificate, stored *corev1.Secret, now time.Time) bool {
	if tc == nil || stored == nil || resolver == nil || now.IsZero() ||
		pin.CertificateUID == "" || pin.Revision == "" || pin.Hostname == "" ||
		strings.Contains(pin.Hostname, "*") || pin.DelegationTarget == "" || pin.StorageNamespace == "" {
		return false
	}
	if tc.DeletionTimestamp != nil || tc.Generation <= 0 || tc.Status.ObservedGeneration != tc.Generation ||
		tc.UID != pin.CertificateUID || tc.Status.CertificateRevision != pin.Revision ||
		tc.Spec.Issuance != certificates.IssuanceModeDNS01 || tc.Status.Issuance != certificates.ChallengeTypeDNS01 ||
		!slices.Equal(tc.Spec.DNSNames, []certificates.DNSName{certificates.DNSName(pin.Hostname)}) {
		return false
	}
	for _, name := range []string{certificates.ConditionAccepted, certificates.ConditionDNSDelegationReady, certificates.ConditionReady} {
		condition := meta.FindStatusCondition(tc.Status.Conditions, name)
		if condition == nil || condition.Status != metav1.ConditionTrue || condition.ObservedGeneration != tc.Generation {
			return false
		}
	}
	if stored.DeletionTimestamp != nil || stored.Namespace != pin.StorageNamespace ||
		stored.Name != certificates.StoredSecretName(pin.CertificateUID) || stored.Type != corev1.SecretTypeTLS {
		return false
	}
	if stored.Labels[UpstreamUIDLabel] != string(pin.CertificateUID) {
		return false
	}
	pair, err := tls.X509KeyPair(stored.Data[corev1.TLSCertKey], stored.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !slices.Equal(leaf.DNSNames, []string{pin.Hostname}) ||
		len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || certificates.CertificateRevision(leaf.Raw) != pin.Revision {
		return false
	}
	records := requiredDNS01Records(tc.Spec.DNSNames, map[string]string{pin.Hostname: pin.DelegationTarget})
	if !slices.Equal(records, tc.Status.RequiredDNSRecords) || tc.Status.DelegationTarget != pin.DelegationTarget {
		return false
	}
	state, _ := checkDelegation(ctx, resolver, records)
	return state == delegationOK && ctx.Err() == nil
}
