// SPDX-License-Identifier: AGPL-3.0-only

package webhook

import (
	"context"
	"fmt"
	"slices"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	resourcemanager "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
	"go.miloapis.com/certificates/internal/managedissuance"
	"go.miloapis.com/certificates/internal/validation"
)

// SetupWebhookWithManager registers the TLSCertificate validating webhook.
func SetupWebhookWithManager(mgr ctrl.Manager, v *Validator) error {
	return ctrl.NewWebhookManagedBy(mgr, &certificatesv1alpha1.TLSCertificate{}).
		WithValidator(v).
		Complete()
}

// +kubebuilder:webhook:path=/validate-certificates-miloapis-com-v1alpha1-tlscertificate,mutating=false,failurePolicy=fail,sideEffects=None,groups=certificates.miloapis.com,resources=tlscertificates;tlscertificates/status,verbs=create;update;delete,versions=v1alpha1,name=vtlscertificate.kb.io,admissionReviewVersions=v1

// Validator rejects TLSCertificates whose names are malformed, fall under a
// denied domain suffix, or cannot be issued with the requested mode, and
// limits who may write them:
//   - create, and any update that changes the spec: WriterIdentities
//   - status writes: ServiceIdentities only; an empty list denies everyone
//   - metadata-only updates, such as finalizer and ownerRef removal during
//     deletion: WriterIdentities, ServiceIdentities or DeleterIdentities
//   - delete: WriterIdentities, ServiceIdentities or DeleterIdentities
//
// An empty WriterIdentities list turns off ordinary identity checks except
// status writes. Managed issuance always requires its own identity and scope.
type Validator struct {
	ManagedIssuance      *managedissuance.Authorizer
	DeniedDomainSuffixes []string
	WriterIdentities     []string
	ServiceIdentities    []string
	DeleterIdentities    []string
}

var _ admission.Validator[*certificatesv1alpha1.TLSCertificate] = &Validator{}

func (v *Validator) ValidateCreate(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate) (admission.Warnings, error) {
	if tc.Spec.ManagedWriterUID != "" {
		return nil, v.validateManaged(ctx, tc)
	}
	if err := v.authorize(ctx, tc, "create TLSCertificates", v.WriterIdentities); err != nil {
		return nil, err
	}
	return nil, v.validateSpec(tc)
}

func (v *Validator) ValidateUpdate(ctx context.Context, oldTC, tc *certificatesv1alpha1.TLSCertificate) (admission.Warnings, error) {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return nil, apierrors.NewInternalError(err)
	}
	if req.SubResource == "status" {
		if v.ManagedIssuance != nil && slices.Contains(v.ManagedIssuance.WriterIdentities, req.UserInfo.Username) {
			return nil, forbidden(tc, req.UserInfo.Username, "write TLSCertificate status")
		}
		if slices.Contains(v.ServiceIdentities, req.UserInfo.Username) {
			return nil, nil
		}
		return nil, forbidden(tc, req.UserInfo.Username, "write TLSCertificate status")
	}
	if oldTC.Spec.ManagedWriterUID != tc.Spec.ManagedWriterUID {
		return nil, forbidden(tc, req.UserInfo.Username, "change immutable managedWriterUID")
	}
	if equality.Semantic.DeepEqual(oldTC.Spec, tc.Spec) {
		return nil, v.authorize(ctx, tc, "update TLSCertificates", v.WriterIdentities, v.ServiceIdentities, v.DeleterIdentities)
	}
	if tc.Spec.ManagedWriterUID != "" {
		return nil, forbidden(tc, req.UserInfo.Username, "change a managed TLSCertificate spec")
	}
	if err := v.authorize(ctx, tc, "change the spec of TLSCertificates", v.WriterIdentities); err != nil {
		return nil, err
	}
	return nil, v.validateSpec(tc)
}

func (v *Validator) ValidateDelete(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate) (admission.Warnings, error) {
	return nil, v.authorize(ctx, tc, "delete TLSCertificates", v.WriterIdentities, v.ServiceIdentities, v.DeleterIdentities)
}

func (v *Validator) authorize(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate, action string, allowed ...[]string) error {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return apierrors.NewInternalError(err)
	}
	if v.ManagedIssuance != nil && slices.Contains(v.ManagedIssuance.WriterIdentities, req.UserInfo.Username) {
		if tc.Spec.ManagedWriterUID == "" || req.UserInfo.UID == "" || !v.managedWriterUID(req, tc) || managedCluster(req) != v.ManagedIssuance.ClusterName || tc.Namespace != v.ManagedIssuance.Namespace {
			return forbidden(tc, req.UserInfo.Username, action)
		}
		return nil
	}
	if tc.Spec.ManagedWriterUID != "" {
		if slices.Contains(v.ServiceIdentities, req.UserInfo.Username) || slices.Contains(v.DeleterIdentities, req.UserInfo.Username) {
			return nil
		}
		return forbidden(tc, req.UserInfo.Username, action)
	}
	if len(v.WriterIdentities) == 0 {
		return nil
	}
	for _, identities := range allowed {
		if slices.Contains(identities, req.UserInfo.Username) {
			return nil
		}
	}
	return forbidden(tc, req.UserInfo.Username, action)
}

func forbidden(tc *certificatesv1alpha1.TLSCertificate, username, action string) error {
	return apierrors.NewForbidden(certificatesv1alpha1.GroupVersion.WithResource("tlscertificates").GroupResource(), tc.Name,
		fmt.Errorf("%q may not %s", username, action))
}

func (v *Validator) validateSpec(tc *certificatesv1alpha1.TLSCertificate) error {
	denied := slices.Clone(v.DeniedDomainSuffixes)
	if v.ManagedIssuance != nil {
		denied = append(denied, v.ManagedIssuance.DomainSuffix)
	}
	return invalidSpec(tc, denied)
}

func invalidSpec(tc *certificatesv1alpha1.TLSCertificate, denied []string) error {
	errs := validation.ValidateSpec(tc.Spec, field.NewPath("spec"), denied)
	if len(errs) == 0 {
		return nil
	}
	return apierrors.NewInvalid(certificatesv1alpha1.GroupVersion.WithKind("TLSCertificate").GroupKind(), tc.Name, errs)
}

func (v *Validator) validateManaged(ctx context.Context, tc *certificatesv1alpha1.TLSCertificate) error {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return apierrors.NewInternalError(err)
	}
	if v.ManagedIssuance == nil || !v.managedWriterUID(req, tc) || !slices.Contains(v.ManagedIssuance.WriterIdentities, req.UserInfo.Username) {
		return forbidden(tc, req.UserInfo.Username, "request managed service issuance")
	}
	if err := v.ManagedIssuance.Verify(ctx, tc, managedCluster(req), false); err != nil {
		return apierrors.NewForbidden(certificatesv1alpha1.GroupVersion.WithResource("tlscertificates").GroupResource(), tc.Name, err)
	}
	return invalidSpec(tc, []string{v.ManagedIssuance.DelegationZone})
}

func managedCluster(req admission.Request) string {
	kinds := req.UserInfo.Extra[iamv1alpha1.ParentKindExtraKey]
	names := req.UserInfo.Extra[iamv1alpha1.ParentNameExtraKey]
	groups := req.UserInfo.Extra[iamv1alpha1.ParentAPIGroupExtraKey]
	if len(groups) != 1 || groups[0] != resourcemanager.GroupVersion.Group || len(kinds) != 1 || kinds[0] != "Project" || len(names) != 1 {
		return ""
	}
	return names[0]
}

// managedWriterUID reports whether the request is authenticated as one of the
// configured writer UIDs and that UID is the one the certificate names, so a
// writer can only create and change certificates bearing its own UID.
func (v *Validator) managedWriterUID(req admission.Request, tc *certificatesv1alpha1.TLSCertificate) bool {
	uid := req.UserInfo.UID
	return uid != "" && uid == tc.Spec.ManagedWriterUID && slices.Contains(v.ManagedIssuance.WriterUIDs, uid)
}
