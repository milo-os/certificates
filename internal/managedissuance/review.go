package managedissuance

import (
	"context"
	"errors"

	iam "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	resourcemanager "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"
	authz "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	certificates "go.miloapis.com/certificates/api/v1alpha1"
)

type reviewClient interface {
	Create(context.Context, client.Object, ...client.CreateOption) error
}

func (policy *Authorizer) checkWriter(ctx context.Context) error {
	if policy.Reviews == nil || len(policy.WriterIdentities) != 1 || policy.WriterIdentities[0] == "" || policy.WriterUID == "" {
		return errors.New("managed writer access review is not configured")
	}
	review := &authz.LocalSubjectAccessReview{ObjectMeta: metav1.ObjectMeta{Namespace: policy.Namespace}, Spec: authz.SubjectAccessReviewSpec{
		User: policy.WriterIdentities[0], UID: policy.WriterUID,
		Extra:              map[string]authz.ExtraValue{iam.ParentAPIGroupExtraKey: {resourcemanager.GroupVersion.Group}, iam.ParentKindExtraKey: {"Project"}, iam.ParentNameExtraKey: {policy.ClusterName}},
		ResourceAttributes: &authz.ResourceAttributes{Group: certificates.GroupVersion.Group, Version: certificates.GroupVersion.Version, Resource: "tlscertificates", Verb: "create", Namespace: policy.Namespace},
	}}
	if err := policy.Reviews.Create(ctx, review); err != nil || !review.Status.Allowed || review.Status.Denied || review.Status.EvaluationError != "" {
		return errors.New("managed writer is not confirmed authorized to create TLSCertificates in the service Project")
	}
	return nil
}
