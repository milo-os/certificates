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

// ReviewClass says why a writer access review did not confirm the writer.
// Every class fails closed; the class only changes how the failure is
// logged and reported.
type ReviewClass string

const (
	// ReviewUnavailable means the review could not be created, such as an API
	// outage or a rejected request. Authorization is unknown.
	ReviewUnavailable ReviewClass = "Unavailable"
	// ReviewEvaluationFailed means the authorizer answered with an evaluation
	// error. Authorization is unknown.
	ReviewEvaluationFailed ReviewClass = "EvaluationFailed"
	// ReviewDenied means the authorizer answered that the writer may not
	// create TLSCertificates, such as after access was withdrawn.
	ReviewDenied ReviewClass = "Denied"
)

// ReviewError is returned when the writer access review does not confirm the
// writer. Error() is safe to put in a status condition; Unwrap() returns the
// underlying cause for logs.
type ReviewError struct {
	Class ReviewClass
	Cause error
}

func (e *ReviewError) Error() string {
	switch e.Class {
	case ReviewUnavailable:
		return "managed writer access could not be checked: the access review is unavailable"
	case ReviewEvaluationFailed:
		return "managed writer access could not be checked: the access review returned an evaluation error"
	default:
		return "managed writer is no longer authorized to create TLSCertificates in the service Project"
	}
}

func (e *ReviewError) Unwrap() error { return e.Cause }

// checkWriter confirms, with a live access review, that the writer owning the
// certificate's UID may still create TLSCertificates. Only that writer's
// identity is reviewed, with that writer's own UID, so another writer's grant
// can never stand in for it. It fails closed: any outcome other than an
// explicit allow is an error, and ReviewError carries which kind it was.
func (policy *Authorizer) checkWriter(ctx context.Context, uid string) error {
	writer, ok := policy.writerForUID(uid)
	if policy.Reviews == nil || !ok || writer.Identity == "" {
		return errors.New("managed writer access review is not configured")
	}
	if err := policy.review(ctx, writer.Identity, writer.UID); err != nil {
		return err
	}
	return nil
}

func (policy *Authorizer) review(ctx context.Context, identity, uid string) *ReviewError {
	review := &authz.LocalSubjectAccessReview{ObjectMeta: metav1.ObjectMeta{Namespace: policy.Namespace}, Spec: authz.SubjectAccessReviewSpec{
		User: identity, UID: uid,
		Extra:              map[string]authz.ExtraValue{iam.ParentAPIGroupExtraKey: {resourcemanager.GroupVersion.Group}, iam.ParentKindExtraKey: {"Project"}, iam.ParentNameExtraKey: {policy.ClusterName}},
		ResourceAttributes: &authz.ResourceAttributes{Group: certificates.GroupVersion.Group, Version: certificates.GroupVersion.Version, Resource: "tlscertificates", Verb: "create", Namespace: policy.Namespace},
	}}
	if err := policy.Reviews.Create(ctx, review); err != nil {
		return &ReviewError{Class: ReviewUnavailable, Cause: err}
	}
	switch {
	case review.Status.Denied:
		return &ReviewError{Class: ReviewDenied, Cause: errors.New("review denied the writer")}
	case review.Status.EvaluationError != "":
		return &ReviewError{Class: ReviewEvaluationFailed, Cause: errors.New(review.Status.EvaluationError)}
	case !review.Status.Allowed:
		return &ReviewError{Class: ReviewDenied, Cause: errors.New("review gave no allow decision")}
	}
	return nil
}
