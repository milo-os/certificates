package managedissuance

import (
	"context"
	"errors"
	"slices"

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

// severity orders classes so that, when several writer identities are
// reviewed, the report names the least certain outcome.
func (c ReviewClass) severity() int {
	switch c {
	case ReviewUnavailable:
		return 3
	case ReviewEvaluationFailed:
		return 2
	default:
		return 1
	}
}

// checkWriter confirms, with a live access review, that one of the configured
// writer identities may still create TLSCertificates as the given UID. It
// fails closed: any outcome other than an explicit allow is an error, and
// ReviewError carries which kind it was. With several identities the least
// certain failure is reported.
func (policy *Authorizer) checkWriter(ctx context.Context, uid string) error {
	if policy.Reviews == nil || len(policy.WriterIdentities) == 0 || slices.Contains(policy.WriterIdentities, "") || uid == "" || !slices.Contains(policy.WriterUIDs, uid) {
		return errors.New("managed writer access review is not configured")
	}
	var worst *ReviewError
	for _, identity := range policy.WriterIdentities {
		err := policy.review(ctx, identity, uid)
		if err == nil {
			return nil
		}
		if worst == nil || err.Class.severity() > worst.Class.severity() {
			worst = err
		}
	}
	return worst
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
