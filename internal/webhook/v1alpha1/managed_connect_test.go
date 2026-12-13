package webhook

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	iam "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"

	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	certificates "go.miloapis.com/certificates/api/v1alpha1"
	"go.miloapis.com/certificates/internal/managedissuance"
)

const connectWriter = "system:managed-writer@example.com"

func managedRequest(username, project string) context.Context {
	return admission.NewContextWithRequest(context.Background(), admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		UserInfo: authenticationv1.UserInfo{UID: "writer-uid", Username: username, Extra: map[string]authenticationv1.ExtraValue{
			iam.ParentKindExtraKey: {"Project"}, iam.ParentNameExtraKey: {project}, iam.ParentAPIGroupExtraKey: {"resourcemanager.miloapis.com"},
		}},
	}})
}

func managedValidator() *Validator {
	return &Validator{
		DeniedDomainSuffixes: []string{"example.net"},
		ManagedIssuance:      &managedissuance.Authorizer{Reviews: fake.NewClientBuilder().Build(), ClusterName: "service-project", Namespace: "default", DomainSuffix: "connect.example.net", DelegationZone: "acme.example.net", Writers: []managedissuance.Writer{{Identity: connectWriter, UID: "writer-uid"}}},
	}
}

func TestManagedAdmissionIdentityAndProject(t *testing.T) {
	validator := managedValidator()
	tc := tlsCertificate(certificates.IssuanceModeDNS01, "opaque.connect.example.net")
	tc.Spec.ManagedWriterUID = "writer-uid"
	if _, err := validator.ValidateCreate(managedRequest(connectWriter, "service-project"), tc); err != nil {
		t.Fatal(err)
	}
	statusRequest, err := admission.RequestFromContext(managedRequest(connectWriter, "service-project"))
	if err != nil {
		t.Fatal(err)
	}
	statusRequest.SubResource = "status"
	if _, err := validator.ValidateUpdate(admission.NewContextWithRequest(context.Background(), statusRequest), tc, tc.DeepCopy()); err == nil {
		t.Fatal("Connect writer was allowed to forge certificate status")
	}
	for _, request := range []context.Context{
		managedRequest(tenant, "service-project"), managedRequest(writer, "service-project"),
		managedRequest(connectWriter, "customer-project"), requestContext(connectWriter, ""),
	} {
		if _, err := validator.ValidateCreate(request, tc); err == nil {
			t.Fatal("untrusted identity or project accepted with ordinary writer checking disabled")
		}
	}
	ordinary := tc.DeepCopy()
	ordinary.Spec.ManagedWriterUID = ""
	ordinary.Annotations = map[string]string{"managed-issuance-authorized": "true"}
	if _, err := validator.ValidateCreate(managedRequest(connectWriter, "service-project"), ordinary); err == nil {
		t.Fatal("annotations or service project alone bypassed protection")
	}
	ordinary.Spec.DNSNames = []certificates.DNSName{"normal.example.com"}
	if _, err := validator.ValidateCreate(requestContext(tenant, ""), ordinary); err != nil {
		t.Fatalf("ordinary compatibility: %v", err)
	}
	validator.WriterIdentities = []string{writer}
	if _, err := validator.ValidateCreate(managedRequest(connectWriter, "service-project"), tc); err != nil {
		t.Fatal(err)
	}
	validator.ManagedIssuance.Reviews = nil
	if _, err := validator.ValidateDelete(managedRequest(connectWriter, "service-project"), tc); err != nil {
		t.Fatal(err)
	}
	updated := tc.DeepCopy()
	updated.Finalizers = []string{"test"}
	if _, err := validator.ValidateUpdate(managedRequest(connectWriter, "service-project"), tc, updated); err != nil {
		t.Fatal(err)
	}
	updated.Spec.ManagedWriterUID = "new"
	if _, err := validator.ValidateUpdate(managedRequest(connectWriter, "service-project"), tc, updated); err == nil {
		t.Fatal("mutable reservation capability")
	}
	updated.Spec.ManagedWriterUID = ""
	if _, err := validator.ValidateUpdate(managedRequest(connectWriter, "service-project"), tc, updated); err == nil {
		t.Fatal("removed reservation capability")
	}
}

func TestManagedBoundaryAlwaysDeniesDelegationAndOrdinaryCallers(t *testing.T) {
	validator := managedValidator()
	validator.DeniedDomainSuffixes = nil
	tc := tlsCertificate(certificates.IssuanceModeDNS01, "opaque.connect.example.net")
	if _, err := validator.ValidateCreate(managedRequest(connectWriter, "service-project"), tc); err == nil {
		t.Fatal("managed suffix not automatically protected")
	}
	tc.Spec.ManagedWriterUID = "writer-uid"
	validator.ManagedIssuance.DelegationZone = "connect.example.net"
	if _, err := validator.ValidateCreate(managedRequest(connectWriter, "service-project"), tc); err == nil {
		t.Fatal("delegation zone bypassed")
	}
	validator.ManagedIssuance = nil
	if _, err := validator.ValidateCreate(managedRequest(connectWriter, "service-project"), tc); err == nil {
		t.Fatal("disabled managed issuance bypassed")
	}
}

func TestDedicatedWriterCannotUseOrdinaryPolicy(t *testing.T) {
	v := managedValidator()
	ordinary := tlsCertificate(certificates.IssuanceModeDNS01, "normal.example.com")
	for _, writers := range [][]string{nil, {connectWriter}} {
		v.WriterIdentities = writers
		for _, project := range []string{"service-project", "another-project"} {
			ctx := managedRequest(connectWriter, project)
			changed := ordinary.DeepCopy()
			changed.Spec.DNSNames[0] = "changed.example.com"
			if _, err := v.ValidateCreate(ctx, ordinary); err == nil {
				t.Fatal("ordinary create allowed")
			}
			if _, err := v.ValidateUpdate(ctx, ordinary, changed); err == nil {
				t.Fatal("ordinary spec update allowed")
			}
			if _, err := v.ValidateUpdate(ctx, ordinary, ordinary.DeepCopy()); err == nil {
				t.Fatal("ordinary metadata update allowed")
			}
			if _, err := v.ValidateDelete(ctx, ordinary); err == nil {
				t.Fatal("ordinary delete allowed")
			}
		}
	}
}

func TestManagedRequiresUnambiguousProjectContext(t *testing.T) {
	v := managedValidator()
	managed := tlsCertificate(certificates.IssuanceModeDNS01, "opaque.connect.example.net")
	managed.Spec.ManagedWriterUID = "writer-uid"
	for _, key := range []string{iam.ParentKindExtraKey, iam.ParentNameExtraKey, iam.ParentAPIGroupExtraKey} {
		for _, values := range []authenticationv1.ExtraValue{nil, {"wrong"}, {"service-project", "service-project"}} {
			req, err := admission.RequestFromContext(managedRequest(connectWriter, "service-project"))
			if err != nil {
				t.Fatal(err)
			}
			req.UserInfo.Extra[key] = values
			ctx := admission.NewContextWithRequest(context.Background(), req)
			if _, err := v.ValidateCreate(ctx, managed); err == nil {
				t.Fatalf("accepted invalid %s", key)
			}
			if _, err := v.ValidateDelete(ctx, managed); err == nil {
				t.Fatalf("delete accepted invalid %s", key)
			}
		}
	}
}

func TestManagedIdentityReplacementAndMutations(t *testing.T) {
	validator := managedValidator()
	request := tlsCertificate(certificates.IssuanceModeDNS01, "one.connect.example.net")
	request.Spec.ManagedWriterUID = "writer-uid"
	ctx := managedRequest(connectWriter, "service-project")
	changed := request.DeepCopy()
	changed.Spec.DNSNames[0] = "other.connect.example.net"
	if _, err := validator.ValidateUpdate(ctx, request, changed); err == nil {
		t.Fatal("allowed SAN mutation")
	}
	for _, uid := range []string{"", "recreated"} {
		review, err := admission.RequestFromContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		review.UserInfo.UID = uid
		replaced := admission.NewContextWithRequest(context.Background(), review)
		if _, err := validator.ValidateCreate(replaced, request); err == nil {
			t.Fatal("accepted replacement writer")
		}
		if _, err := validator.ValidateDelete(replaced, request); err == nil {
			t.Fatal("accepted replacement writer delete")
		}
	}
	if _, err := validator.ValidateDelete(managedRequest(tenant, "service-project"), request); err == nil {
		t.Fatal("ordinary writer removed managed request")
	}
}

func TestOrdinaryWriterRefusedUnderManagedSuffix(t *testing.T) {
	v := managedValidator()
	// The configured denied list does not cover the managed suffix, so only
	// the managed suffix itself can refuse the name.
	v.DeniedDomainSuffixes = []string{"denied.example.org"}
	v.WriterIdentities = []string{writer}
	ordinary := tlsCertificate(certificates.IssuanceModeDNS01, "x.connect.example.net")
	if _, err := v.ValidateCreate(requestContext(writer, ""), ordinary); !apierrors.IsInvalid(err) {
		t.Fatalf("ordinary create under the managed suffix: want Invalid, got %v", err)
	}
	existing := tlsCertificate(certificates.IssuanceModeDNS01, "fine.example.com")
	if _, err := v.ValidateCreate(requestContext(writer, ""), existing); err != nil {
		t.Fatalf("control: ordinary name outside the suffix rejected: %v", err)
	}
	if _, err := v.ValidateUpdate(requestContext(writer, ""), existing, ordinary); !apierrors.IsInvalid(err) {
		t.Fatalf("ordinary rename into the managed suffix: want Invalid, got %v", err)
	}
}

func TestManagedWriterUIDImmutableAtAdmission(t *testing.T) {
	v := managedValidator()
	v.WriterIdentities = []string{writer}
	managed := tlsCertificate(certificates.IssuanceModeDNS01, "x.connect.example.net")
	managed.Spec.ManagedWriterUID = "writer-uid"
	// An ordinary writer converts a managed certificate into an ordinary one.
	// Only the immutability check refuses this; the new spec is otherwise valid.
	converted := tlsCertificate(certificates.IssuanceModeDNS01, "fine.example.com")
	if _, err := v.ValidateUpdate(requestContext(writer, ""), managed, converted); err == nil {
		t.Fatal("ordinary writer cleared managedWriterUID")
	}
}

func TestManagedSpecChangeRefused(t *testing.T) {
	v := managedValidator()
	managed := tlsCertificate(certificates.IssuanceModeDNS01, "x.connect.example.net")
	managed.Spec.ManagedWriterUID = "writer-uid"
	// The new name is outside the managed suffix and not denied, so only the
	// managed-spec-change refusal stops the rename.
	renamed := managed.DeepCopy()
	renamed.Spec.DNSNames[0] = "fine.example.com"
	if _, err := v.ValidateUpdate(managedRequest(connectWriter, "service-project"), managed, renamed); err == nil {
		t.Fatal("managed writer rewrote a managed certificate's name")
	}
}

func TestManagedWriterCannotWriteStatusEvenIfListedAsService(t *testing.T) {
	v := managedValidator()
	// Misconfiguration: the managed writer is also a service identity.
	v.ServiceIdentities = []string{connectWriter, service}
	tc := tlsCertificate(certificates.IssuanceModeDNS01, "x.connect.example.net")
	tc.Spec.ManagedWriterUID = "writer-uid"
	status := func(user string) context.Context {
		req, err := admission.RequestFromContext(managedRequest(user, "service-project"))
		if err != nil {
			t.Fatal(err)
		}
		req.SubResource = "status"
		return admission.NewContextWithRequest(context.Background(), req)
	}
	if _, err := v.ValidateUpdate(status(connectWriter), tc, tc.DeepCopy()); err == nil {
		t.Fatal("managed writer forged status through the service identity list")
	}
	if _, err := v.ValidateUpdate(status(service), tc, tc.DeepCopy()); err != nil {
		t.Fatalf("control: service identity status write refused: %v", err)
	}
}

func TestManagedWriterUsernameAndUIDMustBeAPair(t *testing.T) {
	const second = "system:second-writer@example.com"
	v := managedValidator()
	v.ManagedIssuance.Writers = []managedissuance.Writer{{Identity: connectWriter, UID: "writer-uid"}, {Identity: second, UID: "second-uid"}}
	as := func(user, uid string) context.Context {
		req, err := admission.RequestFromContext(managedRequest(user, "service-project"))
		if err != nil {
			t.Fatal(err)
		}
		req.UserInfo.UID = uid
		return admission.NewContextWithRequest(context.Background(), req)
	}
	owned := func(uid string) *certificates.TLSCertificate {
		tc := tlsCertificate(certificates.IssuanceModeDNS01, "x.connect.example.net")
		tc.Spec.ManagedWriterUID = uid
		return tc
	}
	if _, err := v.ValidateCreate(as(second, "second-uid"), owned("second-uid")); err != nil {
		t.Fatalf("second writer refused: %v", err)
	}
	// Both values are configured, but not for the same writer.
	if _, err := v.ValidateCreate(as(connectWriter, "second-uid"), owned("second-uid")); err == nil {
		t.Fatal("username of one writer with the UID of another accepted")
	}
	if _, err := v.ValidateDelete(as(connectWriter, "second-uid"), owned("second-uid")); err == nil {
		t.Fatal("mismatched pair accepted on delete")
	}
	if _, err := v.ValidateCreate(as(connectWriter, "writer-uid"), owned("second-uid")); err == nil {
		t.Fatal("writer created a certificate bearing another writer's UID")
	}
	if _, err := v.ValidateCreate(as(connectWriter, "unlisted-uid"), owned("unlisted-uid")); err == nil {
		t.Fatal("unlisted UID accepted")
	}
}
