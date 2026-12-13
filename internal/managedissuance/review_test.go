package managedissuance

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	certificates "go.miloapis.com/certificates/api/v1alpha1"
	iam "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	resourcemanager "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"
	authz "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestWriterReviewUsesProjectScopedAPI(t *testing.T) {
	projectPath := "/apis/resourcemanager.miloapis.com/v1alpha1/projects/service/control-plane"
	wantPath := projectPath + "/apis/authorization.k8s.io/v1/namespaces/default/localsubjectaccessreviews"
	wantSpec := authz.SubjectAccessReviewSpec{
		User: "writer", UID: "writer-uid",
		Extra: map[string]authz.ExtraValue{
			iam.ParentAPIGroupExtraKey: {resourcemanager.GroupVersion.Group},
			iam.ParentKindExtraKey:     {"Project"},
			iam.ParentNameExtraKey:     {"service"},
		},
		ResourceAttributes: &authz.ResourceAttributes{
			Namespace: "default", Verb: "create", Group: certificates.GroupVersion.Group,
			Version: certificates.GroupVersion.Version, Resource: "tlscertificates",
		},
	}
	responses := []struct {
		name       string
		statusCode int
		status     authz.SubjectAccessReviewStatus
		malformed  bool
		allowed    bool
	}{
		{name: "initial grant", statusCode: http.StatusCreated, status: authz.SubjectAccessReviewStatus{Allowed: true}, allowed: true},
		{name: "withdrawn grant", statusCode: http.StatusCreated, status: authz.SubjectAccessReviewStatus{Denied: true}},
		{name: "review permission withdrawn", statusCode: http.StatusForbidden},
		{name: "review API unavailable", statusCode: http.StatusServiceUnavailable},
		{name: "malformed response", statusCode: http.StatusCreated, malformed: true},
		{name: "no decision", statusCode: http.StatusCreated},
		{name: "partial evaluation", statusCode: http.StatusCreated, status: authz.SubjectAccessReviewStatus{Allowed: true, EvaluationError: "unavailable"}},
		{name: "conflicting decision", statusCode: http.StatusCreated, status: authz.SubjectAccessReviewStatus{Allowed: true, Denied: true}},
		{name: "restored grant", statusCode: http.StatusCreated, status: authz.SubjectAccessReviewStatus{Allowed: true}, allowed: true},
	}
	requests := make(chan authz.LocalSubjectAccessReview, len(responses))
	scheme := runtime.NewScheme()
	if err := authz.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	decoder := serializer.NewCodecFactory(scheme).UniversalDeserializer()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != wantPath {
			t.Errorf("unexpected authorization request: %s %s", request.Method, request.URL.Path)
			http.Error(writer, "unexpected authorization request", http.StatusNotFound)
			return
		}
		var review authz.LocalSubjectAccessReview
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read review: %v", err)
			http.Error(writer, "invalid review", http.StatusBadRequest)
			return
		}
		if _, _, err := decoder.Decode(body, nil, &review); err != nil {
			t.Errorf("decode review: %v", err)
			http.Error(writer, "invalid review", http.StatusBadRequest)
			return
		}
		index := len(requests)
		if index >= len(responses) {
			t.Error("unexpected extra authorization request")
			http.Error(writer, "unexpected retry", http.StatusBadRequest)
			return
		}
		requests <- review
		response := responses[index]
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(response.statusCode)
		if response.malformed {
			_, _ = writer.Write([]byte("not-json"))
			return
		}
		review.Status = response.status
		if err := json.NewEncoder(writer).Encode(review); err != nil {
			t.Errorf("encode review: %v", err)
		}
	}))
	defer server.Close()

	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{authz.SchemeGroupVersion})
	mapper.Add(authz.SchemeGroupVersion.WithKind("LocalSubjectAccessReview"), meta.RESTScopeNamespace)
	reviews, err := client.New(&rest.Config{Host: server.URL + projectPath, Timeout: time.Second}, client.Options{
		Scheme: scheme, Mapper: mapper, HTTPClient: server.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := Authorizer{
		Reviews: reviews, WriterUIDs: []string{"writer-uid"}, WriterIdentities: []string{"writer"},
		ClusterName: "service", Namespace: "default", DomainSuffix: "public.example.com", DelegationZone: "acme.example.com",
	}
	target := &certificates.TLSCertificate{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default"},
		Spec: certificates.TLSCertificateSpec{
			ManagedWriterUID: "writer-uid", Issuance: certificates.IssuanceModeDNS01,
			DNSNames: []certificates.DNSName{"gateway.public.example.com"},
		},
	}
	for index, response := range responses {
		t.Run(response.name, func(t *testing.T) {
			err := policy.Verify(context.Background(), target, "service", true)
			if (err == nil) != response.allowed {
				t.Fatalf("allowed=%v, error=%v", response.allowed, err)
			}
			if len(requests) != index+1 {
				t.Fatalf("expected fresh namespaced review, got %d requests", len(requests))
			}
		})
	}
	close(requests)
	for review := range requests {
		if review.Namespace != "default" || review.APIVersion != "authorization.k8s.io/v1" || review.Kind != "LocalSubjectAccessReview" || !reflect.DeepEqual(review.Spec, wantSpec) {
			t.Fatalf("unexpected review: %+v", review)
		}
	}
}
