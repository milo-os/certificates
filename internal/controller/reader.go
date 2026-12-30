// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/pager"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	mcbuilder "sigs.k8s.io/multicluster-runtime/pkg/builder"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

const (
	defaultReaderInterval = time.Minute
	defaultReaderRetry    = 10 * time.Second
	readerSyncTimeout     = 30 * time.Second
	readerListTimeout     = 20 * time.Second
	maxRetiredNames       = 1000

	orphanedNamesAnnotation = "certificates.miloapis.com/orphaned-names"
)

var storedSecretName = regexp.MustCompile(`^tc-[0-9a-f]{32}$`)

type CertificateReader struct {
	Project   multicluster.ClusterName
	Suffix    string
	Namespace string
	Role      string
}

func (r CertificateReader) covers(names []certificatesv1alpha1.DNSName) bool {
	return len(names) > 0 && !slices.ContainsFunc(names, func(name certificatesv1alpha1.DNSName) bool {
		return !strings.HasSuffix(string(name), "."+r.Suffix)
	})
}

func (r CertificateReader) request() mcreconcile.Request {
	return mcreconcile.Request{
		ClusterName: r.Project,
		Request:     reconcile.Request{NamespacedName: types.NamespacedName{Namespace: r.Namespace, Name: r.Role}},
	}
}

type CertificateReaderReconciler struct {
	Readers     []CertificateReader
	CertManager cluster.Cluster
	Interval    time.Duration
	Retry       time.Duration

	mgr                mcmanager.Manager
	skipNameValidation bool
}

func (r *CertificateReaderReconciler) SetupWithManager(mgr mcmanager.Manager) error {
	r.mgr = mgr
	opts := controller.TypedOptions[mcreconcile.Request]{MaxConcurrentReconciles: 1}
	if r.skipNameValidation {
		opts.SkipNameValidation = &r.skipNameValidation
	}
	return mcbuilder.ControllerManagedBy(mgr).
		Named("certificatereader").
		WithOptions(opts).
		Watches(&certificatesv1alpha1.TLSCertificate{}, r.enqueue, mcbuilder.WithPredicates(predicate.Funcs{
			UpdateFunc: func(e event.UpdateEvent) bool { return e.ObjectOld.GetUID() != e.ObjectNew.GetUID() },
		})).
		WatchesRawSource(source.TypedFunc[mcreconcile.Request](func(_ context.Context, queue workqueue.TypedRateLimitingInterface[mcreconcile.Request]) error {
			for _, reader := range r.Readers {
				queue.Add(reader.request())
			}
			return nil
		})).
		Complete(r)
}

func (r *CertificateReaderReconciler) enqueue(project multicluster.ClusterName, _ cluster.Cluster) handler.TypedEventHandler[client.Object, mcreconcile.Request] {
	return handler.TypedEnqueueRequestsFromMapFunc(func(context.Context, client.Object) []mcreconcile.Request {
		var requests []mcreconcile.Request
		for _, reader := range r.Readers {
			if reader.Project == project {
				requests = append(requests, reader.request())
			}
		}
		return requests
	})
}

func (r *CertificateReaderReconciler) Reconcile(ctx context.Context, req mcreconcile.Request) (ctrl.Result, error) {
	i := slices.IndexFunc(r.Readers, func(reader CertificateReader) bool { return reader.request() == req })
	if i < 0 {
		return ctrl.Result{}, nil
	}
	reader := r.Readers[i]
	synced := readerRoleSynced.WithLabelValues(reader.Namespace, reader.Role)
	if err := r.sync(ctx, reader); err != nil {
		synced.Set(0)
		log.FromContext(ctx).Error(err, "certificate reader Role not updated", "namespace", reader.Namespace, "role", reader.Role)
		return ctrl.Result{RequeueAfter: durationOr(r.Retry, defaultReaderRetry)}, nil
	}
	synced.Set(1)
	return ctrl.Result{RequeueAfter: durationOr(r.Interval, defaultReaderInterval)}, nil
}

func (r *CertificateReaderReconciler) sync(ctx context.Context, reader CertificateReader) error {
	ctx, cancel := context.WithTimeout(ctx, readerSyncTimeout)
	defer cancel()

	certManager := r.CertManager
	if certManager == nil {
		certManager = r.mgr.GetLocalManager()
	}
	var role rbacv1.Role
	if err := certManager.GetAPIReader().Get(ctx, reader.request().NamespacedName, &role); err != nil {
		return fmt.Errorf("getting Role: %w", err)
	}
	if err := onlyNamedSecrets(role.Rules); err != nil {
		return fmt.Errorf("refusing to write Role: %w", err)
	}

	covered, listErr := r.requested(ctx, reader)
	var live, granted, gone []string
	if listErr == nil {
		for name, covers := range covered {
			if covers {
				live = append(live, name)
			}
		}
		slices.Sort(live)
		for _, rule := range slices.Backward(role.Rules) {
			gone = append(gone, rule.ResourceNames...)
		}
	} else if len(role.Rules) > 0 {
		live = role.Rules[0].ResourceNames
		for _, rule := range role.Rules[1:] {
			granted = append(granted, rule.ResourceNames...)
		}
	}
	gone = append(gone, strings.Split(role.Annotations[orphanedNamesAnnotation], ",")...)
	seen := map[string]bool{}
	gone = slices.DeleteFunc(gone, func(name string) bool {
		_, requested := covered[name]
		drop := requested || seen[name] || !storedSecretName.MatchString(name)
		seen[name] = true
		return drop
	})
	stored, err := storedAmong(ctx, certManager.GetAPIReader(), reader.Namespace, gone)
	if err != nil {
		return errors.Join(listErr, fmt.Errorf("looking up stored Secrets: %w", err))
	}
	var orphaned []string
	retired := granted
	for _, name := range gone {
		if stored[name] {
			orphaned = append(orphaned, name)
		} else {
			retired = append(retired, name)
		}
	}
	retired, orphaned = newest(retired), newest(orphaned)

	rules, annotation := readerRules(live, retired), strings.Join(orphaned, ",")
	if !equality.Semantic.DeepEqual(role.Rules, rules) || role.Annotations[orphanedNamesAnnotation] != annotation {
		role.Rules = rules
		delete(role.Annotations, orphanedNamesAnnotation)
		if annotation != "" {
			metav1.SetMetaDataAnnotation(&role.ObjectMeta, orphanedNamesAnnotation, annotation)
		}
		if err := certManager.GetClient().Update(ctx, &role); err != nil {
			return errors.Join(listErr, fmt.Errorf("updating Role: %w", err))
		}
		log.FromContext(ctx).Info("certificate reader Role updated", "namespace", reader.Namespace, "role", reader.Role, "certificates", len(live), "deleted", len(retired), "orphaned", len(orphaned))
	}
	readerRoleNames.WithLabelValues(reader.Namespace, reader.Role).Set(float64(len(live) + len(retired)))
	return listErr
}

func (r *CertificateReaderReconciler) requested(ctx context.Context, reader CertificateReader) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, readerListTimeout)
	defer cancel()

	project, err := r.mgr.GetCluster(ctx, reader.Project)
	if err != nil {
		return nil, fmt.Errorf("reaching project %s: %w", reader.Project, err)
	}
	covered := map[string]bool{}
	err = eachObject(ctx, project.GetAPIReader(), func() client.ObjectList { return &certificatesv1alpha1.TLSCertificateList{} }, func(obj runtime.Object) error {
		tc, ok := obj.(*certificatesv1alpha1.TLSCertificate)
		if !ok {
			return fmt.Errorf("unexpected %T", obj)
		}
		covered[certificatesv1alpha1.StoredSecretName(tc.UID)] = reader.covers(tc.Spec.DNSNames)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing TLSCertificates of project %s: %w", reader.Project, err)
	}
	return covered, nil
}

func eachObject(ctx context.Context, reader client.Reader, newList func() client.ObjectList, visit func(runtime.Object) error, opts ...client.ListOption) error {
	return pager.New(func(ctx context.Context, page metav1.ListOptions) (runtime.Object, error) {
		list := newList()
		return list, reader.List(ctx, list, append(slices.Clone(opts), client.Limit(page.Limit), client.Continue(page.Continue))...)
	}).EachListItem(ctx, metav1.ListOptions{}, visit)
}

func onlyNamedSecrets(rules []rbacv1.PolicyRule) error {
	for i, rule := range rules {
		if len(rule.ResourceNames) == 0 || !equality.Semantic.DeepEqual(rule, readerRules(rule.ResourceNames, nil)[0]) {
			return fmt.Errorf("rule %d allows something other than get on named Secrets; empty the Role's rules", i)
		}
	}
	return nil
}

func storedAmong(ctx context.Context, secrets client.Reader, namespace string, names []string) (map[string]bool, error) {
	stored := map[string]bool{}
	if len(names) == 0 {
		return stored, nil
	}
	err := eachObject(ctx, secrets, func() client.ObjectList {
		return &metav1.PartialObjectMetadataList{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "SecretList"}}
	}, func(obj runtime.Object) error {
		secret, err := apimeta.Accessor(obj)
		if err == nil {
			stored[secret.GetName()] = true
		}
		return err
	}, client.InNamespace(namespace))
	return stored, err
}

func newest(names []string) []string {
	return names[max(0, len(names)-maxRetiredNames):]
}

func readerRules(live, retired []string) []rbacv1.PolicyRule {
	var rules []rbacv1.PolicyRule
	for _, names := range [][]string{live, retired} {
		if len(names) == 0 {
			continue
		}
		rules = append(rules, rbacv1.PolicyRule{
			APIGroups:     []string{corev1.GroupName},
			Resources:     []string{"secrets"},
			ResourceNames: names,
			Verbs:         []string{"get"},
		})
	}
	return rules
}

func durationOr(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}
