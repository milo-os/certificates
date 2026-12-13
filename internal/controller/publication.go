// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"sync"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

// postSignalChecks are the offsets after a client signals publication at which
// delegation is checked again if it has not resolved yet. The authoritative
// servers can lag the client's write by a second or two; after the last offset
// the service waits for the next signal or its slow recheck.
var postSignalChecks = []time.Duration{2 * time.Second, 6 * time.Second, 14 * time.Second}

// nextPostSignalCheck returns how long to wait before the next check, given
// the time elapsed since the client signalled publication.
func nextPostSignalCheck(elapsed time.Duration) (time.Duration, bool) {
	for _, at := range postSignalChecks {
		if at > elapsed {
			return at - elapsed, true
		}
	}
	return 0, false
}

// publicationSignals remembers when this process first saw each value of the
// dns-records-published annotation. It is deliberately in memory: after a
// restart the slow recheck covers certificates still waiting.
type publicationSignals struct {
	mu   sync.Mutex
	seen map[string]publicationSignal
}

type publicationSignal struct {
	value string
	at    time.Time
}

// observe returns the time since value was first seen for key, recording it
// now when it is new. It reports false when value is empty.
func (p *publicationSignals) observe(key, value string, now time.Time) (time.Duration, bool) {
	if value == "" {
		return 0, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		p.seen = map[string]publicationSignal{}
	}
	sig, ok := p.seen[key]
	if !ok || sig.value != value {
		sig = publicationSignal{value: value, at: now}
		p.seen[key] = sig
	}
	return now.Sub(sig.at), true
}

func signalKey(clusterName multicluster.ClusterName, tc *certificatesv1alpha1.TLSCertificate) string {
	return string(clusterName) + "/" + tc.Namespace + "/" + tc.Name
}

func (p *publicationSignals) forget(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.seen, key)
}

// tlsCertificateChanged filters TLSCertificate update events to the changes
// that need a reconcile: the spec, the annotation clients use to signal record
// publication, and deletion. Status-only updates, which this
// controller writes itself, do not.
func tlsCertificateChanged() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			return updateNeedsReconcile(e.ObjectOld, e.ObjectNew)
		},
	}
}

func updateNeedsReconcile(oldObj, newObj client.Object) bool {
	if oldObj == nil || newObj == nil {
		return true
	}
	return oldObj.GetGeneration() != newObj.GetGeneration() ||
		oldObj.GetAnnotations()[certificatesv1alpha1.DNSRecordsPublishedAnnotation] !=
			newObj.GetAnnotations()[certificatesv1alpha1.DNSRecordsPublishedAnnotation] ||
		!oldObj.GetDeletionTimestamp().Equal(newObj.GetDeletionTimestamp()) ||
		len(oldObj.GetFinalizers()) != len(newObj.GetFinalizers())
}
