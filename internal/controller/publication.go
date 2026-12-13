// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

const (
	// The anchor remembers which value of the dns-records-published
	// annotation the controller last acted on, and when it first saw it. That
	// survives restarts and leader changes, so only a value not yet seen
	// starts the fast schedule.
	publishedObservedAnnotation   = "certificates.miloapis.com/dns-records-published-observed"
	publishedObservedAtAnnotation = "certificates.miloapis.com/dns-records-published-observed-at"
)

// postSignalChecks are the offsets after the controller first sees a new
// publication signal at which delegation is checked again if it has not
// resolved yet. The authoritative servers can lag the client's write by a
// second or two; after the last offset the service waits for the next signal
// or its slow recheck.
var postSignalChecks = []time.Duration{2 * time.Second, 6 * time.Second, 14 * time.Second}

// nextPostSignalCheck returns how long to wait before the next check, given
// the time elapsed since the controller first saw the signal.
func nextPostSignalCheck(elapsed time.Duration) (time.Duration, bool) {
	for _, at := range postSignalChecks {
		if at > elapsed {
			return at - elapsed, true
		}
	}
	return 0, false
}

// observePublication compares the annotation value with the one recorded on
// the anchor. A value not seen before is recorded with now as its start, so
// the fast schedule runs once per value; a recorded one reports how long ago
// it was first seen. Removing the annotation clears the record. changed
// reports whether the anchor needs to be written.
func observePublication(anchor *corev1.ConfigMap, value string, now time.Time) (elapsed time.Duration, signalled, changed bool) {
	if value == "" {
		if _, ok := anchor.Annotations[publishedObservedAnnotation]; !ok {
			return 0, false, false
		}
		delete(anchor.Annotations, publishedObservedAnnotation)
		delete(anchor.Annotations, publishedObservedAtAnnotation)
		return 0, false, true
	}
	sum := sha256.Sum256([]byte(value))
	token := hex.EncodeToString(sum[:8])
	at, err := time.Parse(time.RFC3339Nano, anchor.Annotations[publishedObservedAtAnnotation])
	if anchor.Annotations[publishedObservedAnnotation] == token && err == nil {
		return max(now.Sub(at), 0), true, false
	}
	if anchor.Annotations == nil {
		anchor.Annotations = map[string]string{}
	}
	anchor.Annotations[publishedObservedAnnotation] = token
	anchor.Annotations[publishedObservedAtAnnotation] = now.UTC().Format(time.RFC3339Nano)
	return 0, true, true
}

// tlsCertificateChanged filters TLSCertificate update events to the changes
// that need a reconcile: the spec, the annotation clients use to signal record
// publication, and deletion. Status-only updates, which this controller
// writes itself, do not.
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
		!sameSet(oldObj.GetFinalizers(), newObj.GetFinalizers())
}

func sameSet(a, b []string) bool {
	a, b = slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b))
	return slices.Equal(a, b)
}
