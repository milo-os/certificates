// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"
)

func TestPredicateEnqueuesOnPublicationSignalOnly(t *testing.T) {
	base := &certificatesv1alpha1.TLSCertificate{ObjectMeta: metav1.ObjectMeta{
		Name: "a", Generation: 1, Finalizers: []string{tlsCertificateFinalizer},
	}}
	signalled := base.DeepCopy()
	signalled.Annotations = map[string]string{certificatesv1alpha1.DNSRecordsPublishedAnnotation: "1"}
	resignalled := signalled.DeepCopy()
	resignalled.Annotations[certificatesv1alpha1.DNSRecordsPublishedAnnotation] = "2"
	statusOnly := base.DeepCopy()
	statusOnly.ResourceVersion = "9"
	statusOnly.Status.Issuance = certificatesv1alpha1.ChallengeTypeDNS01
	otherAnnotation := base.DeepCopy()
	otherAnnotation.Annotations = map[string]string{"example.com/x": "y"}
	specChange := base.DeepCopy()
	specChange.Generation = 2
	swappedFinalizer := base.DeepCopy()
	swappedFinalizer.Finalizers = []string{"example.com/other"}
	deleting := base.DeepCopy()
	now := metav1.Now()
	deleting.DeletionTimestamp = &now

	tests := []struct {
		name     string
		old, new *certificatesv1alpha1.TLSCertificate
		want     bool
	}{
		{"annotation added", base, signalled, true},
		{"annotation changed", signalled, resignalled, true},
		{"status only", base, statusOnly, false},
		{"unrelated annotation", base, otherAnnotation, false},
		{"spec change", base, specChange, true},
		{"deletion", base, deleting, true},
		{"finalizer replaced", base, swappedFinalizer, true},
	}
	p := tlsCertificateChanged()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := p.Update(event.UpdateEvent{ObjectOld: tt.old, ObjectNew: tt.new}); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
	if !p.Create(event.CreateEvent{Object: base}) {
		t.Fatal("create events must reconcile")
	}
}

func TestPostSignalCheckSchedule(t *testing.T) {
	tests := []struct {
		elapsed time.Duration
		wait    time.Duration
		ok      bool
	}{
		{0, 2 * time.Second, true},
		{2 * time.Second, 4 * time.Second, true},
		{3 * time.Second, 3 * time.Second, true},
		{6 * time.Second, 8 * time.Second, true},
		{13 * time.Second, time.Second, true},
		{14 * time.Second, 0, false},
		{time.Minute, 0, false},
	}
	for _, tt := range tests {
		wait, ok := nextPostSignalCheck(tt.elapsed)
		if wait != tt.wait || ok != tt.ok {
			t.Errorf("elapsed %s: got (%s, %v), want (%s, %v)", tt.elapsed, wait, ok, tt.wait, tt.ok)
		}
	}
}

func TestObservePublicationRunsTheScheduleOncePerValue(t *testing.T) {
	anchor := &corev1.ConfigMap{}
	start := time.Now()

	if _, signalled, changed := observePublication(anchor, "", start); signalled || changed {
		t.Fatal("an absent annotation is no signal and writes nothing")
	}
	if since, signalled, changed := observePublication(anchor, "1", start); !signalled || !changed || since != 0 {
		t.Fatalf("new value: got (%s, %v, %v)", since, signalled, changed)
	}
	if since, signalled, changed := observePublication(anchor, "1", start.Add(5*time.Second)); !signalled || changed || since != 5*time.Second {
		t.Fatalf("same value keeps its first-seen time: got (%s, %v, %v)", since, signalled, changed)
	}

	// A restarted controller reads the same anchor: the old value is past its
	// schedule instead of starting over.
	restarted := anchor.DeepCopy()
	since, signalled, changed := observePublication(restarted, "1", start.Add(10*time.Minute))
	if !signalled || changed {
		t.Fatalf("a recorded value is not new after a restart: got (%v, %v)", signalled, changed)
	}
	if _, ok := nextPostSignalCheck(since); ok {
		t.Fatalf("no fast check is due %s after the signal", since)
	}

	if since, _, changed := observePublication(anchor, "2", start.Add(6*time.Second)); !changed || since != 0 {
		t.Fatalf("a new value restarts the schedule: got (%s, %v)", since, changed)
	}
	if _, signalled, changed := observePublication(anchor, "", start.Add(7*time.Second)); signalled || !changed {
		t.Fatal("removing the annotation clears the record")
	}
	if _, ok := anchor.Annotations[publishedObservedAnnotation]; ok {
		t.Fatal("the record must be gone")
	}
}
