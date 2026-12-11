// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"time"

	cmv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"go.miloapis.com/milo/pkg/downstreamclient"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	certificatesv1alpha1 "go.miloapis.com/certificates/api/v1alpha1"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Project certificate namespaces", func() {
	inNamespace := func(namespace, name string, obj client.Object) func() bool {
		return func() bool {
			return k8sClient.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, obj) == nil
		}
	}

	It("keeps a mapped project's certificate, key pair and anchor in its own namespace", func() {
		ns := newProjectNamespace(k8sClientD)
		tc := newTLSCertificate(ns, "own", certificatesv1alpha1.IssuanceModeAuto, "own.example.com")
		Expect(k8sClientD.Create(ctx, tc)).To(Succeed())
		certName := certNameFor(tc)

		Eventually(inNamespace(projectNamespaceD, certName, &cmv1.Certificate{})).Should(BeTrue())
		Eventually(inNamespace(projectNamespaceD, certName, &corev1.ConfigMap{})).Should(BeTrue())
		Expect(inNamespace(serviceNamespace, certName, &cmv1.Certificate{})()).To(BeFalse())
		Expect(inNamespace(serviceNamespace, certName, &corev1.ConfigMap{})()).To(BeFalse())

		crt, key := selfSignedPEM(time.Now().Add(90*24*time.Hour), "own.example.com")
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: projectNamespaceD,
				Name:      issuingSecretName(certName),
				Labels:    map[string]string{UpstreamUIDLabel: string(tc.UID)},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{corev1.TLSCertKey: crt, corev1.TLSPrivateKeyKey: key},
		})).To(Succeed())
		Eventually(getFrom(k8sClientD, tc)).Should(hasCondition(certificatesv1alpha1.ConditionReady, metav1.ConditionTrue, "Issued"))

		var stored corev1.Secret
		Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: projectNamespaceD, Name: certName}, &stored)).To(Succeed())
		Expect(stored.Data[corev1.TLSCertKey]).To(Equal(crt))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{Namespace: serviceNamespace, Name: certName}, &corev1.Secret{}))).To(BeTrue())

		By("removing everything from the project's namespace when the TLSCertificate is deleted")
		Expect(k8sClientD.Delete(ctx, tc)).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClientD.Get(ctx, client.ObjectKeyFromObject(tc), &certificatesv1alpha1.TLSCertificate{}))
		}).Should(BeTrue())
		Expect(inNamespace(projectNamespaceD, certName, &cmv1.Certificate{})()).To(BeFalse())
		Expect(inNamespace(projectNamespaceD, certName, &corev1.Secret{})()).To(BeFalse())
		Expect(inNamespace(projectNamespaceD, issuingSecretName(certName), &corev1.Secret{})()).To(BeFalse())
		Expect(inNamespace(projectNamespaceD, certName, &corev1.ConfigMap{})()).To(BeFalse())
	})

	It("sweeps orphans in a project's namespace", func() {
		uid := "uid-project-namespace-orphan"
		cert := &cmv1.Certificate{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: projectNamespaceD,
				Name:      certificatesv1alpha1.StoredSecretName(types.UID(uid)),
				Labels: map[string]string{
					downstreamclient.UpstreamOwnerClusterNameLabel: "cluster-" + projectD,
					downstreamclient.UpstreamOwnerGroupLabel:       certificatesv1alpha1.GroupVersion.Group,
					downstreamclient.UpstreamOwnerKindLabel:        "TLSCertificate",
					downstreamclient.UpstreamOwnerNameLabel:        "gone",
					downstreamclient.UpstreamOwnerNamespaceLabel:   "nowhere",
					UpstreamUIDLabel: uid,
				},
			},
			Spec: cmv1.CertificateSpec{
				SecretName: "orphan",
				DNSNames:   []string{"orphan.example.com"},
				IssuerRef:  cmmeta.ObjectReference{Name: http01Issuer, Kind: cmv1.ClusterIssuerKind},
			},
		}
		Expect(k8sClient.Create(ctx, cert)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(mcMgr.GetLocalManager().GetClient().Get(ctx, client.ObjectKeyFromObject(cert), &cmv1.Certificate{})).To(Succeed())
		}).Should(Succeed())

		now := time.Now()
		clock := func() time.Time { return now }

		By("leaving it alone when the sweeper does not know the namespace")
		unaware := &OrphanSweeper{Manager: mcMgr, CertificateNamespace: serviceNamespace, GracePeriod: time.Hour, now: clock}
		Expect(unaware.Sweep(ctx)).To(Succeed())
		now = now.Add(2 * time.Hour)
		Expect(unaware.Sweep(ctx)).To(Succeed())
		Expect(inNamespace(projectNamespaceD, cert.Name, &cmv1.Certificate{})()).To(BeTrue())

		By("removing it after the grace period once the namespace is listed")
		sweeper := &OrphanSweeper{
			Manager:              mcMgr,
			CertificateNamespace: serviceNamespace,
			ProjectNamespaces:    map[multicluster.ClusterName]string{projectD: projectNamespaceD},
			GracePeriod:          time.Hour,
			now:                  clock,
		}
		Expect(sweeper.Sweep(ctx)).To(Succeed())
		Expect(inNamespace(projectNamespaceD, cert.Name, &cmv1.Certificate{})()).To(BeTrue())
		now = now.Add(2 * time.Hour)
		Expect(sweeper.Sweep(ctx)).To(Succeed())
		Expect(inNamespace(projectNamespaceD, cert.Name, &cmv1.Certificate{})()).To(BeFalse())
	})
})
