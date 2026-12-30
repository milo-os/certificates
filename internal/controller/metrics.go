// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var delegationUnconfirmedSeconds = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "certificates_dns01_delegation_unconfirmed_seconds",
	Help: "Seconds since a DNS01 TLSCertificate's delegation last had a definitive check result. Renewal is suspended once it passes the maximum; alert well before that.",
}, []string{"cluster", "namespace", "name"})

var readerRoleSynced = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "certificates_reader_role_synced",
	Help: "1 when the Role of a --domain-certificate-reader lists the current certificates, 0 when the last update failed. The replica that holds the leader lease reports it.",
}, []string{"namespace", "role"})

var readerRoleNames = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "certificates_reader_role_names",
	Help: "Names the Role of a --domain-certificate-reader lists, including requested certificates that have no key yet and deleted ones. The API server refuses a Role with about 40000.",
}, []string{"namespace", "role"})

func init() {
	metrics.Registry.MustRegister(delegationUnconfirmedSeconds, readerRoleSynced, readerRoleNames)
}
