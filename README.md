# certificates

Certificates, built in. The certificate service issues publicly trusted TLS
certificates for hostnames in Milo project control planes. The issued key pair
stays on the service cluster; projects never receive it.

A project asks for a certificate with a `TLSCertificate`:

```yaml
apiVersion: certificates.miloapis.com/v1alpha1
kind: TLSCertificate
metadata:
  name: web
spec:
  dnsNames:
    - "*.example.com"
    - example.com
  issuance: Auto
```

- `issuance: Auto` uses DNS01 when any name is a wildcard and HTTP01 otherwise.
  HTTP01 cannot issue wildcards.
- The service does not verify that the project controls the names. Callers
  create a `TLSCertificate` only for names they have already verified. Names
  under `--denied-domain-suffixes` are rejected unless explicitly authorized by
  the Project-scoped managed issuance path below. The DNS01 delegation zone,
  public suffixes and names whose top-level domain is not a public ICANN domain
  are always rejected.
- HTTP01: the consumer serves each entry in `status.challenges` at
  `http://<dnsName>/.well-known/acme-challenge/<token>` with body `<key>`.
- DNS01: the service assigns each name a random delegation target, listed in
  `status.requiredDNSRecords`, which is authoritative. `status.delegationTarget`
  is set only when the spec has a single DNS01 name.
  The name's owner publishes `_acme-challenge.<name>` as a CNAME to it.
  Targets are held per project namespace and name, so recreating a
  TLSCertificate for the same name in the same namespace keeps the target
  and the published CNAME keeps working. Issuance starts only once every
  CNAME resolves to its exact target. Each CNAME must point directly at the
  target. A chain of CNAMEs is not followed, because the check compares only
  the first hop.
  After publishing the records, set the annotation
  `certificates.miloapis.com/dns-records-published` on the TLSCertificate to a
  new value each time you publish or change them (a timestamp, or the
  resourceVersion of your own record). The value is an opaque token. The
  service then checks delegation right away and, if the records do not
  resolve yet, again 2, 6 and 14 seconds after it first saw that value, to
  cover nameservers that lag the write. The service records the last value it
  acted on on the certificate's anchor, so a restart or leader change does not
  replay the schedule for a value it has already handled. At most one value
  every 10 seconds starts that schedule: a value set sooner than 10 seconds
  after the last accepted one is recorded but waits for the normal recheck,
  or for the next value set after the interval. Removing the annotation does not reset the interval. The limit
  applies only to this follow-up schedule: every new value still causes one
  reconcile and one delegation check. Clients that never
  set the annotation still work: the service rechecks every minute until the
  records resolve.
- Delegation is checked against the authoritative nameservers of the name's
  zone, which are found by walking up from the name and confirmed with the
  zone's SOA record, so a resolver's cached NXDOMAIN cannot hide a record that
  was just published. A record counts as present when any of those servers has
  it and as missing only when every server that answers says so. The operator
  needs egress to public nameservers on UDP and TCP port 53 for this.
  Addresses in private, loopback, link-local, carrier-grade NAT, documentation
  and transition ranges are never queried. When no authoritative server can be
  reached, for example because that egress is blocked, or none can be found,
  or their answers cannot settle where the zone starts (no authoritative
  flag, SERVFAIL, REFUSED), or the lookup times out,
  the check falls back to the resolver set with `--dns-resolver-address`, or
  to the system resolvers, and then sees that resolver's cache. Each lookup is
  bounded by 5 seconds: 3 for the authoritative servers and 2 reserved for the
  fallback. One certificate's check is bounded by 15 seconds across all of its
  names: each name gets an equal share of the time left, and a name whose share
  is short gets a quarter of it for the fallback resolver and the rest for the
  authoritative servers. cert-manager's own recursive propagation check can
  still delay issuance after this check passes. A zone's confirmed
  nameserver set is reused for 60 seconds (at most 1024 entries), so a newly
  delegated child zone or moved nameservers can take up to a minute to be
  noticed. Uncertain outcomes are never reused.
- Renewal is suspended when delegation is definitively broken (the record
  does not exist, or points elsewhere) on three checks spanning at least 30
  minutes, and a good result resets the count. Timeouts, server failures and
  other lookup errors leave the state alone, but only for
  `--dns01-max-unconfirmed` (48 hours): with no definitive result for that
  long, renewal is suspended and `DNSDelegationReady` turns `Unknown` with
  reason `DelegationUnconfirmed`. The
  `certificates_dns01_delegation_unconfirmed_seconds` metric reports how long
  each certificate has gone unconfirmed; alert on it passing an hour. The
  current certificate keeps being served while suspended.
- `dnsNames`, `issuance` and `managedWriterUID` (including its presence)
  are immutable.
- The key pair is never written to the project control plane, so no project
  user can read the private key, and the API does not name where it is held.
  Once issued, `Ready` turns `True` and `status.notBefore` and
  `status.notAfter` are set.
- Conditions: `Accepted`, `DNSDelegationReady` (DNS01 only), `Issuing` and
  `Ready`.

## How it runs

The service runs on the cluster that hosts cert-manager. It discovers project
control planes through Milo's multicluster-runtime provider and watches
`TLSCertificates` in each one. Per `TLSCertificate` it owns:

- a delegation anchor ConfigMap per project namespace and DNS01 name,
  `dt-<sha256(cluster/namespace-uid/name)[:32]>`, holding the random token.
  It outlives the TLSCertificate and is swept once the namespace or project is
  deleted;
- an anchor ConfigMap recording delegation checks, a cert-manager
  `Certificate`, and the service's own copy of the issued key pair, all named
  `tc-<sha256(uid)[:32]>` in the certificate's namespace (see
  [Project certificate namespaces](#project-certificate-namespaces) and
  [Domain certificate namespaces](#domain-certificate-namespaces)) and
  labelled with the TLSCertificate's UID. cert-manager writes to `<name>-issuing`; the service
  copies each valid issuance into `<name>`, which nothing else owns. The
  Certificate and anchor also carry the upstream cluster, namespace and name;
  the Secrets do not, so edge propagation policies never select them.

In the project control plane it writes only the `TLSCertificate`'s status and
finalizer.

An issuance is copied only when its UID label matches the `TLSCertificate`,
its names equal `spec.dnsNames` exactly, its key matches its certificate, and
it was issued after the copy already held. Ordering by issue time lets an
emergency re-key with a shorter lifetime replace a compromised key at once.

The service deletes the cert-manager `Certificate` whenever the spec is no
longer accepted or DNS01 renewal is suspended, so cert-manager cannot renew
it. The service's copy of the key pair is unaffected, so cert-manager may run
with or without `--enable-certificate-owner-ref`.

A finalizer removes the service-side resources when the `TLSCertificate` is
deleted. A periodic sweep removes them once the `TLSCertificate` or its
project has been confirmed gone for an hour. It also removes, after the same
hour, any service-side resource whose name is not derived from the UID it is
labelled with. A project that is only
disconnected is never swept.

## Project certificate namespaces

By default every project's Certificates, key pairs and anchors share
`--certificate-namespace`, so a component that can read one stored key pair can
read them all: the names derive from UIDs, which are not secret, and RBAC
cannot narrow a grant to names it does not know in advance.

`--project-certificate-namespace=<project>=<namespace>` gives one project a
namespace of its own. A platform component that serves only that project's
certificates then needs Secret read access in that namespace alone. Repeat the
flag for each project. Each namespace belongs to one project and cannot be
`--certificate-namespace`. `<project>` is the project's name, as Milo
discovery names its control plane.

- The namespace holds the project's cert-manager Certificates, Orders,
  Challenges and issued Secrets on the cert-manager cluster, and its
  per-certificate anchors on the local cluster. Create it on both. The operator
  refuses to start while it is missing on either, or while it may not create
  ConfigMaps there on the local cluster.
- Delegation anchors stay in `--certificate-namespace`, so a project's DNS01
  delegation targets do not change when it gets a namespace.
- Set the mapping before the project issues certificates if you can. Otherwise
  its TLSCertificates are issued again in the new namespace, and the old
  resources, including their key pairs, stay in the shared one until removed by
  hand. Remove them, or whoever can read the old namespace can still read those
  keys. See
  [Changing the certificate namespaces](#changing-the-certificate-namespaces).

## Domain certificate namespaces

A project that holds certificates for several purposes can keep those of one
domain apart. `--domain-certificate-namespace=<project>/<suffix>=<namespace>`
gives the project's names beneath a suffix a namespace of their own, so a
component that serves only that domain needs Secret read access there alone.
For example:

```
--domain-certificate-namespace=edge-services/edge.example.com=edge-certificates
```

Repeat the flag for each suffix. The namespace must exist on both clusters and
needs the same permissions as a project namespace. With no flag set, nothing
changes.

What matches:

- Every name of the certificate must be beneath the suffix. A certificate that
  also covers any other name stays where it was, because its key is valid for
  that name too.
- The suffix matches on a label boundary: `a.edge.example.com` and
  `b.a.edge.example.com` match, `a.myedge.example.com` does not. A wildcard
  matches when it is beneath the suffix, `*.edge.example.com` included. The
  suffix itself, `edge.example.com`, does not match.
- Only the named project's certificates match. Another project's certificate
  for a name beneath the suffix is neither refused by this flag nor stored in
  the namespace: it stays in that project's namespace or the shared one.
- `TLSCertificate` names are lowercase without a trailing dot. The API refuses
  any other spelling, and such a name never matches.

This flag takes precedence over `--project-certificate-namespace`; the
project's other certificates keep using that one. The operator refuses to start
when a value is malformed, when the suffix is not a lowercase domain with at
least two labels, when two suffixes of one project overlap, or when the
namespace is `--certificate-namespace` or is given to anything else.

See [Changing the certificate namespaces](#changing-the-certificate-namespaces)
before you set, change or remove the flag on a service that already holds
certificates.

## Changing the certificate namespaces

`dnsNames` is immutable, so a certificate changes namespace only when the flags
change. The service then finds what it stored earlier in every namespace the
flags name, and in the shared one. It never copies a key pair between
namespaces.

1. It requests each affected certificate again in its new namespace, all at
   once. Check the ACME server's rate limits first.
2. Until the new certificate is stored, `Ready` and
   `status.certificateRevision` describe the latest usable one stored
   elsewhere. After that they describe the new one, so a consumer that checks
   the revision must read the new namespace from then on. `Ready` does not show
   whether the move is done: look for the stored Secret in the new namespace.
3. What happens to the earlier copy depends on where it is:
   - In the shared namespace or the project's own, it stays. cert-manager keeps
     renewing its Certificate and the service keeps storing the renewals until
     someone removes the copy.
   - In any other namespace, for example after a suffix was narrowed or the
     namespace was given to another project, it is outside what that namespace
     is for. The service deletes the Certificate there at once, so nothing is
     renewed, and removes the key pairs and the anchor once the certificate is
     stored in its new namespace.
4. Deleting the `TLSCertificate` removes every copy. Suspending it deletes every
   cert-manager Certificate and keeps the stored key pairs.

**Clean up** a copy that stays once the stored Secret exists in the new
namespace and consumers read it there. Delete the Certificate first and its
Secrets after, or cert-manager issues the Secrets again.

**Retire** a namespace when no mapping names it any more, by listing it in
`--retired-certificate-namespace`. The service issues nothing there and empties
it as in step 3. Point consumers at the new namespace first. Keep the
namespace and the service's permissions in it until it holds nothing of the
service, then drop the flag. A namespace that no flag names is unknown to the
service: its Certificates keep renewing, even after their `TLSCertificate` is
deleted.

Going back works the same way. Remove the mapping and retire its namespace. If
the earlier copy is still there it is used at once. If it was cleaned up, the
certificate is issued again, and a consumer finds no Secret in the earlier
namespace until then.

## Platform consumer contract

This is an internal contract for platform components that serve the
certificate, such as the network services operator, not part of the
user-facing API. A component holding read access to Secrets in the
certificate's namespace on the cert-manager cluster (`certManagerKubeconfigPath`,
or the service cluster when unset) finds the key pair at:

- namespace: the one from `--domain-certificate-namespace` when it matches, or
  else the project's namespace from `--project-certificate-namespace`, or else
  `--certificate-namespace` (`certificates-system` by default);
- name: `StoredSecretName(uid)` from `go.miloapis.com/certificates/api/v1alpha1`,
  which is `tc-` followed by the first 32 hex characters of the SHA-256 of the
  `TLSCertificate`'s UID.

The Secret is `kubernetes.io/tls` and carries the label
`certificates.miloapis.com/upstream-uid: <uid>`; check it before use. Wait for
`Ready=True`, and treat a change in `status.certificateRevision` as the signal
that the stored certificate has changed. This is the lowercase, 64-character
hex SHA-256 of the leaf certificate's DER bytes, also available as
`CertificateRevision(leaf.Raw)` in the API package. It is not a hash of PEM,
the chain or the private key, and it is not an ordered sequence number.

Before delivery, verify the stored Secret's UID label, exact SAN set, matching
private key and current validity. Compute the leaf fingerprint and require it
to equal the current status revision; a Secret write and a project status write
are not atomic. On mismatch or unavailable status, retry rather than delivering
an obsolete version. Re-read current desired state before acknowledging delivery.
Same-expiry renewals and later-issued shorter-lived rekeys change the revision.
An older or equal-NotBefore candidate cannot replace the stored certificate;
expiry is never used to order replacements. Existing consumers can continue
reading validity dates, but must adopt the revision for reliable rotation.

## Service-managed public certificates

A service can request one non-wildcard hostname below its configured DNS suffix.
It supplies explicit `issuance: DNS01`, one `dnsNames` entry and its authenticated
`managedWriterUID`. This immutable UID is not a secret or a grant. The validating
webhook requires the configured username and UID, namespace, and exact singleton
Milo Project API group, kind and name from authenticated request context. The
scoped writer cannot use ordinary issuance. Other writers cannot use this path.
The suffix apex, lookalike suffixes and ACME delegation zone are not eligible.

The caller owns allocation, cleanup and DNS publication; Certificates never
reads its application resources. A compromised authorized writer can request
any eligible hostname within its suffix, still subject to DNS01 ownership proof.
During reconciliation, Certificates independently checks the discovery Project,
namespace, immutable writer UID and hostname policy, then creates an uncached
namespaced `LocalSubjectAccessReview` for that writer's certificate-create
permission. Denial, review errors or loss of policy suspend the cert-manager
Certificate; the stored key remains private. Periodic checks are not atomic with
ACME. Suspension neither revokes an issued certificate nor closes a TLS session.

The review is not cached: every reconcile of a managed certificate makes one
review call to the writer that owns the certificate's UID, and the controller
requeues each managed certificate on the delegation recheck interval. Expect
roughly one review per managed certificate per interval, plus one per watch
event, against the Project API. A failed review reports why: an unavailable
review, an evaluation error and a withdrawn writer carry different
`Accepted=False` reasons and log levels, and all of them suspend issuance.

Go/no-go before go-live, all of which must hold:

- The service's credentials, and the reviewer kubeconfig, cannot impersonate
  any user or group and cannot create cluster-wide reviews. Fail-closed review
  depends on this; do not grant either as a substitute.
- The deployed Milo API supports this review, and its answer agrees with real
  Project-scoped API authorization both before and after the writer's grant is
  withdrawn. Check cross-Project reads and writes separately.
- Legacy requests are inventoried and explicitly replaced before any schema
  change; do not adopt them by name.

If any item fails, keep provisioning disabled.

The caller publishes the exact challenge CNAME from `status.requiredDNSRecords`;
the existing DNS01 issuer handles delegated TXT. No private key or issuance
Secret is written into either Project. Runtime delivery remains a consumer
responsibility. Prefer named-Secret `get` RBAC. If dynamic names require
namespace-wide `get`, it grants access to every known Secret name in that
namespace; label filtering is not an authorization boundary. No `list` or
`watch` permission is needed for polling. `--certificate-namespace` selects the
entire operator's issuance/storage namespace, not a managed-only subnamespace;
do not deploy a second competing reconciler merely to isolate managed Secrets.
Instead, give the managed Project its own namespace with
`--project-certificate-namespace=<project>=<namespace>` and grant any
namespace-wide Secret `get` only there, so it never reaches other tenants'
Secrets. When that Project also holds other certificates, use
`--domain-certificate-namespace` with the managed suffix instead.

## Flags

| Flag | Default | Purpose |
|------|---------|---------|
| `--certificate-namespace` | `certificates-system` | Namespace holding the service-side Certificates and issued Secrets on the cert-manager cluster, and delegation tokens on the local cluster |
| `--project-certificate-namespace` | none | `<project>=<namespace>`, repeatable. Keeps that project's Certificates, issued Secrets and anchors in a namespace of its own. See [Project certificate namespaces](#project-certificate-namespaces) |
| `--domain-certificate-namespace` | none | `<project>/<suffix>=<namespace>`, repeatable. Keeps that project's certificates for names beneath the suffix in a namespace of their own, ahead of `--project-certificate-namespace`. See [Domain certificate namespaces](#domain-certificate-namespaces) |
| `--retired-certificate-namespace` | none | A namespace one of the two flags above named before, repeatable. The service issues nothing there and empties it. See [Changing the certificate namespaces](#changing-the-certificate-namespaces) |
| `--http01-cluster-issuer` | empty | cert-manager ClusterIssuer for HTTP01. HTTP01 requests are not accepted when empty |
| `--dns01-cluster-issuer` | empty | cert-manager ClusterIssuer for DNS01. It must follow CNAMEs (`cnameStrategy: Follow`) and be able to write only to the delegation zone |
| `--dns01-delegation-zone` | empty | Zone the DNS01 issuer writes challenge records into. Required with `--dns01-cluster-issuer` |
| `--denied-domain-suffixes` | `datumproxy.net,datum.net,datum-staging.net,datumdomains.net,miloapis.com,datumapis.com` | Protected domains, including every name beneath them; only Project-scoped managed issuance can receive an exception |
| `--managed-issuance-kubeconfig` | empty | Dedicated reviewer kubeconfig pinned to the trusted service-provider Project |
| `--managed-issuance-cluster-name` | empty | Exact Milo Project name in discovery and authenticated admission context |
| `--managed-issuance-namespace` | empty | Namespace for managed TLSCertificates |
| `--managed-issuance-domain-suffix` | empty | Canonical lowercase managed domain boundary |
| `--managed-issuance-writer` | empty | `<identity>=<uid>`, repeatable: the exact authenticated username and the UID it authenticates with. Each writer is one pair; admission and review always use them together, and a writer may only create certificates bearing its own UID. Duplicate identities or UIDs are refused |
| `--managed-issuance-writer-identities`, `--managed-issuance-writer-uid` | empty | Deprecated single-writer form. Each takes exactly one value and together they are one pair; several values are refused. Cannot be combined with `--managed-issuance-writer` |
| `--allowed-writer-identities` | `system:control@networking.datumapis.com` | Ordinary writer usernames. Empty disables ordinary identity checks, but not status or managed issuance checks |
| `--service-identities` | empty | The service's usernames in project control planes. Only they may write status. Required when the webhook is enabled |
| `--allowed-deleter-identities` | `system:control@platform.miloapis.com`, kube-system namespace-controller and generic-garbage-collector | Extra usernames allowed to delete a `TLSCertificate` and make metadata-only changes, such as removing finalizers: whatever deletes namespaces and collects garbage in project control planes. Milo's controller manager uses `system:control@platform.miloapis.com`. Preview environments use `control@platform.miloapis.com`, without the `system:` prefix, and must override this flag. The kube-system ServiceAccounts apply only to a stock kube-controller-manager |
| `--max-concurrent-reconciles` | `8` | TLSCertificates reconciled in parallel |
| `--dns01-max-unconfirmed` | `48h` | How long DNS01 renewal continues while delegation lookups fail without a definitive answer |
| `--dns-resolver-address` | empty | `host:port` of the DNS server used for delegation checks. Uses the system resolvers when empty |
| `--server-config` | empty | Path to the operator config file |
| `--leader-elect`, `--leader-elect-namespace`, `--health-probe-bind-address` | | Standard manager flags |

Point the issuers at the ACME staging endpoint in non-production environments;
the service never hardcodes an ACME server.

The kubeconfig, cluster-name, namespace and domain-suffix flags and at least one
writer pair must be supplied together, along with the
DNS01 issuer and delegation zone. They are CLI flags alongside
`--server-config=/config/config.yaml`, not fields in that YAML. Configure both
admission and controller deployments consistently. The reviewer kubeconfig can
be mounted at `/etc/certificates/managed-issuance/kubeconfig.yaml`; its credentials
must only allow creating namespaced access reviews, not stored resource writes or Secret access.

## Operator config

```yaml
apiVersion: apiserver.config.miloapis.com/v1alpha1
kind: TLSCertificateOperator
metricsServer:
  bindAddress: "0"
webhookServer: {}
kubeconfigPath: ""
certManagerKubeconfigPath: ""
discovery:
  mode: milo
  internalServiceDiscovery: false
  discoveryKubeconfigPath: /etc/milo/discovery/kubeconfig
  projectKubeconfigPath: /etc/milo/project/kubeconfig
```

- `kubeconfigPath`: the local cluster, which holds leader election, the
  webhook and delegation anchors. Empty uses in-cluster config.
- `certManagerKubeconfigPath`: the cluster that runs cert-manager and holds the
  Certificates, Orders, Challenges and issued Secrets in
  `--certificate-namespace`. Empty uses the local cluster. The namespace must
  already exist there; the operator refuses to start otherwise.
- `discovery.mode`: `single` reconciles `TLSCertificates` in the local cluster,
  `milo` reconciles every project control plane.

## Permissions

On the service cluster, a Role in the certificate namespace covers
`certificates`, `orders` and `challenges` (read), `secrets` and `configmaps`.
The ClusterRole covers only `tlscertificates`.

When `certManagerKubeconfigPath` is set, the local cluster needs only
`configmaps` in the certificate namespace, and the identity in that kubeconfig
needs, on the cert-manager cluster:

- `certificates.cert-manager.io`: get, list, watch, create, update, patch,
  delete in the certificate namespace
- `orders` and `challenges.acme.cert-manager.io`: get, list, watch in the
  certificate namespace
- `secrets`: get, list, watch, create, update, patch, delete in the certificate
  namespace
- `namespaces`: get on the certificate namespace

The `cert-manager-cluster-rbac` component carries these as a Role and a
ClusterRole for `certificates-system`; bind them to that identity.

Each namespace given with `--project-certificate-namespace` needs the same
grants as the certificate namespace: the Role on the cert-manager cluster, or
on the service cluster when `certManagerKubeconfigPath` is unset,
`configmaps` on the local cluster, and `namespaces` get on that namespace.
Add them in the deployment overlay alongside the namespace.

In each project control plane, and on the local cluster in `single` discovery
mode, the service needs:

- `tlscertificates`: get, list, watch, patch
- `tlscertificates/status`: update, patch
- `tlscertificates/finalizers`: update
- `namespaces`: get, list, watch

It has no access to Secrets in project control planes and never writes one.
The key pair lives only in the project's certificate namespace on the cert-manager cluster,
and the finalizer and the periodic sweep remove it with the `TLSCertificate`.

## Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| Go | 1.26+ | https://go.dev/dl |
| Docker | recent | https://docs.docker.com/get-docker |
| kind | v0.20+ | `go install sigs.k8s.io/kind@latest` |
| Task | v3+ | https://taskfile.dev/installation |
| pnpm | v9+ | `npm install -g pnpm` |
| kubebuilder | v4 (reference) | https://book.kubebuilder.io/quick-start |
| gh | any | https://cli.github.com |

kubebuilder is listed as a reference tool — you need it to add new API types after initialization, but not for the initial setup.

---

## Local development

Bootstrap a local kind cluster and deploy the controller:

```bash
task dev:setup
```

This creates a kind cluster (via the shared test-infra Taskfile), builds the controller image, loads it into kind, waits for cert-manager, and applies the dev Kustomize overlay. Expect it to take a couple of minutes on first run.

After making code changes:

```bash
task dev:redeploy
```

This rebuilds the image, loads it into the kind cluster, and cycles the controller pod. Faster than a full `dev:setup`.

Start the Remix UI dev server:

```bash
task ui:dev   # http://localhost:3000
```

The UI connects to the Kubernetes API server using environment variables. Copy `ui/.env.example` to `ui/.env` and configure:

```bash
# Option 1: explicit credentials
<SERVICE>_API_SERVER_URL=https://your-api-server:6443
<SERVICE>_API_CA_FILE=/path/to/ca.crt
<SERVICE>_API_TOKEN_FILE=/path/to/token

# Option 2: local kubeconfig (dev default)
# Leave the URL unset — falls back to .test-infra/kubeconfig automatically
```

Run Chainsaw end-to-end tests:

```bash
task e2e
```

---

## Project structure

```
certificates/
├── cmd/certificates/    # Binary entrypoint
├── api/v1alpha1/               # CRD type definitions (*_types.go)
├── internal/
│   ├── config/                 # Operator config type (kubeconfigPath, etc.)
│   └── controller/             # Reconciler — finalizer, conditions, status
├── internal/webhook/v1alpha1/  # Defaulting + validating webhook
├── config/
│   ├── base/                   # Core manifests (CRD, RBAC, webhook, manager)
│   ├── components/             # Optional overlayable components
│   └── overlays/               # dev and prod environment overlays
├── ui/                         # Remix UI (React + datum-ui, Tailwind)
│   ├── app/routes/             # File-based Remix routes
│   └── app/lib/                # k8s server client, kubeconfig, types
├── test/e2e/                   # Chainsaw test cases
└── hack/                       # License header boilerplate for generated code
```

---

## Task reference

| Task | What it does |
|------|-------------|
| `task build` | Compile the controller binary |
| `task test` | Run Go tests |
| `task lint` | Run golangci-lint |
| `task generate` | Generate deepcopy and defaulter code |
| `task manifests` | Generate CRD, RBAC, and webhook manifests |
| `task dev:setup` | Create kind cluster and deploy controller |
| `task dev:redeploy` | Rebuild image and cycle the controller pod |
| `task ui:dev` | Start Remix UI at http://localhost:3000 |
| `task ui:build` | Production build of the UI |
| `task ui:type-check` | TypeScript type check |
| `task e2e` | Run Chainsaw e2e tests |

---

## Deploying

The repository includes a GitHub Actions publish workflow that triggers on merge to `main`. It builds and pushes the controller Docker image and Kustomize bundles to `ghcr.io/milo-os/certificates` (image) and `ghcr.io/milo-os/certificates-kustomize` (bundle). No additional configuration is needed beyond setting the standard `GITHUB_TOKEN` secret, which Actions provides automatically.
