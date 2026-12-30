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
  `tc-<sha256(uid)[:32]>` in the project's certificate namespace (see
  [Project certificate namespaces](#project-certificate-namespaces)) and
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
read them all: the names derive from UIDs, which are not secret, and a fixed
RBAC grant cannot list names that do not exist yet.
[Domain certificate readers](#domain-certificate-readers) keep such a list up
to date without moving anything.

`--project-certificate-namespace=<project>=<namespace>` gives one project a
namespace of its own. A platform component that serves only that project's
certificates then needs Secret read access in that namespace alone. Repeat the
flag for each project. Each namespace belongs to one project and cannot be
`--certificate-namespace`. `<project>` is the project's name, as Milo
discovery names its control plane.

- The namespace holds the project's cert-manager Certificates, Orders,
  Challenges and issued Secrets on the cert-manager cluster, and its
  per-certificate anchors on the local cluster. Create it on both. With a
  separate cert-manager cluster the operator refuses to start while it is
  missing there.
- Delegation anchors stay in `--certificate-namespace`, so a project's DNS01
  delegation targets do not change when it gets a namespace.
- Set the mapping before the project issues certificates. Resources already
  stored in another namespace are not moved: the project's TLSCertificates are
  issued again in the new namespace, and the old resources, including their
  key pairs, stay until removed by hand. Remove them, or whoever can read the
  old namespace can still read those keys.

## Domain certificate readers

A component that serves one domain needs only the keys beneath it.
`--domain-certificate-reader=<project>/<suffix>=<role>` makes the service keep
the rules of one Role up to date, so that it allows `get` on exactly the stored
Secrets of that project's certificates beneath that suffix. Repeat the flag for
each Role. Certificates stay where they are.

- A certificate matches when that project requested it and every one of its
  names is beneath the suffix. `a.edge.example.com` and `*.edge.example.com` are
  beneath `edge.example.com`. `edge.example.com` itself and
  `a.notedge.example.com` are not. One other name keeps the certificate out.
- The Role is in the namespace that holds the project's stored Secrets, on the
  cert-manager cluster: the one from `--project-certificate-namespace`, or else
  `--certificate-namespace`.
- The service writes the Role's `rules` and one annotation,
  `certificates.miloapis.com/orphaned-names`. It never creates the Role, and it
  never reads or writes a RoleBinding: the operator decides who the reader is.
- Without a matching certificate the Role grants no existing Secret. It has no
  rules, or only the names of deleted certificates. A rule with an empty
  `resourceNames` would allow every Secret, so the service never writes one.
- The service refuses to write a Role that allows anything other than `get` on
  named Secrets. It cannot tell whose Role it is: a Role that holds only that,
  such as another reader's, is rewritten. Check the Role name in the flag.

**Timing.** The service lists a name as soon as it sees the `TLSCertificate`,
normally well before its key is stored. Issuance and status do not wait for the
Role, so a reader must retry a `Forbidden` answer as it retries `NotFound`.

**Deletion.** The service deletes the key first. Kubernetes answers `Forbidden`
for a name the Role does not list, even when nothing has that name, so a reader
that waits for `NotFound` would wait forever. The Role therefore keeps the names
of the last 1000 deleted certificates in a second rule. When a key outlives its
certificate, the service withdraws the name, keeps it in the annotation, and
lists it again once the key is gone. The annotation also holds at most 1000
names.

**Failures.** When the project cannot be listed, the Role keeps the names it
has. When the Role is missing, refused or cannot be written, it stays as it is.
The service tries again every 10 seconds, and issuance and renewal are not
affected. `certificates_reader_role_synced` is 0 for that Role until it works
again. Alert when it stays 0. New certificates are then out of the reader's
reach, and names are not withdrawn either, so the Role can grant more than it
should. That includes a Role the service refuses because its rules are too wide.

**Cost.** Every minute, and after each new or deleted certificate, the service
reads the project's `TLSCertificates` from its API server rather than from its
own cache. Once the Role or its annotation holds a name without a certificate,
it also reads the names of the namespace's Secrets, without their contents, from
the cert-manager cluster's API server. A broken watch therefore cannot leave the Role out of date while the
metric says 1. The same pass corrects names that something else added or removed.

**Size.** The API server accepted a Role with 38,000 names and refused one with
45,000. Certificates that were requested but never issued count, and so do the
1000 deleted ones. `certificates_reader_role_names` reports the number. Alert at
30,000. Above the limit the Role keeps its old names and
`certificates_reader_role_synced` turns 0.

### Set up a reader

1. On the cert-manager cluster, create the Role without rules, a RoleBinding for
   the reader, and the service's right to update that one Role:

   ```yaml
   apiVersion: rbac.authorization.k8s.io/v1
   kind: Role
   metadata:
     name: edge-certificate-reader
     namespace: certificates-system
     annotations:
       kustomize.toolkit.fluxcd.io/ssa: IfNotPresent
   rules: []
   ---
   apiVersion: rbac.authorization.k8s.io/v1
   kind: RoleBinding
   metadata:
     name: edge-certificate-reader
     namespace: certificates-system
   roleRef:
     apiGroup: rbac.authorization.k8s.io
     kind: Role
     name: edge-certificate-reader
   subjects:
     - kind: ServiceAccount
       name: edge
       namespace: edge-system
   ---
   apiVersion: rbac.authorization.k8s.io/v1
   kind: Role
   metadata:
     name: certificates-reader-roles
     namespace: certificates-system
   rules:
     - apiGroups: [rbac.authorization.k8s.io]
       resources: [roles]
       resourceNames: [edge-certificate-reader]
       verbs: [get, update]
   ---
   apiVersion: rbac.authorization.k8s.io/v1
   kind: RoleBinding
   metadata:
     name: certificates-reader-roles
     namespace: certificates-system
   roleRef:
     apiGroup: rbac.authorization.k8s.io
     kind: Role
     name: certificates-reader-roles
   subjects:
     - kind: ServiceAccount
       name: certificates-manager
       namespace: certificates-system
   ```

   With a separate cert-manager cluster, the subject of
   `certificates-reader-roles` is the identity in the kubeconfig at
   `certManagerKubeconfigPath`, as that cluster sees it, not the ServiceAccount
   on the local cluster.

   All readers in one namespace share `certificates-reader-roles`. For a second
   reader, add its Role to `resourceNames` and keep the first one.

   The Flux annotation tells Flux to create the Role and then leave it alone. With
   another tool, exclude the Role's `rules` from what it applies. If a tool does
   reset them, the reader gets `Forbidden` for up to a minute each time, and the
   names of deleted certificates are lost.
2. Set `--domain-certificate-reader=<project>/edge.example.com=edge-certificate-reader`.
3. Check that `certificates_reader_role_synced` is 1 and that the Role lists one
   name for each matching certificate:

   ```bash
   kubectl -n certificates-system get role edge-certificate-reader -o yaml
   ```

4. Check that the new RoleBinding names the reader's identity exactly as the old
   one does. While the old grant exists, an access check cannot tell the two
   apart:

   ```bash
   kubectl -n certificates-system get rolebindings -o wide
   ```

5. Let the reader finish the removals it had started before step 2, because the
   Role never listed those names. Then remove its old, wider grant.
6. Check at once, with a name the Role lists:

   ```bash
   reader=system:serviceaccount:edge-system:edge
   kubectl -n certificates-system auth can-i get secrets/<name> --as=$reader
   kubectl -n certificates-system auth can-i get secrets --as=$reader
   ```

   The first must answer `yes` and the second `no`. If the first answers `no`,
   put the old grant back.

To go back, restore the wider grant first, then remove the flag. Without the
flag the service no longer updates the Role and leaves it as it is, so delete
the reader's Role and RoleBinding, or the reader keeps the access it had. Take
the Role out of `resourceNames` in `certificates-reader-roles`, and delete that
Role and its RoleBinding only with the last reader in the namespace.

The flag follows a project's name, not its UID. When the project is deleted,
remove the flag, the Role and the RoleBinding, or a later project with the same
name gets the same reader. To serve another project or suffix, use a new Role
instead of changing the flag's value for an existing one.

### What the right to update a Role allows

Kubernetes lets the service grant only what it holds itself, and
`resourceNames` limits it to the Roles you name. The service can already read
every key in the namespace. Someone who takes over its account could also give
the bound readers any right the service has in that namespace. The service
refuses to touch such a Role, so that grant stays, with
`certificates_reader_role_synced` at 0, until the operator empties the Role's
rules. They could not choose another reader, or create or bind a Role.

## Platform consumer contract

This is an internal contract for platform components that serve the
certificate, such as the network services operator, not part of the
user-facing API. A component holding read access to Secrets in the project's
certificate namespace on the cert-manager cluster (`certManagerKubeconfigPath`,
or the service cluster when unset) finds the key pair at:

- namespace: the project's namespace from `--project-certificate-namespace`,
  or else `--certificate-namespace` (`certificates-system` by default);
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
responsibility. Prefer named-Secret `get` RBAC, which
[domain certificate readers](#domain-certificate-readers) keep up to date. A
namespace-wide `get` grants access to every known Secret name in that
namespace; label filtering is not an authorization boundary. No `list` or
`watch` permission is needed for polling. `--certificate-namespace` selects the
entire operator's issuance/storage namespace, not a managed-only subnamespace;
do not deploy a second competing reconciler merely to isolate managed Secrets.
Instead, give the managed Project its own namespace with
`--project-certificate-namespace=<project>=<namespace>` and grant any
namespace-wide Secret `get` only there, so it never reaches other tenants'
Secrets.

## Flags

| Flag | Default | Purpose |
|------|---------|---------|
| `--certificate-namespace` | `certificates-system` | Namespace holding the service-side Certificates and issued Secrets on the cert-manager cluster, and delegation tokens on the local cluster |
| `--project-certificate-namespace` | none | `<project>=<namespace>`, repeatable. Keeps that project's Certificates, issued Secrets and anchors in a namespace of its own. See [Project certificate namespaces](#project-certificate-namespaces) |
| `--domain-certificate-reader` | none | `<project>/<suffix>=<role>`, repeatable. Keeps that Role listing exactly the stored Secrets of that project's certificates beneath the suffix. See [Domain certificate readers](#domain-certificate-readers) |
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

Each Role given with `--domain-certificate-reader` needs `get` and `update` on
that one Role, on the cert-manager cluster. No manifest here grants it: see
[Set up a reader](#set-up-a-reader).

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
