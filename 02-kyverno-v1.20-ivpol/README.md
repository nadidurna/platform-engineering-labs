# 02 — Admission Enforcement with `Kyverno v1.20.0` `ImageValidatingPolicy` + `cosign v3.1.7`

**Verified Dates:** `2026-12-20` – `2026-12-21`
**Tested Versions:** `kind v0.33.0`, Kubernetes `v1.37.0`, `Kyverno v1.20.0` (Helm chart `3.10.0`), `cosign v3.1.7`, `registry:2`

## Goal

Enforce cryptographic image signatures, `SLSA v1.0` provenance `builder.id` checks, and time-bound break-glass `PolicyException` objects inside Kubernetes using the **modern CEL-based `policies.kyverno.io/v1` APIs**.

## Live Findings & Real Bugs Hit

### 1. Legacy Policies Are Dead in Kyverno `v1.20.0`
As confirmed in the Helm chart `3.10.0` values notes, Kyverno `v1.20` **no longer executes** legacy `kyverno.io/v1` `ClusterPolicy` / `Policy` or `kyverno.io/v2` `PolicyException` resources (the APIs remain only for read/export/delete). Workloads must migrate to `policies.kyverno.io/v1`.

### 2. Upstream Bug: `verifier.go:187` Forces HTTPS for Referrers
Against an HTTP `registry:2` (`ff-reg:5000`), Kyverno `v1.20.0` fetched the image manifest and the `sha256-<hex>` OCI 1.1 fallback index over HTTP (`200 OK`), **then attempted HTTPS when fetching each individual referrer manifest**:

```text
verifier.go:187 > skipping referrer: cannot fetch referrer manifest
  err="Get \"https://ff-reg:5000/v2/\": http: server gave HTTP response to HTTPS client"
```

This happened **even with both**:
- `spec.credentials.allowInsecureRegistry: true` on the `ImageValidatingPolicy`, and
- `features.registryClient.allowInsecure: true` (`--allowInsecureRegistry=true`) globally on the admission controller.

**Production-aligned fix:** Place an `nginx:alpine` TLS reverse proxy (`https://ff-reg-tls:5443` → `http://ff-reg:5000`) on the `kind` Docker network using a local self-signed CA (`SAN: DNS:ff-reg-tls`), trust `ca.crt` in **both** places (dual trust chain), and revert `allowInsecureRegistry` back to **`false`**:
- Node (`containerd`): `/etc/containerd/certs.d/ff-reg-tls:5443/hosts.toml` (`ca = ...`)
- Kyverno admission controller: `ConfigMap` + `SSL_CERT_FILE=/etc/ssl/ff-ca/ca.crt` (see [kyverno-values-tls.yaml](./kyverno-values-tls.yaml))

### 3. `extractPayload()` Returns the Full `in-toto` Statement
With `verifyAttestationSignatures()` passing, calling `extractPayload(image, attestations.slsaProvenance).runDetails.builder.id` fails with `no such key: runDetails`. The full statement is returned, so use:

```cel
extractPayload(image, attestations.slsaProvenance).predicate.runDetails.builder.id
```

### 4. `PolicyException` (`policies.kyverno.io/v1`): `spec.images` vs `spec.matchConditions`
- `spec.images` does **not** automatically exempt a resource; it only populates `exceptions.allowedImages` for policies that explicitly read it in CEL.
- `spec.matchConditions` skips policy evaluation for matching requests.
- `features.policyExceptions.enabled=true` is required, and in production you should also set `features.policyExceptions.namespace=<security-owned-ns>` so application teams cannot grant themselves exceptions.

### 5. Hardening Applied in Templates (Beyond Initial Pod-Only Test)
During the initial live test, only `images.containers` / `spec.containers` were checked. The `.tpl` manifests in this directory are tightened to also include **`initContainers` and `ephemeralContainers`** so an unsigned image cannot be slipped into a sidecar/init container.

## Verification Matrix (Live Results)

| Test | Image | Expected | Result |
| :--- | :--- | :--- | :--- |
| Audit mode | Unsigned (`NEW_TLS`) | Pod allowed, violation logged | Allowed (`Completed`) |
| Deny — signature check | Unsigned (`NEW_TLS`) | Denied | Denied (`no signatures found`) |
| Deny — signature check | Signed `cosign v3.1.7` (`OLD_TLS`) | Allowed over HTTPS | Allowed (`Completed`) |
| Deny — SLSA `builder.id` match | `OLD_TLS` | Allowed | Allowed (`Completed`) |
| Deny — SLSA wrong `builder.id` | `OLD_TLS` | Denied despite valid signature | Denied (`Untrusted SLSA builder.id.`) |
| Time-bound `PolicyException` | Unsigned (`NEW_TLS` digest) | Allowed | Allowed |
| Tag bypass attempt | Same image via mutable tag `:v1` | Denied | Denied (`no signatures found`) |

## Files

- [kind-config.yaml](./kind-config.yaml) — Single-node `kind` config with `containerd` `certs.d` enabled.
- [kyverno-values-tls.yaml](./kyverno-values-tls.yaml) — Single-replica Helm values with local CA trust and `allowInsecure: false`.
- [ivpol-verify-images.yaml.tpl](./ivpol-verify-images.yaml.tpl) — Signature verification (`Audit` / `Deny`).
- [ivpol-verify-slsa.yaml.tpl](./ivpol-verify-slsa.yaml.tpl) — `SLSA v1.0` attestation + `builder.id` enforcement.
- [policy-exception-hotfix.yaml.tpl](./policy-exception-hotfix.yaml.tpl) — Scoped, expiring break-glass exception covering `containers`, `initContainers`, and `ephemeralContainers`.

> Note: Replace `<COSIGN_PUBLIC_KEY>`, `<IMAGE_DIGEST>`, and `<EXPIRES_RFC3339>` before applying. Never commit `cosign.key` or `tls/` assets.
