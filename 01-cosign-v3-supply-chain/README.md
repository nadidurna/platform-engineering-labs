# 01 — Supply-Chain Verification with `cosign v3.1.7`, `syft`, and `SLSA v1.0`

**Verified Date:** `2026-12-20`
**Tested Versions:** `cosign v3.1.7`, `syft 1.58.0`, `registry:2`, `Docker 29.10.2`

## Goal

Build, sign, attach SBOM and SLSA v1.0 provenance attestations, verify them offline, inspect raw OCI registry artifacts, and enforce attestation content using Rego policy — **with zero private keys stored in Git**.

## Critical `cosign v3.1.7` Breaking Changes (vs `v2`)

1. Legacy `v2` flags `--tlog-upload=false` and `--insecure-ignore-tlog=true` are **not present** on `sign`/`attest`/`verify`.
2. Offline signing requires an explicit empty `signing-config`:
   ```bash
   cosign signing-config create --out signing-config.json
   # {"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json","rekorTlogConfig":{},"tsaConfig":{}}
   ```
3. Offline verification requires `--rekor-threshold=0 --timestamp-threshold=0` (**lab only** — skips Rekor/TSA verification in production and breaks key-rotation/backdating defense).
4. `cosign v3` attaches signatures and attestations as **Sigstore protobuf bundles (`application/vnd.dev.sigstore.bundle.v0.3+json`, `dsse-envelope`)**, differentiated by `dev.sigstore.bundle.predicateType` — **not** legacy `.sig`/`.att` tags.
5. Against `registry:2` (which returns `404` on `/v2/<repo>/referrers/<digest>`), `cosign v3` automatically falls back to the **OCI 1.1 fallback index tag `sha256-<hex>`**.

## Key Architecture Concepts Verified

### Rekor vs TSA vs None

| Architecture | Privacy | Ops Cost | Key-Rotation / Backdating Safety | Independent Audit Log |
| :--- | :---: | :---: | :---: | :---: |
| Public Sigstore (Keyless + Rekor + TSA) | Low (metadata public) | Low | Strong | Strong |
| Private Sigstore (self-hosted Fulcio + Rekor + TSA) | High | High | Strong | Strong |
| KMS/Vault Key + Private TSA (no Rekor) | High | Low-Medium | Strong | SIEM/KMS logs only |
| Static Key in CI + No Rekor + No TSA | High | Low | **Broken** (cannot distinguish pre- vs post-compromise signatures) | CI/KMS logs only |

### SLSA v1.0 Field Boundaries

Do **not** stuff dynamic per-app job URLs into `runDetails.builder.id`:

| Concept | SLSA v1.0 Field | Example |
| :--- | :--- | :--- |
| Trusted build platform (1–3 fixed entries) | `runDetails.builder.id` | Reusable CI workflow or trusted control-plane URI |
| Dynamic repo / branch / job | `buildDefinition.externalParameters` | `{"repository": "org/app", "ref": "refs/heads/main"}` |
| Specific build execution URL | `runDetails.metadata.invocationId` | CI run URL |
| Source commit / base image digests | `buildDefinition.resolvedDependencies[]` | `git+https://...` |

### `cosign v3.1.7` Rego Policy Contract

- Package name must be **`package signature`** (Cosign queries `data.signature.allow`).
- Embedded parser expects **Rego v0** syntax (`allow { ... }`; Rego v1 `allow if { ... }` fails to parse).
- `input` is the **full `in-toto` statement** (`input.predicateType`, `input.predicate.runDetails.builder.id`).

## Exercises Completed & Verified

1. **Keypair & permissions:** `cosign generate-key-pair` creates `cosign.key` (`0600`, encrypted PEM) and `cosign.pub` (`0644`).
2. **Tag vs digest & break tests:**
   - Signing by tag emits TOCTOU warning (`will be removed in a future release`).
   - Omitting `--rekor-threshold=0` fails with `not enough verified log entries from transparency log: 0 < 1`.
   - Verifying with wrong key fails with `accepted signatures do not match threshold, Found: 0, Expected 1`.
3. **SBOM + SLSA v1.0 attestations:** `syft` SPDX JSON (`16` Alpine packages, `92K`) + minimal SLSA v1.0 predicate wrapped by Cosign in `https://in-toto.io/Statement/v0.1`.
4. **Raw registry inspection & tag overwrite:**
   - Wrong `--type slsaprovenance02` fails with exact URI mismatch (`found: https://slsa.dev/provenance/v1,...`).
   - `GET /v2/app/manifests/sha256-<hex>` exposes all 4 `bundle.v0.3+json` entries.
   - Rebuilding and overwriting `:v1` keeps old digest verified and makes new digest fail (`no signatures found`).
5. **Policy enforcement:** [policies/allow-local.rego](./policies/allow-local.rego) passes; [policies/require-prod-ci.rego](./policies/require-prod-ci.rego) blocks even with a valid signature (`expression value, false, is not true`).

## Quick Reproducible Run

```bash
bash ./run-lab.sh
```

Cleanup:

```bash
docker rm -f ff-local-registry
rm -rf /tmp/cosign-lab
```
