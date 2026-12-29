# Platform Engineering Labs

Hands-on, verified laboratory notes covering Kubernetes security, software supply-chain verification, secret management, GitOps, and AI-ready platform primitives.

Every lab documents **exact tool versions**, **reproducible steps**, **intentional break tests**, and **real edge cases encountered live** rather than copied tutorials.

## End-to-End Architecture

```mermaid
flowchart LR
    CI["Build & Attest (cosign v3.1.7 + syft)"] -->|"/v1/transit/sign/sha2-256"| VT["HashiCorp Vault Transit"]
    CI -->|"RFC 3161"| TSA["Sigstore TSA"]
    CI -->|"OCI Digest + Bundle v0.3"| REG["Registry TLS Proxy (ff-reg-tls:5443)"]
    GIT["Git Repo (main)"] -->|"Declarative Sync + selfHeal"| ARGO["ArgoCD v3.6.7"]
    ARGO -->|"Apply Pods / ESO"| KYV["Kyverno v1.20.0 (ImageValidatingPolicy)"]
    KYV -->|"Verify Signature & SLSA v1.0"| REG
    KYV -->|"Admitted"| NS["Namespace: ff-lab"]
    VAULT["Vault KV v2 (Kubernetes Auth)"] -->|"Sync Secrets"| ESO["External Secrets Operator v1"]
    ESO -->|"K8s Secret"| NS
```

## Labs Index

| Lab | Status | Stack Verified | Key Findings |
| :--- | :---: | :--- | :--- |
| [01-cosign-v3-supply-chain/](./01-cosign-v3-supply-chain/README.md) | Verified | `cosign v3.1.7`, `syft 1.58.0`, `registry:2`, `SLSA v1.0`, Rego v0 | `--signing-config`, `--rekor-threshold=0`, OCI 1.1 `sha256-<hex>` fallback index (`bundle.v0.3+json`), `package signature` Rego v0 contract |
| [02-kyverno-v1.20-ivpol/](./02-kyverno-v1.20-ivpol/README.md) | Verified | `kind v0.33.0`, `k8s v1.37.0`, `Kyverno v1.20.0` (chart `3.10.0`) | Legacy `ClusterPolicy` no longer executed in 1.20; `verifier.go:187` insecure-referrer bug; `extractPayload().predicate`; `PolicyException` `matchConditions` vs `spec.images` |
| [03-cosign-tsa/](./03-cosign-tsa/README.md) | Verified | `timestamp-server:latest`, `cosign v3.1.7`, `registry:2`, `OpenSSL` | `ENTRYPOINT=[]` gotcha, `--trusted-root` required during `cosign sign`, raw `rfc3161Timestamps[0].signedTimestamp` proof inside `bundle.v0.3+json` |
| [04-argocd-vault-eso/](./04-argocd-vault-eso/README.md) | Verified | `Vault` Transit + KV v2, `ESO` (`external-secrets.io/v1`), `ArgoCD v3.6.7` | `/sha2-256` exact Transit ACL path, Vault K8s Auth + live rotation, `argocd` `port-forward` reset vs `--core` mode, GitOps + Kyverno defense-in-depth |

## Conventions

- No secrets, private keys, TLS certificates, or internal company configs are committed to this repository.
- Generated artifacts (keys, certificates, SBOMs, signing configs) stay in ephemeral `/tmp` or `~/labs` directories outside Git.
- Public keys and environment-specific values use placeholders where needed.
- Licensed under the [MIT License](./LICENSE).
