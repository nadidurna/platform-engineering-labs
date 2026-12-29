# 04 — Vault Transit Signing, External Secrets Operator, and ArgoCD GitOps

**Verified Dates:** `2026-12-29` – `2026-12-30`
**Tested Versions:** `Vault` (`hashicorp/vault` dev mode), `cosign v3.1.7`, `External Secrets Operator` (`external-secrets.io/v1`), `ArgoCD v3.6.7` (chart `argo-cd-10.20.14`), `Kyverno v1.20.0`, `kind v0.33.0` (`k8s v1.37.0`)

## Goal

Connect all prior supply-chain primitives into one declarative platform workflow:

1. **Keyless-to-CI signing (`Vault Transit Engine`):** Private signing key stays non-exportable inside Vault (`exportable: false`); CI only calls `/v1/transit/sign/...`.
2. **Secret sync without static Vault tokens (`ESO` + Kubernetes Auth):** `ServiceAccount` JWT exchanges for a short-lived Vault token scoped to a single KV v2 path.
3. **Declarative delivery (`ArgoCD`):** Git is the source of truth (`prune: true`, `selfHeal: true`), while Kyverno `ImageValidatingPolicy` remains the admission gate.

## Live Findings & Real Edge Cases Hit

### 1. `cosign v3.1.7` Calls `/sha2-256` Subpath on Vault Transit
Granting `update` only on `transit/sign/cosign-key` fails with:

```text
PUT http://127.0.0.1:8200/v1/transit/sign/cosign-key/sha2-256
Code: 403. permission denied
```

Use an exact least-privilege ACL policy (no `*` wildcard needed):

```hcl
path "transit/keys/cosign-key" {
  capabilities = ["read"]
}
path "transit/sign/cosign-key/sha2-256" {
  capabilities = ["update"]
}
```

### 2. Remote (`hashivault://`) vs Offline (`.pub`) Verification Trade-off
- **Signing:** Always Vault Transit (private key never leaves Vault).
- **Verification in CI:** `hashivault://` works when central revocation/rotation checks are desired.
- **Verification in Kubernetes admission (Kyverno):** Prefer exported `.pub` key distributed via GitOps/ConfigMap to avoid making Vault a single point of failure (`failurePolicy: Fail`), reduce latency, and keep Vault credentials out of admission controllers.

### 3. Vault KV v2 ACL Path Requires `data/`
Even though `vault kv put secret/app ...` and ESO `remoteRef.key: app` omit `data/`, the Vault ACL policy **must** include `data/`:

```hcl
path "secret/data/app" {
  capabilities = ["read"]
}
```

### 4. Secret Sync Production Caveats
- Kubernetes `Secret` objects created by ESO are still `base64`-encoded unless etcd encryption-at-rest is enabled.
- Running pods consuming `env`/`valueFrom` do **not** automatically reload after Vault rotation (requires a controller like Reloader or a pod template checksum annotation).

### 5. `argocd login` vs `kubectl port-forward` Reset
On this stack (`kind v0.33`, `k8s v1.37`, `ArgoCD v3.6.7`), `curl http://127.0.0.1:18080/api/version` succeeds (`{"Version":"v3.6.7"}`), whereas `argocd login` triggers `portforward.go:549: connection reset by peer`.
- **CLI workaround:** Use **`argocd --core`** (talks directly to the Kubernetes API via `kubeconfig`, no `port-forward` or `admin` password needed).
- **Browser UI:** Keep `kubectl -n argocd port-forward svc/argocd-server 18080:80` running in its own terminal without running `argocd login` against it.

## Verification Matrix (Live Results)

| Test | Result |
| :--- | :--- |
| Vault Transit `exportable: false` `ecdsa-p256` key | Verified |
| `cosign sign --key hashivault://cosign-key` with least-privilege `/sha2-256` policy | Verified |
| Same CI token reading `secret/app` or deleting `transit/keys/cosign-key` | Denied (`403 permission denied`) |
| `SecretStore/vault-backend` (`external-secrets.io/v1`, K8s Auth) | `Valid` / `True` |
| `ExternalSecret/app-db-secret` initial sync + live rotation (`version 2`) | `SecretSynced` (`supersecret` → `rotated-2026`) |
| Break test `ExternalSecret/forbidden-secret` targeting `secret/other` | `SecretSyncedError` (`could not get secret data from provider`) |
| Full stack memory footprint (`kind` + `Kyverno` + `Vault` + `ESO` + `ArgoCD`) | **`2.4 GiB` used** (`9.7 GiB` WSL2 cap) |

## Files

- [argocd-app.yaml](./argocd-app.yaml) — `Application/ff-platform-demo` (`automated.prune: true`, `selfHeal: true`).
- [manifests/kustomization.yaml](./manifests/kustomization.yaml) — Kustomize entrypoint for ArgoCD.
- [manifests/serviceaccount.yaml](./manifests/serviceaccount.yaml) — `ff-lab/eso-vault-reader`.
- [manifests/secretstore.yaml](./manifests/secretstore.yaml) — Vault KV v2 `SecretStore` using Kubernetes Auth.
- [manifests/externalsecret.yaml](./manifests/externalsecret.yaml) — `ExternalSecret` syncing `secret/app:db_pass`.
- [manifests/deployment.yaml](./manifests/deployment.yaml) — Hardened non-root Deployment (`runAsNonRoot`, `readOnlyRootFilesystem`, `drop: [ALL]`) referencing the signed `ff-reg-tls:5443` digest and `app-db-secret`.

> **Note:** `argocd-app.yaml` points to `https://github.com/nadidurna/platform-engineering-labs.git`. If the repository is **private**, register a read-only SSH Deploy Key (or token) in ArgoCD before applying `argocd-app.yaml`. If the repository is **public**, apply directly:
> ```bash
> kubectl apply -f 04-argocd-vault-eso/argocd-app.yaml
> kubectl -n argocd get applications
> ```
