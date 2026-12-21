# 03 — Standalone Local RFC 3161 TSA with `cosign v3.1.7`

**Verified Date:** `2026-12-21`
**Tested Versions:** `ghcr.io/sigstore/timestamp-server:latest`, `cosign v3.1.7`, `registry:2`, `OpenSSL`

## Goal

Add cryptographic **RFC 3161 trusted timestamps** to `cosign v3.1.7` signatures **without** deploying the heavy Fulcio + Rekor + CTLog + Trillian + MySQL stack — closing the key-rotation / backdating gap present when enterprises disable public Rekor.

## Why Not Full `sigstore/scaffold`?

Full `scaffold` deploys MySQL, Trillian, Redis, Rekor, CTLog, Fulcio, TSA, and TUF (~6–8 GB node headroom recommended). A standalone `timestamp-server` runs in ~20–40 MB RAM and directly addresses the practical enterprise gap (static KMS/Vault key + no public Rekor).

## Key Verified Findings

1. **Container entrypoint gotcha:** `ghcr.io/sigstore/timestamp-server:latest` has `ENTRYPOINT=[]` and `CMD=[timestamp-server serve]`. Passing `serve ...` alone fails with `exec: "serve": executable file not found in $PATH`; always prefix with `timestamp-server serve ...`.
2. **Ephemeral memory signer:** `--timestamp-signer=memory` generates an in-memory 3-certificate chain (`Test TSA Timestamping` → `Test TSA Intermediate` → `Test TSA Root`). Restarting the container invalidates prior timestamps — **lab only**; production requires KMS/Tink/HSM.
3. **`--trusted-root` is required on `cosign sign` too:** `cosign v3.1.7` verifies the returned timestamp immediately during signing. Omitting `--trusted-root trusted-root-tsa.json` fails with:
   ```text
   failed to verify timestamps: threshold not met for verified signed timestamps: 0 < 1;
   error while verifying signature: pkcs7: No certificate for signer
   ```
4. **Where the TSA proof actually lives:** `cosign verify` output does **not** print an explicit "TSA verified" line (and still prints `"Existence of the claims in the transparency log was verified offline"` even when `--rekor-threshold=0`). The real proof is inside the Sigstore `application/vnd.dev.sigstore.bundle.v0.3+json` blob:
   ```text
   .verificationMaterial.timestampVerificationData.rfc3161Timestamps[0].signedTimestamp
   ```
   Decoding it with `openssl ts -reply -in /dev/stdin -text` reveals `Status: Granted.`, `Policy OID`, `Message data` (the SHA-256 of the **signature**, not the raw image), `Serial number`, and `Time stamp` GMT.

## Quick Steps

```bash
# 1. Start standalone TSA container on the kind network
docker run -d --name ff-tsa --network kind -p 127.0.0.1:3000:3000 \
  ghcr.io/sigstore/timestamp-server:latest \
  timestamp-server serve --host=0.0.0.0 --port=3000 --timestamp-signer=memory --disable-ntp-monitoring=true

curl -sS http://127.0.0.1:3000/ping ; echo ""

# 2. Fetch the 3-cert chain
curl -fsSL http://127.0.0.1:3000/api/v1/timestamp/certchain -o ts_chain.pem

# 3. Generate signing-config (for signer) and trusted-root (for signer + verifier)
START=$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)
cosign signing-config create \
  --tsa="url=http://127.0.0.1:3000/api/v1/timestamp,api-version=1,start-time=${START},operator=local-lab" \
  --tsa-config="EXACT:1" \
  --out signing-config-tsa.json

cosign trusted-root create \
  --no-default-ctfe --no-default-fulcio --no-default-rekor --no-default-tsa \
  --tsa="url=http://127.0.0.1:3000/api/v1/timestamp,certificate-chain=$PWD/ts_chain.pem,start-time=${START}" \
  --out trusted-root-tsa.json

# 4. Sign with TSA (pass BOTH --signing-config and --trusted-root)
cosign sign --yes \
  --key <PATH_TO_COSIGN_KEY> \
  --signing-config signing-config-tsa.json \
  --trusted-root trusted-root-tsa.json \
  --allow-http-registry \
  <IMAGE_DIGEST>

# 5. Verify requiring 1 valid RFC 3161 timestamp (Rekor disabled for lab)
cosign verify \
  --key <PATH_TO_COSIGN_PUB> \
  --trusted-root trusted-root-tsa.json \
  --rekor-threshold=0 \
  --timestamp-threshold=1 \
  --allow-http-registry \
  <IMAGE_DIGEST>
```

## Verification Matrix (Live Results)

| Test | Command Constraint | Result |
| :--- | :--- | :--- |
| Image signed with `ff-tsa` | `--rekor-threshold=0 --timestamp-threshold=1` | Passed |
| Prior image signed without TSA | `--rekor-threshold=0 --timestamp-threshold=1` | Denied (`threshold not met for verified signed timestamps: 0 < 1`) |
| Raw bundle blob inspection | `jq` + `openssl ts -reply` | `Status: Granted.`, `tsa_count: 1`, `Time stamp` verified |

## Files

- [Dockerfile](./Dockerfile) — Minimal non-root (`UID 10001`) `alpine:3.21` test image.
