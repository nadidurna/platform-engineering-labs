#!/usr/bin/env bash
set -euo pipefail

# Ephemeral local supply-chain lab for cosign v3.1.7 + syft + SLSA v1.0.
# All private keys and generated artifacts stay under /tmp/cosign-lab.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB="${LAB:-/tmp/cosign-lab}"
REG_NAME="ff-local-registry"
IMAGE_TAG="localhost:5000/app:v1"

rm -rf "$LAB"
mkdir -p "$LAB"

docker rm -f "$REG_NAME" >/dev/null 2>&1 || true
docker run -d --name "$REG_NAME" -p 127.0.0.1:5000:5000 registry:2 >/dev/null
sleep 2

docker build -t "$IMAGE_TAG" -f "$SCRIPT_DIR/Dockerfile" "$SCRIPT_DIR"
docker push "$IMAGE_TAG"
DIGEST="$(docker inspect --format='{{index .RepoDigests 0}}' "$IMAGE_TAG")"
echo "IMAGE_DIGEST=$DIGEST"

COSIGN_PASSWORD="" cosign generate-key-pair --output-key-prefix "$LAB/cosign"
cosign signing-config create --out "$LAB/signing-config.json"

COSIGN_PASSWORD="" cosign sign --yes \
  --key "$LAB/cosign.key" \
  --signing-config "$LAB/signing-config.json" \
  --allow-http-registry \
  "$DIGEST"

syft "docker:${IMAGE_TAG}" -o "spdx-json=${LAB}/sbom.spdx.json"
jq --arg id "lab-$(date -u +%Y%m%dT%H%M%SZ)" \
  '.runDetails.metadata.invocationId = $id' \
  "$SCRIPT_DIR/slsa-v1.template.json" > "$LAB/slsa-v1.json"

COSIGN_PASSWORD="" cosign attest --yes \
  --key "$LAB/cosign.key" \
  --signing-config "$LAB/signing-config.json" \
  --allow-http-registry \
  --predicate "$LAB/sbom.spdx.json" \
  --type spdxjson \
  "$DIGEST"

COSIGN_PASSWORD="" cosign attest --yes \
  --key "$LAB/cosign.key" \
  --signing-config "$LAB/signing-config.json" \
  --allow-http-registry \
  --predicate "$LAB/slsa-v1.json" \
  --type slsaprovenance1 \
  "$DIGEST"

cosign verify-attestation \
  --key "$LAB/cosign.pub" \
  --type slsaprovenance1 \
  --policy "$SCRIPT_DIR/policies/allow-local.rego" \
  --allow-http-registry \
  --rekor-threshold=0 \
  --timestamp-threshold=0 \
  "$DIGEST" | jq -r '.payload' | base64 -d | jq '{_type, predicateType, subject, builder: .predicate.runDetails.builder.id}'

cosign tree --allow-http-registry "$DIGEST"
