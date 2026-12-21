apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata:
  name: verify-ff-reg-slsa
spec:
  validationActions:
    - Deny
  failurePolicy: Fail
  evaluation:
    background:
      enabled: false
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: ff-lab
  matchImageReferences:
    - glob: "ff-reg-tls:5443/*"
  credentials:
    allowInsecureRegistry: false
  attestors:
    - name: localkey
      cosign:
        key:
          data: |
            <COSIGN_PUBLIC_KEY>
        ctlog:
          # Offline lab only; enable Rekor/TSA in production.
          insecureIgnoreTlog: true
          insecureIgnoreSCT: true
  attestations:
    - name: slsaProvenance
      intoto:
        type: "https://slsa.dev/provenance/v1"
  validationConfigurations:
    verifyDigest: false
    mutateDigest: false
  validations:
    - message: "All container images must have a valid SLSA v1.0 attestation."
      expression: >-
        (images.containers + images.?initContainers.orValue([]) + images.?ephemeralContainers.orValue([]))
        .map(image, verifyAttestationSignatures(image, attestations.slsaProvenance, [attestors.localkey]))
        .all(count, count > 0)
    - message: "Untrusted SLSA builder.id."
      expression: >-
        (images.containers + images.?initContainers.orValue([]) + images.?ephemeralContainers.orValue([]))
        .map(image,
          extractPayload(image, attestations.slsaProvenance).predicate.runDetails.builder.id
            == "https://example.local/builders/wsl2-local"
        ).all(ok, ok)
