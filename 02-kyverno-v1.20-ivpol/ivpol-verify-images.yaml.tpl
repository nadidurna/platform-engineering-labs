apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata:
  name: verify-ff-reg-signature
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
  validationConfigurations:
    verifyDigest: false
    mutateDigest: false
  validations:
    - message: "All container images (including init and ephemeral) must have a valid Cosign signature."
      expression: >-
        (images.containers + images.?initContainers.orValue([]) + images.?ephemeralContainers.orValue([]))
        .map(image, verifyImageSignatures(image, [attestors.localkey]))
        .all(count, count > 0)
