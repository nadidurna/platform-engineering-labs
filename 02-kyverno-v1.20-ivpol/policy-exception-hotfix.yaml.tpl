apiVersion: policies.kyverno.io/v1
kind: PolicyException
metadata:
  name: allow-emergency-image
  namespace: ff-lab
spec:
  expiresAt: "<EXPIRES_RFC3339>"
  reportResult: pass
  policyRefs:
    - name: verify-ff-reg-signature
      kind: ImageValidatingPolicy
    - name: verify-ff-reg-slsa
      kind: ImageValidatingPolicy
  matchConditions:
    - name: only-emergency-digest
      expression: >-
        object.kind == 'Pod' &&
        object.metadata.namespace == 'ff-lab' &&
        object.spec.containers.all(c, c.image == '<IMAGE_DIGEST>') &&
        object.spec.?initContainers.orValue([]).all(c, c.image == '<IMAGE_DIGEST>') &&
        object.spec.?ephemeralContainers.orValue([]).all(c, c.image == '<IMAGE_DIGEST>')
