package signature

default allow = false

allow {
  input.predicateType == "https://slsa.dev/provenance/v1"
  input.predicate.runDetails.builder.id == "https://example.local/builders/wsl2-local"
}
