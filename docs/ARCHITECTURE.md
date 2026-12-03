# Architecture

Sunmeat.Vault addresses cryptography and secure secret storage. Source project boundaries: Sunmeat.Vault. Verification: Vault.Tests. This is a project-level overview, not an audited dependency graph.

Keep public contracts stable and optional integrations separate from core behavior. Review key handling, tampered ciphertext, invalid input, secret leakage and error handling when changing boundaries. See [README](../README.md) and [security](./security.md).
