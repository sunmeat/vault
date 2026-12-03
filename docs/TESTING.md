# Testing

Test projects: Vault.Tests. Run `dotnet test -c Release` from the solution root. Review [CI](../.github/workflows/ci.yml) for the actual matrix. Regression priorities: key handling, tampered ciphertext, invalid input, secret leakage and error handling. Use deterministic fixtures, isolated temporary resources and sanitized data. Record environment, commands and failures; keep performance tests separate in `Vault.Benchmarks`.
