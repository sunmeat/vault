![Sunmeat.Vault logo](https://raw.githubusercontent.com/sunmeat/vault/main/docs/vault.png)

# Sunmeat.Vault

**Your secrets. Your rules.**

[![NuGet](https://img.shields.io/nuget/v/Sunmeat.Vault)](https://www.nuget.org/packages/Sunmeat.Vault)
[![CI](https://github.com/sunmeat/vault/actions/workflows/ci.yml/badge.svg)](https://github.com/sunmeat/vault/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/sunmeat/vault/blob/main/LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8%20%7C%209%20%7C%2010%20%7C%2011-512BD4)](https://dotnet.microsoft.com/)

[Українська](https://github.com/sunmeat/vault/blob/main/README.uk.md)

## Installation

```sh
dotnet add package Sunmeat.Vault --version 1.0.0
```

## Quick start

```csharp
using Sunmeat.Vault;

using var key = Vault.Keys.Generate();
var encrypted = Vault.Encrypt("Hello, world!", key);
Console.WriteLine(Vault.Decrypt(encrypted, key));

var folder = Directory.CreateTempSubdirectory();
try
{
    var path = Path.Combine(folder.FullName, "secrets.vault");
    var masterPassword = Vault.Random.Password(32);
    await using var store = await Vault.OpenAsync(path, masterPassword);
    await store.SetAsync("Example", 42);
    await store.SaveAsync();
    Console.WriteLine(await store.GetAsync<int>("Example"));
}
finally
{
    folder.Delete(recursive: true);
}
```

## API

- `Vault.Encrypt` and `Vault.Decrypt` support AES-256-GCM, ChaCha20-Poly1305, and associated authenticated data.
- `EncryptWithPassword` and `DecryptWithPassword` default to PBKDF2-HMAC-SHA-256, with opt-in Argon2id and PBKDF2-HMAC-SHA-512.
- `Vault.Password.Hash` uses Argon2id. `Verify` indicates whether a verified PBKDF2 hash needs migration.
- `Vault.Hash`, `Vault.Kdf`, and `Vault.Signatures` provide SHA-2, HMAC-SHA-256, HKDF-SHA-256, RSA-PSS, and ECDSA.
- `Vault.Hybrid` protects payloads with an ephemeral AES key wrapped using RSA-OAEP-SHA-256.
- `Vault.Files` encrypts files up to 32 MiB and replaces the destination after authentication.
- `Vault.OpenAsync` opens a local store. Call `SaveAsync` to persist changes. Password changes and data-key rotation have separate operations.

Losing the master password or key can make encrypted data inaccessible.

[Threat model and file formats](https://github.com/sunmeat/vault/blob/main/docs/security.md)

## Sunmeat ecosystem

[Prism](https://github.com/sunmeat/prism) · [Pulse](https://github.com/sunmeat/pulse) · [Guard](https://github.com/sunmeat/guard) · [Diff](https://github.com/sunmeat/diff) · [Morph](https://github.com/sunmeat/morph) · [Forge](https://github.com/sunmeat/forge) · [Lens](https://github.com/sunmeat/lens) · [Nexus](https://github.com/sunmeat/nexus) · [Signal](https://github.com/sunmeat/signal)

## ❤️ Support the project

[![Support development](https://img.shields.io/badge/Support_development-EA4AAA?style=for-the-badge)](https://sunmeat.dev/support)
[![Patreon](https://img.shields.io/badge/Patreon-000000?style=for-the-badge&logo=patreon)](https://www.patreon.com/sunmeat)
[![Monobank](https://img.shields.io/badge/Monobank-181717?style=for-the-badge)](https://send.monobank.ua/2YRyvEGWAn)
[![Star on GitHub](https://img.shields.io/badge/Star_on_GitHub-181717?style=for-the-badge&logo=github)](https://github.com/sunmeat/vault)

Copyright © 2026 Oleksandr Zahoruiko · [sunmeat.dev](https://sunmeat.dev/)
