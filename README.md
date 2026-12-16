![Sunmeat.Vault logo](https://raw.githubusercontent.com/sunmeat/vault/main/docs/vault.png)

# Sunmeat.Vault

**Your secrets. Your rules.**

A .NET library for cryptography and secure secret storage.

[![NuGet](https://img.shields.io/nuget/v/Sunmeat.Vault?label=NuGet)](https://www.nuget.org/packages/Sunmeat.Vault)
[![CI](https://github.com/sunmeat/vault/actions/workflows/ci.yml/badge.svg)](https://github.com/sunmeat/vault/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/sunmeat/vault/blob/main/LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8%20%7C%209%20%7C%2010%20%7C%2011-512BD4?logo=dotnet)](https://dotnet.microsoft.com/)
[![Support development](https://img.shields.io/badge/Support_development-EA4AAA?logo=githubsponsors&logoColor=white)](https://sunmeat.dev/support)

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

Independent .NET libraries with a shared philosophy: simple APIs, modularity and open source.

| Library | Purpose | NuGet / Status |
| --- | --- | --- |
| [Sunmeat.Prism](https://github.com/sunmeat/prism) | Serialization and format conversion | [NuGet](https://www.nuget.org/packages/Sunmeat.Prism) |
| [Sunmeat.Pulse](https://github.com/sunmeat/pulse) | Structured logging | [NuGet](https://www.nuget.org/packages/Sunmeat.Pulse) |
| [Sunmeat.Nexus](https://github.com/sunmeat/nexus) | HTTP requests and API communication | [NuGet](https://www.nuget.org/packages/Sunmeat.Nexus) |
| [Sunmeat.Lens](https://github.com/sunmeat/lens) | Code analysis and architecture visualization | [NuGet](https://www.nuget.org/packages/Sunmeat.Lens) · [Roslyn](https://www.nuget.org/packages/Sunmeat.Lens.Roslyn) · [Raster](https://www.nuget.org/packages/Sunmeat.Lens.Raster) |
| [Sunmeat.Guard](https://github.com/sunmeat/guard) | Validation and argument checks | [NuGet](https://www.nuget.org/packages/Sunmeat.Guard) |
| [Sunmeat.Diff](https://github.com/sunmeat/diff) | Data comparison and patches | [NuGet](https://www.nuget.org/packages/Sunmeat.Diff) |
| [Sunmeat.Morph](https://github.com/sunmeat/morph) | Object mapping and transformation | [NuGet](https://www.nuget.org/packages/Sunmeat.Morph) |
| [Sunmeat.Forge](https://github.com/sunmeat/forge) | Synthetic data and test fixtures | [NuGet](https://www.nuget.org/packages/Sunmeat.Forge) |
| [Sunmeat.Signal](https://github.com/sunmeat/signal) | Multichannel notifications | [NuGet](https://www.nuget.org/packages/Sunmeat.Signal) · [Extensions.DependencyInjection](https://www.nuget.org/packages/Sunmeat.Signal.Extensions.DependencyInjection) |
| [Sunmeat.Vault](https://github.com/sunmeat/vault) **(this project)** | Cryptography and secret storage | [NuGet](https://www.nuget.org/packages/Sunmeat.Vault) |
| [Sunmeat.Portal](https://github.com/sunmeat/portal) | File systems, storage and backups | [NuGet](https://www.nuget.org/packages/Sunmeat.Portal/) |
| [Sunmeat.Scribe](https://github.com/sunmeat/scribe) | Document generation and processing | [NuGet 1.0.0](https://www.nuget.org/packages/Sunmeat.Scribe/1.0.0) |
| [Sunmeat.Flux](https://github.com/sunmeat/flux) | In-process Mediator, CQRS and Event Bus | [NuGet 1.0.0](https://www.nuget.org/packages/Sunmeat.Flux/) |
| [Sunmeat.Synapse](https://github.com/sunmeat/synapse) | Unified API for cloud and local AI models, routing and cost control | [NuGet 1.0.0](https://www.nuget.org/packages/Sunmeat.Synapse/) |

[All published packages](https://www.nuget.org/profiles/sunmeat) · [Ecosystem website](https://sunmeat.dev/dotnet)


---

## ❤️ Support the project

[![Support development](https://img.shields.io/badge/Support_development-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://sunmeat.dev/support)
[![Patreon](https://img.shields.io/badge/Patreon-000000?style=for-the-badge&logo=patreon&logoColor=white)](https://www.patreon.com/sunmeat)
[![Monobank](https://img.shields.io/badge/Monobank-181717?style=for-the-badge&logoColor=white)](https://send.monobank.ua/2YRyvEGWAn)
[![Star on GitHub](https://img.shields.io/badge/Star_on_GitHub-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sunmeat/vault)
[![Developer website](https://img.shields.io/badge/sunmeat.dev-512BD4?style=for-the-badge&logo=dotnet&logoColor=white)](https://sunmeat.dev/)

---

**Built with curiosity. Shared with the community.**

Copyright © 2026 Oleksandr Zahoruiko · [sunmeat.dev](https://sunmeat.dev/)
