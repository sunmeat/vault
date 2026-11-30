![Логотип Sunmeat.Vault](https://raw.githubusercontent.com/sunmeat/vault/main/docs/vault.png)

# Sunmeat.Vault

**Your secrets. Your rules.**

[![NuGet](https://img.shields.io/nuget/v/Sunmeat.Vault)](https://www.nuget.org/packages/Sunmeat.Vault)
[![CI](https://github.com/sunmeat/vault/actions/workflows/ci.yml/badge.svg)](https://github.com/sunmeat/vault/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/sunmeat/vault/blob/main/LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8%20%7C%209%20%7C%2010%20%7C%2011-512BD4)](https://dotnet.microsoft.com/)

[English](https://github.com/sunmeat/vault/blob/main/README.md)

## Встановлення

```sh
dotnet add package Sunmeat.Vault --version 1.0.0
```

## Швидкий старт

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

- `Vault.Encrypt` і `Vault.Decrypt` підтримують AES-256-GCM, ChaCha20-Poly1305 та додаткові автентифіковані дані.
- `EncryptWithPassword` і `DecryptWithPassword` типово застосовують PBKDF2-HMAC-SHA-256 та підтримують Argon2id і PBKDF2-HMAC-SHA-512.
- `Vault.Password.Hash` використовує Argon2id. `Verify` повідомляє, чи потрібно оновити хеш PBKDF2 після успішної перевірки.
- `Vault.Hash`, `Vault.Kdf` та `Vault.Signatures` надають SHA-2, HMAC-SHA-256, HKDF-SHA-256, RSA-PSS і ECDSA.
- `Vault.Hybrid` захищає дані тимчасовим ключем AES, загорнутим RSA-OAEP-SHA-256.
- `Vault.Files` шифрує файли до 32 МіБ і замінює цільовий файл після автентифікації.
- `Vault.OpenAsync` відкриває локальне сховище. Викликайте `SaveAsync`, щоб зберегти зміни. Підтримуються зміна пароля та окрема ротація ключа даних.

Втрата майстер-пароля або ключа може зробити зашифровані дані недоступними.

[Модель загроз і формат файлів](https://github.com/sunmeat/vault/blob/main/docs/uk/security.md)

## Екосистема Sunmeat

[Prism](https://github.com/sunmeat/prism) · [Pulse](https://github.com/sunmeat/pulse) · [Guard](https://github.com/sunmeat/guard) · [Diff](https://github.com/sunmeat/diff) · [Morph](https://github.com/sunmeat/morph) · [Forge](https://github.com/sunmeat/forge) · [Lens](https://github.com/sunmeat/lens) · [Nexus](https://github.com/sunmeat/nexus) · [Signal](https://github.com/sunmeat/signal)

## ❤️ Підтримайте проєкт

[![Підтримати розробку](https://img.shields.io/badge/Support_development-EA4AAA?style=for-the-badge)](https://sunmeat.dev/support)
[![Patreon](https://img.shields.io/badge/Patreon-000000?style=for-the-badge&logo=patreon)](https://www.patreon.com/sunmeat)
[![Monobank](https://img.shields.io/badge/Monobank-181717?style=for-the-badge)](https://send.monobank.ua/2YRyvEGWAn)
[![Star on GitHub](https://img.shields.io/badge/Star_on_GitHub-181717?style=for-the-badge&logo=github)](https://github.com/sunmeat/vault)

Copyright © 2026 Oleksandr Zahoruiko · [sunmeat.dev](https://sunmeat.dev/)
