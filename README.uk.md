![Логотип Sunmeat.Vault](https://raw.githubusercontent.com/sunmeat/vault/main/docs/vault.png)

# Sunmeat.Vault

**Your secrets. Your rules.**

Бібліотека .NET для криптографії та захищеного зберігання секретів.

[![NuGet](https://img.shields.io/nuget/v/Sunmeat.Vault?label=NuGet)](https://www.nuget.org/packages/Sunmeat.Vault)
[![CI](https://github.com/sunmeat/vault/actions/workflows/ci.yml/badge.svg)](https://github.com/sunmeat/vault/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/sunmeat/vault/blob/main/LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8%20%7C%209%20%7C%2010%20%7C%2011-512BD4?logo=dotnet)](https://dotnet.microsoft.com/)
[![Підтримати розробку](https://img.shields.io/badge/Support_development-EA4AAA?logo=githubsponsors&logoColor=white)](https://sunmeat.dev/support)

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

Незалежні бібліотеки .NET зі спільною філософією: простий API, модульність і відкритий код.

| Бібліотека | Призначення | NuGet / Статус |
| --- | --- | --- |
| [Sunmeat.Prism](https://github.com/sunmeat/prism) | Серіалізація та перетворення форматів | [NuGet](https://www.nuget.org/packages/Sunmeat.Prism) |
| [Sunmeat.Pulse](https://github.com/sunmeat/pulse) | Структуроване логування | [NuGet](https://www.nuget.org/packages/Sunmeat.Pulse) |
| [Sunmeat.Nexus](https://github.com/sunmeat/nexus) | HTTP-запити та взаємодія з API | [NuGet](https://www.nuget.org/packages/Sunmeat.Nexus) |
| [Sunmeat.Lens](https://github.com/sunmeat/lens) | Аналіз коду та візуалізація архітектури | [NuGet](https://www.nuget.org/packages/Sunmeat.Lens) · [Roslyn](https://www.nuget.org/packages/Sunmeat.Lens.Roslyn) · [Raster](https://www.nuget.org/packages/Sunmeat.Lens.Raster) |
| [Sunmeat.Guard](https://github.com/sunmeat/guard) | Валідація та перевірка аргументів | [NuGet](https://www.nuget.org/packages/Sunmeat.Guard) |
| [Sunmeat.Diff](https://github.com/sunmeat/diff) | Порівняння даних і патчі | [NuGet](https://www.nuget.org/packages/Sunmeat.Diff) |
| [Sunmeat.Morph](https://github.com/sunmeat/morph) | Зіставлення та перетворення об’єктів | [NuGet](https://www.nuget.org/packages/Sunmeat.Morph) |
| [Sunmeat.Forge](https://github.com/sunmeat/forge) | Синтетичні та тестові дані | [NuGet](https://www.nuget.org/packages/Sunmeat.Forge) |
| [Sunmeat.Signal](https://github.com/sunmeat/signal) | Багатоканальні сповіщення | [NuGet](https://www.nuget.org/packages/Sunmeat.Signal) · [Extensions.DependencyInjection](https://www.nuget.org/packages/Sunmeat.Signal.Extensions.DependencyInjection) |
| [Sunmeat.Vault](https://github.com/sunmeat/vault) **(цей проєкт)** | Криптографія та зберігання секретів | [NuGet](https://www.nuget.org/packages/Sunmeat.Vault) |
| [Sunmeat.Portal](https://github.com/sunmeat/portal) | Файлові системи, сховища та резервні копії | [NuGet](https://www.nuget.org/packages/Sunmeat.Portal/) |
| [Sunmeat.Scribe](https://github.com/sunmeat/scribe) | Створення та обробка документів | [NuGet 1.0.0](https://www.nuget.org/packages/Sunmeat.Scribe/1.0.0) |
| [Sunmeat.Flux](https://github.com/sunmeat/flux) | Внутрішньопроцесний Mediator, CQRS та Event Bus | [NuGet 1.0.0](https://www.nuget.org/packages/Sunmeat.Flux/) |
| [Sunmeat.Synapse](https://github.com/sunmeat/synapse) | Єдиний API для хмарних і локальних ШІ-моделей, маршрутизація та контроль витрат | [NuGet 1.0.0](https://www.nuget.org/packages/Sunmeat.Synapse/) |

[Усі опубліковані пакети](https://www.nuget.org/profiles/sunmeat) · [Сайт екосистеми](https://sunmeat.dev/dotnet)


---

## ❤️ Підтримайте проєкт

[![Підтримати розробку](https://img.shields.io/badge/Support_development-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://sunmeat.dev/support)
[![Patreon](https://img.shields.io/badge/Patreon-000000?style=for-the-badge&logo=patreon&logoColor=white)](https://www.patreon.com/sunmeat)
[![Monobank](https://img.shields.io/badge/Monobank-181717?style=for-the-badge&logoColor=white)](https://send.monobank.ua/2YRyvEGWAn)
[![Зірка на GitHub](https://img.shields.io/badge/Star_on_GitHub-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/sunmeat/vault)
[![Сайт розробника](https://img.shields.io/badge/sunmeat.dev-512BD4?style=for-the-badge&logo=dotnet&logoColor=white)](https://sunmeat.dev/)

---

**Створено з допитливістю. Відкрито для спільноти.**

Copyright © 2026 Oleksandr Zahoruiko · [sunmeat.dev](https://sunmeat.dev/)
