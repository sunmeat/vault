using System.Security.Cryptography;
using System.Text.Json;

namespace Sunmeat.Vault;

public static partial class Vault
{
    public static Task<VaultStore> OpenAsync(string path, string masterPassword, CancellationToken cancellationToken = default) =>
        VaultStore.OpenAsync(path, masterPassword, cancellationToken);
}

public interface IVaultSecretProvider
{
    Task<T?> GetAsync<T>(string name, CancellationToken cancellationToken = default);
}

public sealed class VaultStore : IVaultSecretProvider, IAsyncDisposable
{
    private const int MaxStoreBytes = 8 * 1024 * 1024;
    private const int MaxEntries = 1024;
    private const int MaxValueBytes = 1024 * 1024;
    private const int WrappedKeyBytes = 32 + Vault.Overhead;
    private const int PrefixBytes = 4 + WrappedKeyBytes;
    private readonly FileStream _lease;
    private readonly SemaphoreSlim _gate = new(1);
    private readonly string _path;
    private readonly Dictionary<string, byte[]> _entries;
    private VaultKey? _key;
    private byte[] _wrappedKey;
    private bool _dirty;
    private bool _exists;

    private VaultStore(string path, FileStream lease, VaultKey key, byte[] wrappedKey,
        Dictionary<string, byte[]> entries, bool exists)
    {
        _path = path;
        _lease = lease;
        _key = key;
        _wrappedKey = wrappedKey;
        _entries = entries;
        _exists = exists;
        _dirty = !exists;
    }

    internal static async Task<VaultStore> OpenAsync(string path, string password, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var fullPath = Path.GetFullPath(path);
        var lease = FileOperations.OpenPrivate(fullPath + ".lock", FileMode.OpenOrCreate);
        VaultKey? key = null;
        Dictionary<string, byte[]>? entries = null;
        try
        {
            byte[] encrypted;
            try
            {
                encrypted = await FileOperations.ReadBoundedAsync(fullPath, PrefixBytes + MaxStoreBytes + Vault.Overhead,
                    token).ConfigureAwait(false);
            }
            catch (FileNotFoundException)
            {
                key = VaultKey.Generate();
                var wrapped = WrapKey(key, password);
                token.ThrowIfCancellationRequested();
                return new(fullPath, lease, key, wrapped, new(StringComparer.Ordinal), exists: false);
            }

            if (encrypted.Length <= PrefixBytes || !encrypted.AsSpan(0, 4).SequenceEqual("SVS1"u8))
                throw new CryptographicException("Invalid Vault storage format.");
            var wrappedKey = encrypted.AsSpan(4, WrappedKeyBytes).ToArray();
            var raw = Vault.DecryptWithPassword(wrappedKey, password, "Sunmeat.Vault.Store.Key.v1"u8);
            try
            {
                key = VaultKey.Import(raw);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(raw);
            }

            var plaintext = Vault.Decrypt(encrypted.AsSpan(PrefixBytes), key, "Sunmeat.Vault.Store.Entries.v1"u8);
            try
            {
                entries = JsonSerializer.Deserialize<Dictionary<string, byte[]>>(plaintext) ??
                    throw new InvalidDataException("Invalid Vault secret index.");
                if (entries.Count > MaxEntries || entries.Any(entry =>
                    !ValidName(entry.Key) || entry.Value is null || entry.Value.Length > MaxValueBytes))
                    throw new InvalidDataException("Vault secret limits were exceeded.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }

            token.ThrowIfCancellationRequested();
            return new(fullPath, lease, key, wrappedKey, entries, exists: true);
        }
        catch
        {
            key?.Dispose();
            if (entries is not null)
                foreach (var entry in entries.Values)
                    if (entry is not null)
                        CryptographicOperations.ZeroMemory(entry);
            await lease.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task SetAsync<T>(string name, T value, CancellationToken cancellationToken = default)
    {
        ValidateName(name);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        byte[]? encoded = null;
        try
        {
            _ = Key;
            if (_entries.Count >= MaxEntries && !_entries.ContainsKey(name))
                throw new InvalidOperationException("The Vault entry limit was reached.");
            encoded = JsonSerializer.SerializeToUtf8Bytes(value);
            if (encoded.Length > MaxValueBytes)
                throw new ArgumentException("The secret exceeds the supported size.", nameof(value));
            var total = _entries.Values.Sum(entry => (long)entry.Length);
            _entries.TryGetValue(name, out var previous);
            if (total - (previous?.Length ?? 0) + encoded.Length > MaxStoreBytes / 2)
                throw new InvalidOperationException("The Vault secret size limit was reached.");
            _entries[name] = encoded;
            encoded = null;
            if (previous is not null)
                CryptographicOperations.ZeroMemory(previous);
            _dirty = true;
        }
        finally
        {
            if (encoded is not null)
                CryptographicOperations.ZeroMemory(encoded);
            _gate.Release();
        }
    }

    public Task<T?> GetAsync<T>(string name, CancellationToken cancellationToken = default)
    {
        ValidateName(name);
        return ReadAsync(() => _entries.TryGetValue(name, out var value)
            ? JsonSerializer.Deserialize<T>(value)
            : throw new KeyNotFoundException("The requested secret was not found."), cancellationToken);
    }

    public Task<bool> ContainsAsync(string name, CancellationToken cancellationToken = default)
    {
        ValidateName(name);
        return ReadAsync(() => _entries.ContainsKey(name), cancellationToken);
    }

    public Task<string[]> ListKeysAsync(CancellationToken cancellationToken = default) =>
        ReadAsync(() => _entries.Keys.Order(StringComparer.Ordinal).ToArray(), cancellationToken);

    public Task<bool> RemoveAsync(string name, CancellationToken cancellationToken = default)
    {
        ValidateName(name);
        return ReadAsync(() =>
        {
            if (!_entries.Remove(name, out var previous))
                return false;
            CryptographicOperations.ZeroMemory(previous);
            _dirty = true;
            return true;
        }, cancellationToken);
    }

    public async Task SaveAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var key = Key;
            if (_dirty)
                await PersistAsync(key, _wrappedKey, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public Task ChangePasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default) =>
        UpdateProtectionAsync(currentPassword, newPassword, rotate: false, cancellationToken);

    public Task RotateDataKeyAsync(string masterPassword, CancellationToken cancellationToken = default) =>
        UpdateProtectionAsync(masterPassword, masterPassword, rotate: true, cancellationToken);

    private async Task UpdateProtectionAsync(string currentPassword, string newPassword, bool rotate, CancellationToken token)
    {
        await _gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            var key = Key;
            var recovered = Vault.DecryptWithPassword(_wrappedKey, currentPassword, "Sunmeat.Vault.Store.Key.v1"u8);
            CryptographicOperations.ZeroMemory(recovered);
            VaultKey? replacement = rotate ? VaultKey.Generate() : null;
            try
            {
                var active = replacement ?? key;
                var wrapped = WrapKey(active, newPassword);
                await PersistAsync(active, wrapped, token).ConfigureAwait(false);
                _wrappedKey = wrapped;
                if (replacement is not null)
                {
                    _key = replacement;
                    replacement = null;
                    key.Dispose();
                }
            }
            finally
            {
                replacement?.Dispose();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private static byte[] WrapKey(VaultKey key, string password)
    {
        var raw = key.Export();
        try
        {
            return Vault.EncryptWithPassword(raw, password, "Sunmeat.Vault.Store.Key.v1"u8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    private async Task PersistAsync(VaultKey key, byte[] wrapped, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var serialized = JsonSerializer.SerializeToUtf8Bytes(_entries);
        try
        {
            if (serialized.Length > MaxStoreBytes)
                throw new InvalidDataException("The saved Vault exceeds the supported size.");
            var body = Vault.Encrypt(serialized, key, "Sunmeat.Vault.Store.Entries.v1"u8);
            var content = new byte[PrefixBytes + body.Length];
            "SVS1"u8.CopyTo(content);
            wrapped.CopyTo(content, 4);
            body.CopyTo(content, PrefixBytes);
            await FileOperations.WriteAtomicAsync(_path, content, _exists, token).ConfigureAwait(false);
            _exists = true;
            _dirty = false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serialized);
        }
    }

    private VaultKey Key => _key ?? throw new ObjectDisposedException(nameof(VaultStore));

    private async Task<T> ReadAsync<T>(Func<T> read, CancellationToken token)
    {
        await _gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            _ = Key;
            return read();
        }
        finally
        {
            _gate.Release();
        }
    }

    private static bool ValidName(string? name) => !string.IsNullOrWhiteSpace(name) && name.Length <= 256;

    private static void ValidateName(string name)
    {
        if (!ValidName(name))
            throw new ArgumentException("A bounded, nonempty secret name is required.", nameof(name));
    }

    public override string ToString() => nameof(VaultStore);

    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_key is null)
                return;
            _key.Dispose();
            _key = null;
            foreach (var value in _entries.Values)
                CryptographicOperations.ZeroMemory(value);
            _entries.Clear();
            await _lease.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }
}
