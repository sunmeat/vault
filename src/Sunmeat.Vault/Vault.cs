using System.Security.Cryptography;
using System.Text;

namespace Sunmeat.Vault;

public enum VaultAlgorithm : byte
{
    Aes256Gcm = 1,
    ChaCha20Poly1305 = 2
}

public enum VaultPasswordKdf : byte
{
    Pbkdf2Sha256 = 1,
    Argon2id = 2,
    Pbkdf2Sha512 = 3
}

public sealed class VaultKey : IDisposable
{
    private readonly object _gate = new();
    private byte[]? _bytes;

    private VaultKey(byte[] bytes) => _bytes = bytes;

    public static VaultKey Generate() => new(RandomNumberGenerator.GetBytes(32));

    public static VaultKey Import(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 32)
            throw new ArgumentException("A 256-bit key is required.", nameof(bytes));
        return new(bytes.ToArray());
    }

    public byte[] Export()
    {
        lock (_gate)
            return (byte[])(_bytes ?? throw new ObjectDisposedException(nameof(VaultKey))).Clone();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_bytes is not null)
                CryptographicOperations.ZeroMemory(_bytes);
            _bytes = null;
        }
    }
}

public static partial class Vault
{
    public const int MaxPlaintextBytes = 32 * 1024 * 1024;
    private const int MaxAssociatedDataBytes = 64 * 1024;
    internal const int EncryptionIterations = 600_000;
    internal const int Overhead = 50;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static class Keys
    {
        public static VaultKey Generate() => VaultKey.Generate();
        public static VaultKey Import(ReadOnlySpan<byte> key) => VaultKey.Import(key);
    }

    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, VaultKey key,
        ReadOnlySpan<byte> associatedData = default, VaultAlgorithm algorithm = VaultAlgorithm.Aes256Gcm)
    {
        var material = key.Export();
        try
        {
            return EncryptCore(plaintext, material, default, associatedData, algorithm, mode: 0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    public static byte[] Decrypt(ReadOnlySpan<byte> envelope, VaultKey key, ReadOnlySpan<byte> associatedData = default)
    {
        var material = key.Export();
        try
        {
            return DecryptCore(envelope, material, associatedData, password: false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    public static string Encrypt(string plaintext, VaultKey key, string associatedData = "",
        VaultAlgorithm algorithm = VaultAlgorithm.Aes256Gcm)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        if (Utf8.GetByteCount(plaintext) > MaxPlaintextBytes)
            throw new ArgumentOutOfRangeException(nameof(plaintext));
        var bytes = Utf8.GetBytes(plaintext);
        try
        {
            return Convert.ToBase64String(Encrypt(bytes, key, EncodeAssociatedData(associatedData), algorithm));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string Decrypt(string envelope, VaultKey key, string associatedData = "")
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (envelope.Length > ((MaxPlaintextBytes + Overhead + 2) / 3) * 4)
            throw new ArgumentOutOfRangeException(nameof(envelope));
        var bytes = Decrypt(Convert.FromBase64String(envelope), key, EncodeAssociatedData(associatedData));
        try
        {
            return Utf8.GetString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string EncryptWithPassword(string plaintext, string password, string associatedData = "",
        VaultAlgorithm algorithm = VaultAlgorithm.Aes256Gcm, VaultPasswordKdf kdf = VaultPasswordKdf.Pbkdf2Sha256)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        if (Utf8.GetByteCount(plaintext) > MaxPlaintextBytes)
            throw new ArgumentOutOfRangeException(nameof(plaintext));
        var bytes = Utf8.GetBytes(plaintext);
        try
        {
            return Convert.ToBase64String(EncryptWithPassword(bytes, password, EncodeAssociatedData(associatedData), algorithm, kdf));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string DecryptWithPassword(string envelope, string password, string associatedData = "")
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (envelope.Length > ((MaxPlaintextBytes + Overhead + 2) / 3) * 4)
            throw new ArgumentOutOfRangeException(nameof(envelope));
        var bytes = DecryptWithPassword(Convert.FromBase64String(envelope), password, EncodeAssociatedData(associatedData));
        try
        {
            return Utf8.GetString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static byte[] EncryptWithPassword(ReadOnlySpan<byte> plaintext, string password,
        ReadOnlySpan<byte> associatedData = default, VaultAlgorithm algorithm = VaultAlgorithm.Aes256Gcm,
        VaultPasswordKdf kdf = VaultPasswordKdf.Pbkdf2Sha256)
    {
        ValidateSizes(plaintext.Length, associatedData.Length);
        var salt = RandomNumberGenerator.GetBytes(16);
        var material = DerivePasswordKey(password, salt, kdf);
        try
        {
            return EncryptCore(plaintext, material, salt, associatedData, algorithm, (byte)kdf);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    public static byte[] DecryptWithPassword(ReadOnlySpan<byte> envelope, string password,
        ReadOnlySpan<byte> associatedData = default)
    {
        ValidateEnvelope(envelope, associatedData.Length, password: true);
        var material = DerivePasswordKey(password, envelope.Slice(6, 16), (VaultPasswordKdf)envelope[5]);
        try
        {
            return DecryptCore(envelope, material, associatedData, password: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(material);
        }
    }

    internal static byte[] EncodePassword(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        if (password.Length > 1024)
            throw new ArgumentOutOfRangeException(nameof(password));
        return Utf8.GetBytes(password);
    }

    private static byte[] DerivePasswordKey(string password, ReadOnlySpan<byte> salt, VaultPasswordKdf kdf)
    {
        var bytes = EncodePassword(password);
        try
        {
            return kdf switch
            {
                VaultPasswordKdf.Pbkdf2Sha256 => Rfc2898DeriveBytes.Pbkdf2(bytes, salt, EncryptionIterations, HashAlgorithmName.SHA256, 32),
                VaultPasswordKdf.Pbkdf2Sha512 => Rfc2898DeriveBytes.Pbkdf2(bytes, salt, 210_000, HashAlgorithmName.SHA512, 32),
                VaultPasswordKdf.Argon2id => DeriveArgon2id(bytes, salt),
                _ => throw new ArgumentOutOfRangeException(nameof(kdf))
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static byte[] EncodeAssociatedData(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (Utf8.GetByteCount(value) > MaxAssociatedDataBytes)
            throw new ArgumentOutOfRangeException(nameof(value));
        return Utf8.GetBytes(value);
    }

    private static void ValidateSizes(int count, int associatedDataLength)
    {
        if (count > MaxPlaintextBytes || associatedDataLength > MaxAssociatedDataBytes)
            throw new ArgumentOutOfRangeException(nameof(count), "Encryption size limits were exceeded.");
    }

    private static void ValidateEnvelope(ReadOnlySpan<byte> envelope, int aadLength, bool password)
    {
        var header = 6 + (password ? 16 : 0) + NonceSize;
        if (envelope.Length < header + TagSize || envelope.Length > MaxPlaintextBytes + header + TagSize ||
            aadLength > MaxAssociatedDataBytes || !envelope[..4].SequenceEqual("SVL1"u8) ||
            envelope[4] is not (1 or 2) || (password ? envelope[5] is not (1 or 2 or 3) : envelope[5] != 0))
            throw new CryptographicException("Invalid Vault envelope.");
    }

    private static byte[] EncryptCore(ReadOnlySpan<byte> plaintext, byte[] key, ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> externalData, VaultAlgorithm algorithm, byte mode)
    {
        ValidateSizes(plaintext.Length, externalData.Length);
        if (algorithm is not (VaultAlgorithm.Aes256Gcm or VaultAlgorithm.ChaCha20Poly1305))
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        var headerSize = 6 + salt.Length + NonceSize;
        var result = new byte[headerSize + plaintext.Length + TagSize];
        "SVL1"u8.CopyTo(result);
        result[4] = (byte)algorithm;
        result[5] = mode;
        salt.CopyTo(result.AsSpan(6));
        var nonce = result.AsSpan(headerSize - NonceSize, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        var aad = BuildAad(result.AsSpan(0, headerSize), externalData);
        if (algorithm == VaultAlgorithm.Aes256Gcm)
        {
            using var cipher = new AesGcm(key, TagSize);
            cipher.Encrypt(nonce, plaintext, result.AsSpan(headerSize, plaintext.Length), result.AsSpan(^TagSize), aad);
        }
        else
        {
            using var cipher = new ChaCha20Poly1305(key);
            cipher.Encrypt(nonce, plaintext, result.AsSpan(headerSize, plaintext.Length), result.AsSpan(^TagSize), aad);
        }
        return result;
    }

    private static byte[] DecryptCore(ReadOnlySpan<byte> envelope, byte[] key, ReadOnlySpan<byte> externalData, bool password)
    {
        ValidateEnvelope(envelope, externalData.Length, password);
        var headerSize = 6 + (password ? 16 : 0) + NonceSize;
        var nonce = envelope.Slice(headerSize - NonceSize, NonceSize);
        var ciphertext = envelope[headerSize..^TagSize];
        var output = new byte[ciphertext.Length];
        var aad = BuildAad(envelope[..headerSize], externalData);
        try
        {
            if (envelope[4] == (byte)VaultAlgorithm.Aes256Gcm)
            {
                using var cipher = new AesGcm(key, TagSize);
                cipher.Decrypt(nonce, ciphertext, envelope[^TagSize..], output, aad);
            }
            else
            {
                using var cipher = new ChaCha20Poly1305(key);
                cipher.Decrypt(nonce, ciphertext, envelope[^TagSize..], output, aad);
            }
            return output;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(output);
            throw;
        }
    }

    private static byte[] BuildAad(ReadOnlySpan<byte> header, ReadOnlySpan<byte> externalData)
    {
        var result = new byte[header.Length + externalData.Length];
        header.CopyTo(result);
        externalData.CopyTo(result.AsSpan(header.Length));
        return result;
    }
}
