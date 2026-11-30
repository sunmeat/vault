using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace Sunmeat.Vault;

public static partial class Vault
{
    public static class Hash
    {
        public static byte[] Sha256(ReadOnlySpan<byte> message) => SHA256.HashData(message);
        public static byte[] Sha384(ReadOnlySpan<byte> message) => SHA384.HashData(message);
        public static byte[] Sha512(ReadOnlySpan<byte> message) => SHA512.HashData(message);
        public static string Sha256(string message) => Convert.ToHexString(Sha256(Encoding.UTF8.GetBytes(message)));
        public static string Sha384(string message) => Convert.ToHexString(Sha384(Encoding.UTF8.GetBytes(message)));
        public static string Sha512(string message) => Convert.ToHexString(Sha512(Encoding.UTF8.GetBytes(message)));
        public static byte[] HmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message) => HMACSHA256.HashData(key, message);

        public static bool VerifyHmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> tag)
        {
            Span<byte> expected = stackalloc byte[32];
            HMACSHA256.HashData(key, message, expected);
            return CryptographicOperations.FixedTimeEquals(expected, tag);
        }
    }

    public static class Random
    {
        private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-_";

        public static byte[] Bytes(int length)
        {
            if (length is < 1 or > 1024 * 1024)
                throw new ArgumentOutOfRangeException(nameof(length));
            return RandomNumberGenerator.GetBytes(length);
        }

        public static string Token(int bytes = 32)
        {
            if (bytes is < 16 or > 1024)
                throw new ArgumentOutOfRangeException(nameof(bytes));
            return Convert.ToBase64String(Bytes(bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        public static string Password(int length = 24)
        {
            if (length is < 12 or > 1024)
                throw new ArgumentOutOfRangeException(nameof(length));
            return RandomNumberGenerator.GetString(Alphabet, length);
        }
    }

    private static readonly object ArgonGate = new();

    private static byte[] DeriveArgon2id(byte[] bytes, ReadOnlySpan<byte> salt)
    {
        lock (ArgonGate)
        {
            using var argon = new Argon2id(bytes)
            {
                Salt = salt.ToArray(),
                MemorySize = 65_536,
                Iterations = 3,
                DegreeOfParallelism = 1
            };
            return argon.GetBytes(32);
        }
    }

    public static class Password
    {
        private const string ArgonProfile = "argon2id-v19-m65536-t3-p1";
        private const string PbkdfProfile = "pbkdf2-sha256-i600000";

        public static string Hash(string password) => Create(password, ArgonProfile);
        public static string HashPbkdf2(string password) => Create(password, PbkdfProfile);

        public static bool Verify(string password, string hash) => Verify(password, hash, out _);

        public static bool Verify(string password, string hash, out bool needsRehash)
        {
            needsRehash = false;
            if (hash is null || hash.Length > 160)
                return false;
            var fields = hash.Split('$');
            if (fields.Length != 4 || fields[0] != "sv1" || fields[1] is not (ArgonProfile or PbkdfProfile))
                return false;
            Span<byte> salt = stackalloc byte[16];
            Span<byte> expected = stackalloc byte[32];
            if (!Convert.TryFromBase64String(fields[2], salt, out var saltLength) || saltLength != salt.Length ||
                !Convert.TryFromBase64String(fields[3], expected, out var resultLength) || resultLength != expected.Length)
                return false;

            var computed = Derive(password, salt, fields[1]);
            try
            {
                var verified = CryptographicOperations.FixedTimeEquals(expected, computed);
                needsRehash = verified && fields[1] == PbkdfProfile;
                return verified;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(computed);
            }
        }

        private static string Create(string password, string profile)
        {
            var salt = RandomNumberGenerator.GetBytes(16);
            var result = Derive(password, salt, profile);
            try
            {
                return $"sv1${profile}${Convert.ToBase64String(salt)}${Convert.ToBase64String(result)}";
            }
            finally
            {
                CryptographicOperations.ZeroMemory(result);
            }
        }

        private static byte[] Derive(string password, ReadOnlySpan<byte> salt, string profile)
        {
            var bytes = EncodePassword(password);
            try
            {
                if (profile == PbkdfProfile)
                    return Rfc2898DeriveBytes.Pbkdf2(bytes, salt, EncryptionIterations, HashAlgorithmName.SHA256, 32);
                return DeriveArgon2id(bytes, salt);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }
}
