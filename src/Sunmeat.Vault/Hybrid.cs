using System.Security.Cryptography;

namespace Sunmeat.Vault;

public static partial class Vault
{
    public static class Hybrid
    {
        public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, RSA recipient,
            ReadOnlySpan<byte> associatedData = default)
        {
            var headerSize = GetHeaderSize(recipient);
            ValidateHybridSizes(plaintext.Length, associatedData.Length, headerSize);
            using var key = Keys.Generate();
            var material = key.Export();
            byte[] wrapped;
            try
            {
                wrapped = recipient.Encrypt(material, RSAEncryptionPadding.OaepSHA256);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(material);
            }

            var header = new byte[headerSize];
            "SVH1"u8.CopyTo(header);
            wrapped.CopyTo(header, 4);
            var envelope = Vault.Encrypt(plaintext, key, BuildAad(header, associatedData));
            var result = new byte[headerSize + envelope.Length];
            header.CopyTo(result, 0);
            envelope.CopyTo(result, headerSize);
            return result;
        }

        public static byte[] Decrypt(ReadOnlySpan<byte> encrypted, RSA recipient,
            ReadOnlySpan<byte> associatedData = default)
        {
            var headerSize = GetHeaderSize(recipient);
            if (encrypted.Length < headerSize + 34 || encrypted.Length > headerSize + MaxPlaintextBytes + 34 ||
                associatedData.Length > MaxAssociatedDataBytes - headerSize || !encrypted[..4].SequenceEqual("SVH1"u8) ||
                encrypted[headerSize + 4] != (byte)VaultAlgorithm.Aes256Gcm)
                throw new CryptographicException("Invalid Vault hybrid envelope.");
            ValidateEnvelope(encrypted[headerSize..], headerSize + associatedData.Length, password: false);
            VaultKey key;
            try
            {
                var material = recipient.Decrypt(encrypted[4..headerSize], RSAEncryptionPadding.OaepSHA256);
                try
                {
                    if (material.Length != 32)
                        throw new CryptographicException("Invalid Vault hybrid envelope.");
                    key = VaultKey.Import(material);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(material);
                }
            }
            catch (CryptographicException)
            {
                throw new CryptographicException("Vault hybrid envelope authentication failed.");
            }

            using (key)
                return Vault.Decrypt(encrypted[headerSize..], key, BuildAad(encrypted[..headerSize], associatedData));
        }

        private static int GetHeaderSize(RSA key)
        {
            ArgumentNullException.ThrowIfNull(key);
            if (key.KeySize is not (2048 or 3072 or 4096))
                throw new CryptographicException("Supported RSA key sizes are 2048, 3072, and 4096 bits.");
            return 4 + key.KeySize / 8;
        }

        private static void ValidateHybridSizes(int plaintext, int associatedData, int headerSize) =>
            ValidateSizes(plaintext, checked(associatedData + headerSize));
    }
}
