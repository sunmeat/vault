using System.Security.Cryptography;

namespace Sunmeat.Vault;

public static partial class Vault
{
    public static class Kdf
    {
        public static byte[] HkdfSha256(ReadOnlySpan<byte> keyMaterial, int length,
            ReadOnlySpan<byte> salt = default, ReadOnlySpan<byte> info = default)
        {
            if (keyMaterial.IsEmpty || length is < 1 or > 8160)
                throw new ArgumentException("Invalid HKDF key material or output length.");
            var result = new byte[length];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, keyMaterial, result, salt, info);
            return result;
        }
    }

    public static class Signatures
    {
        public static RSA GenerateRsa(int keySize = 3072)
        {
            if (keySize is not (2048 or 3072 or 4096))
                throw new ArgumentOutOfRangeException(nameof(keySize));
            return RSA.Create(keySize);
        }

        public static ECDsa GenerateEcdsa(bool p384 = false) =>
            ECDsa.Create(p384 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256);

        public static RSA ImportRsaPublicKey(ReadOnlySpan<byte> subjectPublicKeyInfo)
        {
            if (subjectPublicKeyInfo.Length is < 1 or > 8192)
                throw new ArgumentOutOfRangeException(nameof(subjectPublicKeyInfo));
            var key = RSA.Create();
            try
            {
                key.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out var consumed);
                if (consumed != subjectPublicKeyInfo.Length)
                    throw new CryptographicException("Unexpected data after the RSA public key.");
                ValidateRsa(key);
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }

        public static ECDsa ImportEcdsaPublicKey(ReadOnlySpan<byte> subjectPublicKeyInfo)
        {
            if (subjectPublicKeyInfo.Length is < 1 or > 8192)
                throw new ArgumentOutOfRangeException(nameof(subjectPublicKeyInfo));
            var key = ECDsa.Create();
            try
            {
                key.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out var consumed);
                if (consumed != subjectPublicKeyInfo.Length)
                    throw new CryptographicException("Unexpected data after the ECDSA public key.");
                _ = EcdsaHash(key);
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }

        public static byte[] Sign(ReadOnlySpan<byte> data, RSA key)
        {
            ValidateRsa(key);
            return key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }

        public static bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, RSA key)
        {
            ValidateRsa(key);
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        }

        public static byte[] Sign(ReadOnlySpan<byte> data, ECDsa key) =>
            key.SignData(data, EcdsaHash(key), DSASignatureFormat.Rfc3279DerSequence);

        public static bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ECDsa key) =>
            key.VerifyData(data, signature, EcdsaHash(key), DSASignatureFormat.Rfc3279DerSequence);

        public static byte[] ExportPublicKey(AsymmetricAlgorithm key)
        {
            ValidateSigningKey(key);
            return key.ExportSubjectPublicKeyInfo();
        }

        public static byte[] ExportEncryptedPrivateKey(AsymmetricAlgorithm key, ReadOnlySpan<char> password)
        {
            ValidateSigningKey(key);
            if (password.Length is < 1 or > 1024)
                throw new ArgumentOutOfRangeException(nameof(password));
            return key.ExportEncryptedPkcs8PrivateKey(password,
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, EncryptionIterations));
        }

        public static byte[] SignFile(string path, AsymmetricAlgorithm key)
        {
            ValidateSigningKey(key);
            using var file = File.OpenRead(path);
            return key is RSA rsa
                ? rsa.SignData(file, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
                : ((ECDsa)key).SignData(file, EcdsaHash((ECDsa)key), DSASignatureFormat.Rfc3279DerSequence);
        }

        public static bool VerifyFile(string path, byte[] signature, AsymmetricAlgorithm key)
        {
            ValidateSigningKey(key);
            using var file = File.OpenRead(path);
            return key is RSA rsa
                ? rsa.VerifyData(file, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
                : ((ECDsa)key).VerifyData(file, signature, EcdsaHash((ECDsa)key), DSASignatureFormat.Rfc3279DerSequence);
        }

        private static void ValidateSigningKey(AsymmetricAlgorithm key)
        {
            switch (key)
            {
                case RSA rsa:
                    ValidateRsa(rsa);
                    break;
                case ECDsa ec:
                    _ = EcdsaHash(ec);
                    break;
                default:
                    throw new ArgumentException("An RSA or ECDSA signing key is required.", nameof(key));
            }
        }

        private static void ValidateRsa(RSA key)
        {
            ArgumentNullException.ThrowIfNull(key);
            if (key.KeySize is not (2048 or 3072 or 4096))
                throw new CryptographicException("Supported RSA key sizes are 2048, 3072, and 4096 bits.");
        }

        private static HashAlgorithmName EcdsaHash(ECDsa key)
        {
            ArgumentNullException.ThrowIfNull(key);
            return key.ExportParameters(false).Curve.Oid.Value switch
            {
                "1.2.840.10045.3.1.7" => HashAlgorithmName.SHA256,
                "1.3.132.0.34" => HashAlgorithmName.SHA384,
                _ => throw new CryptographicException("Supported ECDSA curves are P-256 and P-384.")
            };
        }
    }
}
