using System.Security.Cryptography;
using Konscious.Security.Cryptography;
using Sunmeat.Vault;
using Xunit;

namespace Sunmeat.Vault.Tests;

public sealed class VaultTests
{
    [Theory]
    [InlineData(VaultAlgorithm.Aes256Gcm, "53564c310100000102030405060708090a0b0967ae6eb6c5b47af82de38b4a96caffa6b139fde6bb77b8cb4fbbe0")]
    [InlineData(VaultAlgorithm.ChaCha20Poly1305, "53564c310200000102030405060708090a0bc79e70755a37d321c2ef4bf3bc5a730dcaa2105e7e0fbc87b48566b2")]
    public void InteroperatesWithIndependentEnvelopeFixture(VaultAlgorithm algorithm, string hex)
    {
        if (algorithm == VaultAlgorithm.ChaCha20Poly1305 && !ChaCha20Poly1305.IsSupported)
            return;

        using var key = Vault.Keys.Import(Enumerable.Range(0, 32).Select(value => (byte)value).ToArray());
        var envelope = Convert.FromHexString(hex);
        Assert.Equal("Nexus vault\0"u8.ToArray(), Vault.Decrypt(envelope, key, "test-context"u8));

        var generated = Vault.Encrypt("sample"u8, key, "context"u8, algorithm);
        var second = Vault.Encrypt("sample"u8, key, "context"u8, algorithm);
        Assert.NotEqual(generated[6..18], second[6..18]);
        Assert.Equal("sample"u8.ToArray(), Vault.Decrypt(generated, key, "context"u8));
        Assert.ThrowsAny<CryptographicException>(() => Vault.Decrypt(generated, key, "wrong context"u8));
    }

    [Fact]
    public void RejectsEverySingleByteMutationAndTruncation()
    {
        using var key = Vault.Keys.Generate();
        var valid = Vault.Encrypt("sample"u8, key);
        for (var index = 0; index < valid.Length; index++)
        {
            var modified = (byte[])valid.Clone();
            modified[index] ^= 1;
            Assert.ThrowsAny<CryptographicException>(() => Vault.Decrypt(modified, key));
            Assert.ThrowsAny<CryptographicException>(() => Vault.Decrypt(valid.AsSpan(0, index), key));
        }
    }

    [Fact]
    public void PasswordEnvelopeRejectsWrongPassword()
    {
        var protectedBytes = Vault.EncryptWithPassword("secret"u8, "example only");
        Assert.Equal("secret"u8.ToArray(), Vault.DecryptWithPassword(protectedBytes, "example only"));
        Assert.ThrowsAny<CryptographicException>(() => Vault.DecryptWithPassword(protectedBytes, "wrong"));
        using var key = Vault.Keys.Generate();
        Assert.ThrowsAny<CryptographicException>(() => Vault.Decrypt(protectedBytes, key));
    }

    [Theory]
    [InlineData(VaultPasswordKdf.Argon2id)]
    [InlineData(VaultPasswordKdf.Pbkdf2Sha512)]
    public void PasswordEnvelopeStoresTheSelectedKdfProfile(VaultPasswordKdf kdf)
    {
        var envelope = Vault.EncryptWithPassword("some notes", "example only", "context", kdf: kdf);
        Assert.Equal((byte)kdf, Convert.FromBase64String(envelope)[5]);
        Assert.Equal("some notes", Vault.DecryptWithPassword(envelope, "example only", "context"));
        Assert.ThrowsAny<CryptographicException>(() => Vault.DecryptWithPassword(envelope, "example only", "wrong"));
    }

    [Fact]
    public void PasswordHashProfilesVerifyAndFlagMigration()
    {
        var legacy = Vault.Password.HashPbkdf2("password");
        Assert.True(Vault.Password.Verify("password", legacy, out var migrate));
        Assert.True(migrate);
        var current = Vault.Password.Hash("password");
        Assert.True(Vault.Password.Verify("password", current, out migrate));
        Assert.False(migrate);
        Assert.False(Vault.Password.Verify("wrong", current));
        Assert.False(Vault.Password.Verify("password", current.Replace("t3", "t9999999", StringComparison.Ordinal)));
    }

    [Fact]
    public void Argon2idProviderMatchesRfc9106Section5()
    {
        using var argon = new Argon2id(Enumerable.Repeat((byte)1, 32).ToArray())
        {
            Salt = Enumerable.Repeat((byte)2, 16).ToArray(),
            KnownSecret = Enumerable.Repeat((byte)3, 8).ToArray(),
            AssociatedData = Enumerable.Repeat((byte)4, 12).ToArray(),
            DegreeOfParallelism = 4,
            MemorySize = 32,
            Iterations = 3
        };
        Assert.Equal("0D640DF58D78766C08C037A34A8B53C9D01EF0452D75B65EB52520E96B01E659",
            Convert.ToHexString(argon.GetBytes(32)));
    }

    [Fact]
    public void HkdfAndHmacMatchPublishedVectors()
    {
        var output = Vault.Kdf.HkdfSha256(Enumerable.Repeat((byte)0x0b, 22).ToArray(), 42,
            Convert.FromHexString("000102030405060708090a0b0c"), Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9"));
        Assert.Equal("3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865",
            Convert.ToHexString(output));
        var key = Enumerable.Repeat((byte)0x0b, 20).ToArray();
        var tag = Vault.Hash.HmacSha256(key, "Hi There"u8);
        Assert.Equal("B0344C61D8DB38535CA8AFCEAF0BF12B881DC200C9833DA726E9376C2E32CFF7", Convert.ToHexString(tag));
        Assert.True(Vault.Hash.VerifyHmacSha256(key, "Hi There"u8, tag));
        Assert.False(Vault.Hash.VerifyHmacSha256(key, "Changed"u8, tag));
    }

    [Fact]
    public void RsaAndEcSignaturesVerifyWithImportedPublicKeys()
    {
        using var rsa = Vault.Signatures.GenerateRsa(2048);
        using var rsaPublic = Vault.Signatures.ImportRsaPublicKey(Vault.Signatures.ExportPublicKey(rsa));
        var signature = Vault.Signatures.Sign("sample"u8, rsa);
        Assert.True(Vault.Signatures.Verify("sample"u8, signature, rsaPublic));
        Assert.False(Vault.Signatures.Verify("different"u8, signature, rsaPublic));

        using var ec = Vault.Signatures.GenerateEcdsa();
        using var ecPublic = Vault.Signatures.ImportEcdsaPublicKey(Vault.Signatures.ExportPublicKey(ec));
        var ecSignature = Vault.Signatures.Sign("sample"u8, ec);
        Assert.True(Vault.Signatures.Verify("sample"u8, ecSignature, ecPublic));
        Assert.False(Vault.Signatures.Verify("different"u8, ecSignature, ecPublic));
    }

    [Fact]
    public void HybridEnvelopeAuthenticatesItsWrappedKeyAndContext()
    {
        using var recipient = Vault.Signatures.GenerateRsa(2048);
        using var publicKey = Vault.Signatures.ImportRsaPublicKey(Vault.Signatures.ExportPublicKey(recipient));
        var cipher = Vault.Hybrid.Encrypt("sample"u8, publicKey, "context"u8);
        Assert.Equal("sample"u8.ToArray(), Vault.Hybrid.Decrypt(cipher, recipient, "context"u8));
        Assert.ThrowsAny<CryptographicException>(() => Vault.Hybrid.Decrypt(cipher, recipient, "other"u8));
        cipher[20] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => Vault.Hybrid.Decrypt(cipher, recipient, "context"u8));
    }

    [Fact]
    public void KeyCannotBeExportedAfterDisposal()
    {
        using var key = Vault.Keys.Generate();
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(key.Export);
        Assert.Equal(43, Vault.Random.Token().Length);
        Assert.Equal(24, Vault.Random.Password().Length);
    }

    [Fact]
    public async Task StorePersistsSecretsAndSeparatesPasswordChangesFromKeyRotation()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(directory.FullName, "test.vault");
            await using (var store = await Vault.OpenAsync(path, "original password"))
            {
                await store.SetAsync("secret name", "private text");
                await store.SetAsync("number", 42);
                await Assert.ThrowsAnyAsync<IOException>(() => Vault.OpenAsync(path, "original password"));
                await store.SaveAsync();
                var file = await File.ReadAllBytesAsync(path);
                Assert.DoesNotContain("secret name", System.Text.Encoding.UTF8.GetString(file));
                Assert.DoesNotContain("private text", System.Text.Encoding.UTF8.GetString(file));
                await store.ChangePasswordAsync("original password", "new password");
                await store.RotateDataKeyAsync("new password");
            }

            await Assert.ThrowsAnyAsync<CryptographicException>(() => Vault.OpenAsync(path, "original password"));
            await using (var store = await Vault.OpenAsync(path, "new password"))
            {
                Assert.Equal("private text", await store.GetAsync<string>("secret name"));
                Assert.Equal(42, await store.GetAsync<int>("number"));
                Assert.True(await store.RemoveAsync("secret name"));
                await store.SaveAsync();
            }

            var damaged = await File.ReadAllBytesAsync(path);
            damaged[^1] ^= 1;
            await File.WriteAllBytesAsync(path, damaged);
            await Assert.ThrowsAnyAsync<CryptographicException>(() => Vault.OpenAsync(path, "new password"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task FileRoundTripAndDetachedSignaturesUseTheOriginalBytes()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = Vault.Keys.Generate();
            using var signingKey = Vault.Signatures.GenerateEcdsa(p384: true);
            var original = Path.Combine(directory.FullName, "original");
            var encrypted = Path.Combine(directory.FullName, "encrypted");
            var destination = Path.Combine(directory.FullName, "destination");
            await File.WriteAllBytesAsync(original, [0, 1, 255, 7]);
            var signature = Vault.Signatures.SignFile(original, signingKey);
            await Vault.Files.EncryptAsync(original, encrypted, key);
            await Vault.Files.DecryptAsync(encrypted, destination, key);
            Assert.True(Vault.Signatures.VerifyFile(destination, signature, signingKey));
            Assert.Equal(await File.ReadAllBytesAsync(original), await File.ReadAllBytesAsync(destination));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task FailedFileAuthenticationLeavesDestinationUntouched()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = Vault.Keys.Generate();
            var original = Path.Combine(directory.FullName, "original");
            var encrypted = Path.Combine(directory.FullName, "encrypted");
            var destination = Path.Combine(directory.FullName, "destination");
            await File.WriteAllTextAsync(original, "new content");
            await File.WriteAllTextAsync(destination, "previous content");
            await Vault.Files.EncryptAsync(original, encrypted, key);
            var bytes = await File.ReadAllBytesAsync(encrypted);
            bytes[^1] ^= 1;
            await File.WriteAllBytesAsync(encrypted, bytes);

            await Assert.ThrowsAnyAsync<CryptographicException>(() =>
                Vault.Files.DecryptAsync(encrypted, destination, key, overwrite: true));
            Assert.Equal("previous content", await File.ReadAllTextAsync(destination));
            Assert.Empty(directory.GetFiles(".vault-*.tmp"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
