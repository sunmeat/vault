using System.Security.Cryptography;

namespace Sunmeat.Vault;

public static partial class Vault
{
    public static class Files
    {
        public static Task EncryptAsync(string source, string destination, VaultKey key, bool overwrite = false,
            CancellationToken cancellationToken = default) =>
            TransformAsync(source, destination, key, decrypt: false, overwrite, cancellationToken);

        public static Task DecryptAsync(string source, string destination, VaultKey key, bool overwrite = false,
            CancellationToken cancellationToken = default) =>
            TransformAsync(source, destination, key, decrypt: true, overwrite, cancellationToken);

        private static async Task TransformAsync(string source, string destination, VaultKey key, bool decrypt,
            bool overwrite, CancellationToken cancellationToken)
        {
            var input = await FileOperations.ReadBoundedAsync(source, MaxPlaintextBytes + (decrypt ? Overhead : 0),
                cancellationToken).ConfigureAwait(false);
            byte[]? output = null;
            try
            {
                output = decrypt ? Decrypt(input, key, "Sunmeat.Vault.File.v1"u8)
                    : Encrypt(input, key, "Sunmeat.Vault.File.v1"u8);
                await FileOperations.WriteAtomicAsync(destination, output, overwrite, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(input);
                if (output is not null)
                    CryptographicOperations.ZeroMemory(output);
            }
        }
    }
}

internal static class FileOperations
{
    internal static async Task<byte[]> ReadBoundedAsync(string path, int limit, CancellationToken token)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 8192,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        var length = stream.Length;
        if (length > limit)
            throw new InvalidDataException("The file exceeds the supported size.");
        var bytes = new byte[(int)length];
        try
        {
            await stream.ReadExactlyAsync(bytes, token).ConfigureAwait(false);
            var extra = new byte[1];
            if (await stream.ReadAsync(extra, token).ConfigureAwait(false) != 0)
            {
                CryptographicOperations.ZeroMemory(extra);
                throw new IOException("The input file changed during the operation.");
            }
            return bytes;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw;
        }
    }

    internal static FileStream OpenPrivate(string path, FileMode mode)
    {
        var options = new FileStreamOptions
        {
            Mode = mode,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous
        };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, options);
    }

    internal static async Task WriteAtomicAsync(string path, byte[] data, bool overwrite, CancellationToken token)
    {
        var destination = Path.GetFullPath(path);
        var temporary = Path.Combine(Path.GetDirectoryName(destination)!, $".vault-{Guid.NewGuid():N}.tmp");
        var created = false;
        try
        {
            await using (var stream = OpenPrivate(temporary, FileMode.CreateNew))
            {
                created = true;
                await stream.WriteAsync(data, token).ConfigureAwait(false);
                await stream.FlushAsync(token).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            token.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite);
            created = false;
        }
        finally
        {
            if (created)
                File.Delete(temporary);
        }
    }
}
