using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using Sunmeat.Vault;

BenchmarkSwitcher.FromAssembly(typeof(EnvelopeBenchmarks).Assembly).Run(args);

[MemoryDiagnoser]
public class EnvelopeBenchmarks
{
    private readonly byte[] _data = new byte[4096];
    private VaultKey _key = null!;
    private byte[] _encrypted = null!;

    [GlobalSetup]
    public void Setup()
    {
        _key = Vault.Keys.Generate();
        _encrypted = Vault.Encrypt(_data, _key);
    }

    [Benchmark]
    public byte[] EncryptAesGcm() => Vault.Encrypt(_data, _key);

    [Benchmark]
    public byte[] DecryptAesGcm() => Vault.Decrypt(_encrypted, _key);

    [GlobalCleanup]
    public void Cleanup() => _key.Dispose();
}
