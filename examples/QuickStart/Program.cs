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
