import pathlib
import sys
import xml.etree.ElementTree as ET
import zipfile

path = pathlib.Path(sys.argv[1]) / 'Sunmeat.Vault.1.0.0.nupkg'
frameworks = range(8, 12)
with zipfile.ZipFile(path) as package:
    expected = {'README.md', 'README.uk.md', 'vault.png'}
    expected.update(f'lib/net{version}.0/Sunmeat.Vault.dll' for version in frameworks)
    assert expected <= set(package.namelist()), expected - set(package.namelist())
    metadata = ET.fromstring(package.read('Sunmeat.Vault.nuspec')).find('{*}metadata')
    for key, value in {'id': 'Sunmeat.Vault', 'version': '1.0.0', 'readme': 'README.md',
                       'license': 'MIT', 'icon': 'vault.png', 'authors': 'Олександр Загоруйко'}.items():
        assert metadata.findtext('{*}' + key) == value, key
    dependency_ids = {item.get('id') for item in metadata.findall('.//{*}dependency')}
    assert dependency_ids == {'Konscious.Security.Cryptography.Argon2'}
    assert package.testzip() is None
print(f'{path}: verified')
with zipfile.ZipFile(path.with_suffix('.snupkg')) as package:
    assert all(f'lib/net{version}.0/Sunmeat.Vault.pdb' in package.namelist() for version in frameworks)
    assert package.testzip() is None
print(f'{path.with_suffix(".snupkg")}: verified')
