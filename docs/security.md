# Threat model and wire formats

Vault protects the confidentiality and integrity of stored ciphertext against
someone who can read or modify the encrypted files. Password-derived data is
subject to offline guessing. Use a high-entropy master password. The data
cannot be recovered if the key or password and all usable backups are lost.

The store encrypts names and values together. The filesystem still exposes
file names, byte counts, timestamps, and existence. Vault has no external
rollback counter. A previously valid file or backup can be replayed. Rotation
and password changes protect the newly written file. Old copies retain their
original protection.

Use a directory writable only by the application identity. The store uses a
sidecar lock and atomic same-directory replacement on ordinary local
filesystems. The lock coordinates cooperating processes. Guarantees for
shared/network filesystems and durability across sudden power loss are outside
the verified scope. Unix temporary outputs use owner-only permissions. Windows
permissions are inherited from the parent directory.

An unlocked store holds decoded secrets in process memory until disposal.
Managed strings and serializer copies may survive beyond disposal. Vault clears
its own selected byte buffers on a best-effort basis. A compromised process,
administrator, debugger, crash dump, backup, or plaintext output lies outside
this protection boundary. Apply application-level throttling before calling
password operations from a service.

## Envelope SVL1

| Field | Bytes | Meaning |
| --- | --- | --- |
| Magic | 4 | ASCII SVL1 |
| Algorithm | 1 | 1 for AES-256-GCM or 2 for ChaCha20-Poly1305 |
| Key mode | 1 | 0 for supplied key, 1 for PBKDF2-SHA-256, 2 for Argon2id, 3 for PBKDF2-SHA-512 |
| Salt | 0 or 16 | Random salt for modes 1–3 |
| Nonce | 12 | Independently generated random bytes |
| Ciphertext | variable | At most 32 MiB |
| Tag | 16 | AEAD authentication tag |

The associated data passed to the cipher is the full header through the nonce,
followed by the caller's associated data. The caller must supply the same data
to decrypt. Mode 1 derives 32 bytes from the UTF-8 password with
PBKDF2-HMAC-SHA-256 and 600,000 iterations. Mode 2 uses Argon2id with 64 MiB,
three iterations and one lane. Mode 3 uses PBKDF2-HMAC-SHA-512 and 210,000
iterations. Text encryption encodes the envelope
as standard Base64. File operations use the domain `Sunmeat.Vault.File.v1` as
associated data. The API buffers each file and limits it to 32 MiB. Manage key
usage and rotate long-lived high-volume encryption keys well before 2^32
messages under a single key.

## Hybrid encryption SVH1

The prefix `SVH1` is followed by an RSA-OAEP-SHA-256 wrapping of a random
32-byte data key, with the length equal to the RSA modulus length in bytes.
An AES-256-GCM key-mode envelope follows. Its associated data is the entire
hybrid prefix and wrapped key followed by the caller's associated data.
Anyone with the recipient's public key can encrypt. Use a digital signature
when sender authentication is required.

## Local store SVS1

ASCII `SVS1` is followed by an 82-byte password envelope wrapping a fresh
32-byte data key and a key-mode envelope holding the encrypted JSON dictionary.
Associated-data labels are `Sunmeat.Vault.Store.Key.v1` and
`Sunmeat.Vault.Store.Entries.v1` respectively. The JSON maps names to Base64
representations of the serialized values. Opening decrypts the whole store.
There are limits of 1,024 entries, 256 characters per name, 1 MiB per serialized
value, 4 MiB of total serialized values, and 8 MiB for the JSON dictionary.

`SaveAsync` persists pending changes. Changing the password authenticates the
current password and retains the data key, while data key rotation generates a
new key. Both operations persist pending edits and publish a complete new file.

## Password hashes and signing

Hashes use a Vault-owned `sv1` record, a fixed profile name, a 16-byte salt and a
32-byte verifier. Argon2id uses 64 MiB, three iterations and one lane. The
migration profile uses PBKDF2-HMAC-SHA-256 with 600,000 iterations. Verification
accepts only these exact profiles and compares verifier bytes in constant time.
After successful verification of the migration profile, compute and store a new
Argon2id hash.

RSA-PSS uses SHA-256 and supports RSA 2048, 3072 and 4096. The default is 3072.
ECDSA uses DER signatures and supports P-256/SHA-256 and P-384/SHA-384. Public
keys use SubjectPublicKeyInfo and private export is opt-in encrypted PKCS#8.
ChaCha20-Poly1305 availability follows the underlying .NET crypto provider.

This implementation uses .NET cryptographic primitives and the Konscious
Argon2id provider. No independent security audit has been performed.
