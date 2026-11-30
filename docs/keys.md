# Keys, signatures and validation

## Ed25519

Before WebCrypto, the library checks keys and signatures with deterministic BigInt code, so that all clients accept the same data.

### Key registration

Key registration (`KeyMap.add`, from the trust root and from the ops) does only cheap checks:

- base64url, 32 bytes,
- a canonical y (y < p),
- not a small-order point,
- keyId = hash of the key.

`KeyMap` reads at most `MAX_BATCH` items and at most `MAX_BATCH` keys of each op, in a fixed order. Thus 1 op cannot cost much CPU time.

### Full key check

The full check (a point on the curve in the prime-order subgroup, `[L]A = identity`, about 1 ms) runs lazily, 1 time for each public key. It runs:

- before WebCrypto uses a key for a signature (at most 1 time for each author key that has an op file or a checkpoint file),
- when the domain asks `isValidKeyBinding`. A domain must ask it only after `authorize` accepted the item.

At most `MAX_BATCH` keys of each op count, in the order of the items. A domain must not register more keys in 1 op (see [domain.md](domain.md)).

`validKeyBindings` is a `KeyBindings` object with `isValid(keyId, publicKey)`. `NO_KEY_BINDINGS` is always false.

### Signatures

- A signature must have 64 bytes, a canonical R that is not small-order, and S < L.
- The signature status of an op or a checkpoint is:
  - `unknown-key` if no binding exists,
  - `bad` if the key fails the full check, if the signature fails the form check, or if WebCrypto rejects the key or the signature,
  - `ok` in all other cases.
- Other errors (for example of the environment) go to the caller.

Residual risk: R is checked only for form. A key owner can make a signature with a mixed-order R that cofactored and cofactorless verifiers treat differently. The current browser and Node implementations are cofactorless.

## Master key file

`MasterKeyFile` (`format: "oplog-master-key"`) is 1 file for each user, for all apps. It holds a 32-byte master secret, encrypted with AES-256-GCM under the passphrase key.

- The KDF must be PBKDF2 with SHA-256, 100 000 to 10 000 000 iterations, and a salt of 16 to 256 bytes. The default is 600 000 iterations.
- `createMasterKeyFile` throws `RangeError` for an iteration count out of range or an invalid display name.
- The additional data of AES-GCM is the JCS of all other fields. Thus a change of the name, the time, the KDF parameters or the IV makes the file fail to unlock.
- The master secret never changes.

### Functions

- `unlockMaster(file, passphrase)`:
  - It checks the structure first (`isMasterKeyFile`: format, version, display name, KDF, an IV of 12 bytes, `wrappedMaster` of 48 bytes). It throws `unsupported key file` before the slow key derivation.
  - A wrong passphrase or a changed file gives `WrongPassphraseError`. Other errors, for example of the environment, go to the caller.
  - The master secret goes directly into a non-extractable HKDF key: it is not in JS memory.
- `deriveAppKey(master, appId)`: the Ed25519 key of 1 app.
  - Seed = HKDF-SHA256(master, salt `oplog-core master v1`, info `oplog-core key v1` + 0x00 + appId), in a PKCS#8 wrapper.
  - The private key is non-extractable. WebCrypto cannot give the public key of a non-extractable key. Thus the seed is imported 1 time as extractable to read the public key from its JWK. The seed and the PKCS#8 bytes are then filled with zeros.
  - The JWK text (it contains the seed) stays in memory until the garbage collector removes it, because JS cannot clear a string.
- `deriveCacheKek(master, appId)`: an AES-256-GCM key of 1 app (info `oplog-core cache v1` + 0x00 + appId) that can only wrap and unwrap keys. Use it with `wrapAesKey` and `unwrapAesKey` for the local cache.
- `changeMasterPassphrase(file, old, new)`: a new file with the same master secret, a new salt and a new IV.
  - The keys of all apps stay the same.
  - **The old file still unlocks with the old passphrase. The user must delete all copies of it.**
  - It throws the same `RangeError` for an iteration count out of range.

Each app has a different key, so a signature of 1 app is not a valid signature in another app. The op format does not change.

**Limit:** each app that unlocks the master key can derive the keys of all apps. If an attacker controls 1 app at run time (for example with a malicious dependency), the attacker gets the keys of the user in all apps. Derive the app key and the cache key at once after `unlockMaster`. Then do not keep the `MasterKey` object.

### `appId`

An `appId` has 1 to 64 characters of a-z, 0-9 and `-`. The `-` is not permitted at the start or the end (`isValidAppId`).

**An app must never change its `appId`.** A new `appId` gives new keys to all users. Known-answer tests (`test/unit/master-key.test.ts`) protect the derivation constants and the file format.

## Display name

The master key file and the enrollment request contain a display name.

- A display name must have 1 to 200 characters and no control or bidirectional format characters.
- It must have at least 1 character that is not white space or invisible.
- Fixed lists define these characters, also some invisible characters outside the BMP (tags, variation selectors supplement, musical and shorthand format controls). Thus the result does not depend on the Unicode version (`isValidDisplayName`).
- `createEnrollment` throws for an invalid name, and `verifyEnrollment` refuses it.

## Enrollment

An access request is a file `enroll/<name>-<keyIdShort>.json`. It contains the public key, the name, an ISO time and a self-signature.

**The self-signature proves only that the requester has the key, not the name. An admin must compare the fingerprint out of band.**

`listEnrollments` does not read a file larger than 64 KiB (`MAX_ENROLLMENT_BYTES`). Such a file is an invalid entry.
