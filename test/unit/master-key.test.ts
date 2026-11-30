// SPDX-License-Identifier: MIT
// Copyright 2026, Lukáš Czerner <lukas@czerner.cz>
import {
  changeMasterPassphrase, createMasterKeyFile, deriveAppKey, deriveCacheKek, generateAesKey, importPublicKey, isMasterKeyFile, isValidAppId,
  keyIdFromPublicKey, type MasterKeyFile, PBKDF2_MIN_ITERATIONS, signBytes, unlockMaster,
  unwrapAesKey, verifyBytes, wrapAesKey, WrongPassphraseError,
} from '../../src/crypto';
import { b64u, fromB64u, utf8 } from '../../src/encoding';
import { KEY_ID_RE } from '../../src/paths';

const PASS = 'správné heslo 12';
const NOW = new Date('2026-01-01T00:00:00Z');
const newFile = () => createMasterKeyFile(PASS, 'Test User', NOW, PBKDF2_MIN_ITERATIONS);

/**
 * A literal master key file, made with Node crypto (pbkdf2Sync, AES-256-GCM with the JCS of the
 * other fields as AAD), not with this library. Master secret: the bytes 0 to 31. Passphrase: KAT_PASS
 * in NFC form. If this file cannot be unlocked any more, all existing files of all users are lost.
 */
const KAT_FILE: MasterKeyFile = {
  format: 'oplog-master-key', v: 1, displayName: 'Test User', createdAt: '2026-01-01T00:00:00.000Z',
  kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: 100000, salt: 'AgICAgICAgICAgICAgICAg' },
  wrap: { name: 'AES-GCM', iv: 'AQEBAQEBAQEBAQEB' },
  wrappedMaster: 'eDJJ4rb8ux44C-pWEAKmzBSccazH6KecXhoIB5No-2Cm9Kbc7jFvVYs4ZaJWPljx',
};
const KAT_PASS = 'cafe\u0301 heslo 12'; // not NFC: unlockMaster must normalise it

describe('master key file', () => {
  it('known answer: the derivation constants did not change', async () => {
    // Computed with Node crypto (hkdfSync, createPrivateKey, AES-256-GCM), not with this library.
    // If this test fails, all users of all apps get new keys. Do not change the expected values.
    const m = await unlockMaster(KAT_FILE, KAT_PASS);
    expect((await deriveAppKey(m, 'system-vzdelavani')).publicKey).toBe('unptvZRYD63TvJF-MdNhDevgLJ5fgYyZ6Zt1OXGBRHQ');
    expect((await deriveAppKey(m, 'mytasker')).publicKey).toBe('JsYUTzsDeZti0W5ZRNt7gQYWMCwJlw5No7GD9kIiP6c');
    const expected: Record<string, string> = {
      'system-vzdelavani': 'zevYmRhTXvREFZITH4vGzdTGgJhBw9hcoj0ahXegoxX64ztOllbbNOa0Z_lPUYjA',
      mytasker: 'ikiyBBURVh8MLBMgQ45TU180-sc2gXgHpXKAxJrGnvUWTW4Q_c2l3l3SB_afuJmo',
    };
    for (const [app, ct] of Object.entries(expected)) {
      const kek = await deriveCacheKek(m, app);
      const aes = await crypto.subtle.importKey('raw', new Uint8Array(32).fill(0xaa), 'AES-GCM', true, ['encrypt']);
      const wrapped = await crypto.subtle.wrapKey('raw', aes, kek, { name: 'AES-GCM', iv: new Uint8Array(12).fill(7) });
      expect(b64u(new Uint8Array(wrapped))).toBe(ct);
    }
  });

  it('creates a file that survives JSON and unlocks with the passphrase', async () => {
    const file = await newFile();
    expect(file.format).toBe('oplog-master-key');
    expect(file.kdf.iterations).toBe(PBKDF2_MIN_ITERATIONS);
    expect(fromB64u(file.wrappedMaster)).toHaveLength(48);
    const parsed: unknown = JSON.parse(JSON.stringify(file));
    expect(isMasterKeyFile(parsed)).toBe(true);
    const m = await unlockMaster(parsed as MasterKeyFile, PASS);
    expect(m.displayName).toBe('Test User');
    expect(m.key.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('raw', m.key)).rejects.toThrow();
  });

  it('2 files have different master secrets', async () => {
    const [a, b] = await Promise.all([newFile(), newFile()]);
    const ka = await deriveAppKey(await unlockMaster(a, PASS), 'app');
    const kb = await deriveAppKey(await unlockMaster(b, PASS), 'app');
    expect(ka.keyId).not.toBe(kb.keyId);
  });

  it('derives a stable, non-extractable signing key for each app, different between apps', async () => {
    const file = await newFile();
    const m1 = await unlockMaster(file, PASS);
    const m2 = await unlockMaster(file, PASS);
    const a1 = await deriveAppKey(m1, 'app-a');
    const a2 = await deriveAppKey(m2, 'app-a');
    const b = await deriveAppKey(m1, 'app-b');
    expect(a1.keyId).toBe(a2.keyId);
    expect(a1.publicKey).toBe(a2.publicKey);
    expect(a1.keyId).not.toBe(b.keyId);
    expect(a1.keyId).toMatch(KEY_ID_RE);
    expect(await keyIdFromPublicKey(a1.publicKey)).toBe(a1.keyId);
    expect(a1.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('pkcs8', a1.privateKey)).rejects.toThrow();
    const data = utf8('op');
    const sig = await signBytes(a1.privateKey, data);
    expect(await verifyBytes(await importPublicKey(a1.publicKey), sig, data)).toBe(true);
    expect(await verifyBytes(await importPublicKey(b.publicKey), sig, data)).toBe(false);
  });

  it('derives a cache key for each app: 1 app cannot unwrap the cache key of another app', async () => {
    const m = await unlockMaster(await newFile(), PASS);
    const ka = await deriveCacheKek(m, 'app-a');
    const kb = await deriveCacheKek(m, 'app-b');
    expect(ka.extractable).toBe(false);
    expect(ka.usages.sort()).toEqual(['unwrapKey', 'wrapKey']);
    const w = await wrapAesKey(await generateAesKey(), ka);
    await expect(unwrapAesKey(w, ka)).resolves.toBeDefined();
    await expect(unwrapAesKey(w, kb)).rejects.toThrow();
    await expect(unwrapAesKey(w, await deriveCacheKek(m, 'app-a'))).resolves.toBeDefined();
  });

  it('a wrong passphrase gives WrongPassphraseError', async () => {
    const file = await newFile();
    await expect(unlockMaster(file, PASS + 'x')).rejects.toBeInstanceOf(WrongPassphraseError);
  });

  it('a damaged ciphertext gives WrongPassphraseError', async () => {
    const file = await newFile();
    const ct = fromB64u(file.wrappedMaster);
    ct[0] ^= 1;
    await expect(unlockMaster({ ...file, wrappedMaster: b64u(ct) }, PASS)).rejects.toBeInstanceOf(WrongPassphraseError);
  });

  it('the passphrase is NFC-normalised', async () => {
    const file = await createMasterKeyFile('café passphrase', 'Test User', NOW, PBKDF2_MIN_ITERATIONS);
    await expect(unlockMaster(file, 'café passphrase')).resolves.toBeDefined();
  });

  it('AES-GCM authenticates the other fields: a changed name, time or IV gives WrongPassphraseError', async () => {
    const iv = fromB64u(KAT_FILE.wrap.iv);
    iv[0] ^= 1;
    for (const f of [
      { ...KAT_FILE, displayName: 'Other User' },
      { ...KAT_FILE, createdAt: '2026-01-02T00:00:00.000Z' },
      { ...KAT_FILE, wrap: { name: 'AES-GCM' as const, iv: b64u(iv) } },
    ])
      await expect(unlockMaster(f, KAT_PASS)).rejects.toBeInstanceOf(WrongPassphraseError);
  });

  it('an error that is not a failed decryption is not shown as a wrong passphrase', async () => {
    const spy = vi.spyOn(crypto.subtle, 'unwrapKey').mockRejectedValue(new TypeError('no HKDF here'));
    try {
      await expect(unlockMaster(KAT_FILE, KAT_PASS)).rejects.toThrow('no HKDF here');
    } finally {
      spy.mockRestore();
    }
  });

  it('changeMasterPassphrase keeps the keys of all apps and needs the old passphrase', async () => {
    const file = await changeMasterPassphrase(KAT_FILE, KAT_PASS, 'nové heslo 1234', PBKDF2_MIN_ITERATIONS);
    expect(isMasterKeyFile(file)).toBe(true);
    expect(file.displayName).toBe(KAT_FILE.displayName);
    expect(file.createdAt).toBe(KAT_FILE.createdAt);
    expect(file.kdf.salt).not.toBe(KAT_FILE.kdf.salt);
    expect(file.wrap.iv).not.toBe(KAT_FILE.wrap.iv);
    const before = await deriveAppKey(await unlockMaster(KAT_FILE, KAT_PASS), 'app');
    const after = await deriveAppKey(await unlockMaster(file, 'nové heslo 1234'), 'app');
    expect(after.keyId).toBe(before.keyId);
    await expect(unlockMaster(file, KAT_PASS)).rejects.toBeInstanceOf(WrongPassphraseError);
    await expect(changeMasterPassphrase(KAT_FILE, 'wrong passphrase', 'x'.repeat(12))).rejects.toBeInstanceOf(WrongPassphraseError);
    const spy = vi.spyOn(crypto.subtle, 'deriveKey');
    try {
      // The iteration count is checked before the slow key derivation, also with a wrong old passphrase.
      await expect(changeMasterPassphrase(KAT_FILE, 'wrong passphrase', 'x'.repeat(12), 1)).rejects.toBeInstanceOf(RangeError);
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
    await expect(changeMasterPassphrase({ ...KAT_FILE, v: 2 } as unknown as MasterKeyFile, KAT_PASS, 'x'.repeat(12))).rejects.toThrow('unsupported key file');
  });

  it('refuses a file with a wrong structure before the slow key derivation', async () => {
    const good = await newFile();
    const bad: unknown[] = [
      null, 'x', {}, { ...good, format: 'mytasker-key' }, { ...good, v: 2 }, { ...good, displayName: '' }, { ...good, createdAt: 1 },
      { ...good, kdf: { ...good.kdf, iterations: 1 } }, { ...good, kdf: { ...good.kdf, iterations: 1e12 } }, { ...good, wrap: null },
      { ...good, wrap: { name: 'AES-CBC', iv: good.wrap.iv } }, { ...good, wrap: { name: 'AES-GCM', iv: b64u(new Uint8Array(16)) } },
      { ...good, wrappedMaster: b64u(new Uint8Array(47)) }, { ...good, wrappedMaster: 'not base64url!' },
      { ...good, kdf: { ...good.kdf, extra: 1 } }, { ...good, wrap: { ...good.wrap, extra: 1 } },
    ];
    const spy = vi.spyOn(crypto.subtle, 'deriveKey');
    try {
      for (const b of bad) {
        expect(isMasterKeyFile(b)).toBe(false);
        await expect(unlockMaster(b as MasterKeyFile, PASS)).rejects.toThrow('unsupported key file');
      }
      expect(spy).not.toHaveBeenCalled();
      await unlockMaster(good, PASS); // positive control: the spy sees the key derivation
      expect(spy).toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it('createMasterKeyFile refuses an iteration count out of range and an invalid display name', async () => {
    await expect(createMasterKeyFile(PASS, 'Test User', NOW, PBKDF2_MIN_ITERATIONS - 1)).rejects.toBeInstanceOf(RangeError);
    await expect(createMasterKeyFile(PASS, 'Test User', NOW, 1.5)).rejects.toBeInstanceOf(RangeError);
    await expect(createMasterKeyFile(PASS, ' ', NOW, PBKDF2_MIN_ITERATIONS)).rejects.toBeInstanceOf(RangeError);
  });

  it('validates the appId', async () => {
    for (const ok of ['a', 'mytasker', 'system-vzdelavani', 'app-2', 'x'.repeat(64)]) expect(isValidAppId(ok)).toBe(true);
    for (const bad of ['', '-a', 'a-', 'App', 'a_b', 'a b', 'a\0b', 'x'.repeat(65), 'č', 1, null]) expect(isValidAppId(bad)).toBe(false);
    const m = await unlockMaster(await newFile(), PASS);
    await expect(deriveAppKey(m, 'a\0b')).rejects.toBeInstanceOf(RangeError);
    await expect(deriveCacheKek(m, '')).rejects.toBeInstanceOf(RangeError);
  });
});
