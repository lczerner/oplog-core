# oplog-core

A TypeScript library for apps that keep their data in a shared folder, with no server.

The shared folder can be a synced OneDrive folder, for example. Each change is a signed JSON file (an **op**). Nobody changes an op file after a client writes it. Each client reads all op files, checks them and applies them in the same order. A client can work offline. After a sync, all clients that have the same files compute the same state.

Apps that use oplog-core: `mytasker` (tasks) and other apps of the owner.

## How it works

```text
 Client A                    shared folder                     Client B
 ────────                    ─────────────                     ────────
 write(op) ──sign──▶  data/ops/<keyA>/0000000001.json
                      data/ops/<keyA>/0000000002.json  ──scan──▶ verify ──▶ replay ──▶ state
                      data/ops/<keyB>/0000000001.json ◀──sign── write(op)
                      app/trust-root.json   (the root admins)
```

1. **Write.** A client signs an op with its Ed25519 key. It writes the op as a new file in its own folder. It never changes or deletes a file.
2. **Verify.** Each client checks the signature and the hash chain of each author. A forged or changed file becomes an **issue**, and the replay ignores it. If a file is missing, the later ops of that author wait (`chain-gap`).
3. **Replay.** Each client sorts all valid ops by a hybrid logical clock (HLC) and applies them 1 by 1. The app decides what each op does and who can do it.

The app gives these rules as a **Domain** object: the op types, their effects and the permission check (`authorize`). The library has no app logic.

## Main ideas

| Term | Meaning |
|---|---|
| Op | 1 signed change, in 1 file. Ops are immutable. |
| Scope | A group of data with its own folder, for example `roles` or `data`. |
| Trust root | `app/trust-root.json`: the root admins and their keys. All trust starts here. |
| Domain | The app part: op types, effects, permissions and derived fields. |
| Replay | Apply all ops in 1 fixed order to get the state. |
| Issue | A file or an op that failed a check. The UI can show it. |
| Superseded | A valid op or Batch item that the app refused during the replay, for example because an earlier op won a race. It has no effect. |
| Revert | An op that undoes an earlier op. |
| Checkpoint | A signed pack of many ops in 1 file, so that a new client reads faster. |

## Security properties

- A client accepts an op only if a known key signed it and the app permits it.
- A person with write access to the folder cannot forge or change an op of another person without detection.
- Each app gets its own key from 1 master key file of the user. The passphrase protects the master key file.
- All clients that have the same files compute the same state.

### Limits

- A person who deletes or changes an existing op file can stop the chain of that author. The other clients show an issue until somebody restores the file.
- If the trust root changes, the engine uses the new trust root at once. It only shows an issue. The app must show this change clearly.
- If an attacker controls 1 app at run time, the attacker gets the keys of the user in all apps.

Read all limits in [docs/engine.md](docs/engine.md) and [docs/keys.md](docs/keys.md) before you use the library in a new app.

## Use from an app

The library is not in a package registry. The app depends on a local checkout or a git commit:

```json
"dependencies": { "oplog-core": "file:../oplog-core" }
```

Each app pins the oplog-core commit in its `.oplog-core-ref` file.

Import from `oplog-core` in browser code. Import from `oplog-core/node-fs` only in Node code.

### Example

```ts
import { Engine, FsaStorage, unlockMaster, deriveAppKey, signWithKey, type Signer } from 'oplog-core';
import { myDomain } from './domain'; // your Domain object

// 1. Open the shared folder (a folder that the user picked in the browser).
const engine = new Engine(new FsaStorage(dirHandle), myDomain);

// 2. Import the saved cache before the first scan. It contains the known trust root.
if (savedCache) await engine.importCache(savedCache);

// 3. Read, verify and replay all ops. Then save engine.exportCache().
await engine.scan();
show(engine.state, engine.issues, engine.trustRootChanged);

// 4. Get the key of this app from the master key file of the user.
const master = await unlockMaster(masterKeyFile, passphrase);
const key = await deriveAppKey(master, 'my-app'); // never change the appId
// Derive all keys now (also deriveCacheKek). Then do not keep `master`.
const signer: Signer = { keyId: key.keyId, sign: signWithKey(key.privateKey) };

// 5. Write an op. The engine checks it with the same rules as the replay.
await engine.write(signer, 'data', 'CreateNote', { id: 'n1', text: 'Hello' });
```

A new user makes an enrollment request (`createEnrollment`) and writes it to `enroll/` (`enrollmentPath`). An admin then grants the key with an op of the app. **The admin must compare the key fingerprint out of band before the grant.** The self-signature does not prove the name. The test domain [`test/notes-domain.ts`](test/notes-domain.ts) is a complete example of a Domain.

## Documentation

| File | Content |
|---|---|
| [docs/format.md](docs/format.md) | Folder layout, op envelope, hash chain, order |
| [docs/domain.md](docs/domain.md) | The `Domain` interface and its optional hooks |
| [docs/replay.md](docs/replay.md) | The replay rules |
| [docs/engine.md](docs/engine.md) | Engine, trust root, scans, clock, checkpoints |
| [docs/keys.md](docs/keys.md) | Ed25519 checks, master key file, display names, enrollment |
| [docs/storage.md](docs/storage.md) | The `Storage` interface and its adapters |
| [docs/diag.md](docs/diag.md) | Error reports of the clients in `diag/` |

### Modules

| Module | Content |
|---|---|
| `domain` | The `Domain` interface that an app implements |
| `validate` | Payload schemas |
| `canonical` | RFC 8785 (JCS) canonical JSON |
| `crypto` | SHA-256, Ed25519, the master key file, app keys, AES-GCM for a local cache |
| `hlc` | Hybrid logical clock |
| `verify` | Op file parsing, path check, signatures, hash chains |
| `replay` | Deterministic replay with the app `Domain` |
| `revert` | Revert planning for the UI |
| `engine` | Scan, replay, write, checkpoints, cache |
| `enrollment` | Access requests of new users |
| `diag` | Error reports: entries, local outbox, signed report files, reader |
| `storage` | Adapters: browser (File System Access), memory, Node fs |
| `types`, `paths`, `ids`, `encoding` | Shared types, file paths, IDs, UTF-8, hex, base64url and base32 |

## Development

Node 22 or later is necessary.

```sh
make install      # npm ci
make check        # typecheck, tests, SBOM with its check
make help         # all targets
```

The library has no runtime dependencies. Contributions follow the rules in [AGENTS.md](AGENTS.md): a branch, a pull request, `make check` and a review.

## License

MIT. Copyright 2026, Lukáš Czerner <lukas@czerner.cz>. See `LICENSE`.
