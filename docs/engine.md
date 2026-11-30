# Engine and checkpoints

The `Engine` (`src/engine.ts`) scans the shared folder, verifies the ops, replays them and writes new ops. It also writes and reads checkpoints, and exports and imports a cache (`exportCache`, `importCache`).

## Trust root

The engine checks the structure of `app/trust-root.json`:

- `v` is 1.
- Each root has `userId` (an ID), `keyId`, `alg` `Ed25519`, `publicKey`, `displayName` and `cutoffs` (null, or an object of scope → non-negative integer).
- Each `keyId` must be in the trust root only 1 time, because a second entry can change the user or the cutoff of the key. A user can have more than 1 key.

If the file is missing, not readable, larger than 1 MiB or not valid, the engine uses the last good copy and shows a `trust-root` issue. If the engine has no last good copy, an invalid file is an issue. A missing file is an issue if op files exist.

`trustRootError()` (exported) is the validity rule of the engine, also for a trust root that JCS refuses. Use it in an app that writes or shows a trust root.

### Known trust root

The engine keeps the first trust root that it read, or the trust root that the app acknowledged. The cache (`EngineCache` v 3) contains it.

- Call `importCache()` before the first scan. Else the engine keeps its own known trust root.
- The app must store the cache under a key that does not depend on the trust root.
- The app must save the cache again after `acknowledgeTrustRoot()`.

If the trust root differs from the known trust root, the engine uses the new trust root and shows a `trust-root` issue. The issue stays until the app calls `acknowledgeTrustRoot(expectedHash)`, also if the file changes back and also after a restart.

- `Engine.trustRootHash` is the hash of the trust root in use: `sha256:` and 64 lowercase hex characters, the SHA-256 of the JCS of the trust root. The engine sets `trustRoot` and `trustRootHash` together.
- Show the fingerprints of the root admins with this hash. Give the same hash to `acknowledgeTrustRoot()`.
- Compare the fingerprints out of band before the acknowledgment.
- If the trust root changed again after that, the call throws and changes nothing. Then show the new fingerprints again.
- `Engine.trustRootChanged` is true while this issue is open. If the trust root changed and then changed back to the known trust root, the issue text says so.
- `Engine.knownTrustRoot` is the known trust root (a deep-frozen copy), for a UI that shows the old and the new root admins.

**Limit:** the engine uses a changed trust root at once. It only shows the issue. Until an admin acknowledges it, the state, the checks of `write()` and the trust in checkpoints use the new root admins. The app must show the change clearly (`trustRootChanged`) to admins and to users who wait for approval. Users must not make a new key while the change is open.

## Scan

`scan()` returns true if the known ops, the trust root or the issue list changed. Then show the state and the issues again.

### Quick scan

A quick scan reads a known file again only if its issue is `not valid JSON`. Such an issue can come from a partial read of a file that another client still writes.

- The scan reads at most 16 such files for each author in 1 scan.
- The engine reads a file that is not valid JSON at most 3 times with the same content. After that, it keeps the issue. It reads the file again only after a wait: 5 seconds × 2^n after the last read, at most 10 minutes.
- A changed content starts the count again. Thus the engine applies a file that syncs slowly when it is complete.
- If the content of a partial file did not change for 3 reads, the engine applies the file at the latest 10 minutes after it is complete.
- If the clock of this computer goes back, the wait ends.
- `reverifyAll()` resets the count of all files.

### Files with an issue

Op files are immutable. Thus a scan does not read a file with a known issue again, also in a full scan. The only exception is a file that is not valid JSON (with the read budget). This also applies to conflict copies that are not an op. `reverifyAll()` reads all files again.

If the issue of a file changes, the issue list updates.

## Size limits

| File | Limit | Constant | Issue if larger |
|---|---|---|---|
| Op file | 32 MiB | `MAX_OP_FILE_BYTES` | `parse-error` |
| Checkpoint | 256 MiB | `MAX_CHECKPOINT_BYTES` | `bad-checkpoint` |
| Trust root | 1 MiB | `MAX_TRUST_ROOT_BYTES` | `trust-root` |

The engine does not read a file above the limit. The scan continues. `write()` refuses an op whose file would be larger than 32 MiB, because other clients would not read the file, and the chain of the author would stop there for them.

## Write and check

- `Engine.check()` probes with the opId `#probe` (`PROBE_OP_ID`). It is not a valid ID, so no op file can have it.
- `write()` reads the new files of the own folder (also from another tab or PC). Of the files with a known issue, it reads again only "not valid JSON" files in the 16 numbers above the own last op. These reads do not use the read budget.
- `write()` checks the op again after it reads the new own files, with the seq, HLC and opId of the new file.

## Clock

The HLC clock of the engine observes only ops that the replay did not reject and whose HLC is at most 1 hour after the time of this computer. Thus a key that nobody granted, or a granted user with a far-future HLC, cannot move the clock of the clients. `write()` also observes the own last op, so that the own chain increases.

**Limit:** if the clock of a device is more than 1 hour ahead, the ops of that device are reported as `future-clock` on the other clients (the wall time of the op is in the future of this computer). The other clients do not copy their HLC. Thus a later op of another client can sort before an op that its author saw, and lose the race (for example an edit of a note that the device with the wrong clock created). Fix the clock of the device.

## Incremental replay

New ops that sort after the last op apply incrementally.

- If the last ops in the order are rejected ops (for example of a key that nobody granted, with a far-future HLC), the engine takes them back exactly. Then it applies the new ops and then these ops again. The result is the same as a full replay.
- The rejected ops at the end of the order can contain a revocation op, because a rejected op does not change the state. If such an op applies after the new ops (for example after a new grant), the engine does a full replay.
- New ops with a revocation always cause a full replay.
- If a full replay ends with an issue after the last op (`revocations` failed, or the cutoffs did not become stable), the engine does a full replay for each new op. Thus the order of the issues is the same as in a full replay.

**Limit:** an applied, superseded or no-effect op of a granted user with a far-future HLC stays after all new ops in the order. Each later recompute then does a full replay, until an admin revokes the key with a cutoff below the seq of that op. The replay reports such an op as `future-clock`.

## Concurrency

All public methods that change the engine run 1 at a time: `scan`, `write`, `createCheckpoint`, `recompute`, `loadTrustRoot`, `acknowledgeTrustRoot`, `importCache` and `reverifyAll`.

## Checkpoints

A checkpoint is a signed pack of the original ops. A scan does not read the op files that a trusted pack contains. Thus a new client reads 1 file instead of many small op files.

### Trust

The engine uses the ops of a pack only if the pack signature is valid and its author is an admin whose key is not revoked (in the state or in the trust root). Else the engine reads the op files.

An op of a trusted pack with a bad signature is dropped, the engine reads the file, and a `bad-checkpoint` issue shows it. Thus a pack can never hide or replace a valid op file. Limit: only a client that reads the bad pack op before the op file shows this issue, and only until it restarts. The replay result is the same on all clients.

### Scope order

A full scan reads the scopes in the order of `Domain.discoverScopes` and replays 1 time after the first scope. Put the scope with the users and admins first. Then the packs of the later scopes can be checked against all admins, not only the root admins. Packs of the first scope are trusted only if a root admin signed them.

`checkpointStats` counts only packs whose ops the engine used.

### Packs of an unknown key

The engine checks the signature of a pack when it reads the pack. If the key of the author is not known yet, the engine keeps nothing of the pack. The engine keeps the list of op paths of a pack only if it uses the pack. Thus many large packs of outsiders cannot fill the memory, also if an outsider registers his own key.

A later full scan reads the pack again: at once if the key is known then, else after 5 seconds × 2^n from the last read, at most 6 hours (`UNKNOWN_KEY_PACK_MAX_WAIT_MS`). The engine shows a `bad-checkpoint` issue for such a pack only while the key is not known after the scan. Then it uses the pack if its author is an admin. `reverifyAll()` reads all packs again.

### Numbers and limits

- A checkpoint takes the next number after the highest own checkpoint (a used pack, or a listed file that is not a known bad checkpoint), and skips numbers in use.
- The engine refuses a number above 9 999 999 999 and a checkpoint larger than 256 MiB, because other clients do not read it.
- The engine reads a checkpoint file that is not valid JSON again in the next full scans, with the same limit as an op file: at most 3 reads with the same content, then a read only after the wait (5 seconds × 2^n, at most 10 minutes).
