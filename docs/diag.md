# Error reports

`src/diag.ts` lets an app collect the errors of all its clients in the shared folder. Each client records its errors in a local outbox and writes them as signed report files. An admin of the app reads all reports. The user does nothing.

Reports are not ops. The scan and the replay do not read `diag/`. Thus a report cannot change the state, and a broken report cannot stop a client.

## Files

```text
diag/<authorKeyId>/<uuidv7>.json
```

- The UUIDv7 of the name has the time of the write. A reader uses it to skip old files without a read.
- A file is new for each write (`Storage.writeNew()`). The library never changes or deletes a report.
- **A client must try at most 1 write of a report each `DIAG_MIN_INTERVAL_MS` (10 minutes), and only if its outbox is not empty. A failed attempt also counts:** each attempt can leave an empty file, and OneDrive syncs each file to each PC.
- Old reports stay. An admin can delete old files in `diag/` by hand (for example in OneDrive). They are not ops, so a deletion does not change the data. An app must not delete them (`Storage.remove()` is only for blobs).
- All users must be able to write `diag/`. A file system such as OneDrive cannot give "write but not read". Thus all users can read the reports. **Never put data of the app (payload values, names) into a report.**

```json
{ "format": "<app>-diag", "v": 1, "id": "<uuidv7>", "authorKeyId": "k…", "at": "<ISO>", "app": "<app and version>",
  "agent": "<user agent>", "entries": [ … ], "sig": "…" }
```

`sig`: Ed25519 of the author key over the JCS of the report without `sig`. `format` names the app: a report of another app is not valid. `id` is the UUID of the file name: a copy of a report under another name is not valid.

## Entries

```json
{ "kind": "write", "name": "WriteError", "message": "…", "stack": "…",
  "ctx": { "step": "close", "path": "…" }, "count": 3, "first": "<ISO>", "last": "<ISO>" }
```

- `diagEntry(kind, error, ctx, now)` makes an entry from any thrown value. It never throws, also for a hostile `ctx` or an invalid `now` (then the time is 1970-01-01). A `WriteError` adds `step` and `path` to `ctx`.
- `kind`: `^[a-z][a-z0-9-]*$`, at most 32 characters. The app chooses the kinds. Another value becomes `other`.
- `ctx`: at most 12 keys (`^[a-zA-Z][a-zA-Z0-9]{0,31}$`) with string values.
- Limits (`DIAG_LIMITS`): name 128, message 2000, stack 4000, context value 500 characters, 200 entries in a report, 1 MiB for a file. `diagEntry()` cuts longer fields. A reader refuses a report that breaks a limit or has an unknown field.

## Outbox

`DiagOutbox` keeps the entries that a client did not write yet, in a `KeyValueStore` (for example `localStorage`).

- Entries with the same `kind`, `name` and `message` become 1 entry: `count` increases, and `ctx` and `stack` are those of the last time. Thus an error that repeats each 15 seconds gives 1 entry.
- At most 200 entries and 512 KiB (`DIAG_LIMITS.outboxBytes`). A new entry removes the entries with the oldest `last` until the outbox is within these limits. Thus 1 report holds all entries.
- `ack(sent)` removes the entries of a written report. An entry with new times after the call of `entries()` stays, with the counts that are not sent (at least 1).
- A broken value gives an empty outbox. An error of the store never goes to the caller.
- 2 clients with the same store (2 tabs) can write the same entries 2 times.

## Write and read

- `writeDiagReport(storage, signer, format, meta, entries, now)` signs and writes 1 report with the longest prefix of `entries` that fits into 1 MiB. It returns these entries as `sent`: give them to `ack()`. It throws if the write fails (`WriteError`). The caller then keeps the entries in the outbox and tries again after `DIAG_MIN_INTERVAL_MS`. Do not report this error again: it would make a loop.
- `listDiagReports(storage, format, publicKeyOf, opts)` reads the reports. It returns `null` if the adapter gives `null` for `diag/`. An exception of the adapter for `diag/` goes to the caller.
  - `publicKeyOf` gives the public key of a key ID from the state of the app. The folder of a key that it does not know gives 1 `unknown-key` item, and its files are not listed.
  - It ignores names before `since` and names more than 1 day after `now`. With the limits below, this limits the cost of a read. It does not protect the reports: a user who can write `diag/` can also delete or hide reports (for example with many files that are not valid). The admin then sees `truncated` or many files that are not valid.
  - Limits: `maxFiles` (2000), `maxFilesPerKey` (500), `maxTotalBytes` (64 MiB of UTF-8, can be larger by up to 16 files). `truncated` is true if a limit stopped the reads.
  - A file gives a `problem`: `unreadable` (for example an empty file after a failed write), or `invalid` (a bad field, a bad signature, a report of another key or another name).
- `verifyDiagReport()` checks 1 report. It never throws.
