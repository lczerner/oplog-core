# Op format

This file is the specification of the files in the shared folder. A change of this format needs a new format version and the approval of the owner (`AGENTS.md`).

## Folder layout

```text
<scopeDir>/ops/<keyId>/<seq 10 digits>.json
<scopeDir>/checkpoints/<keyId>/<seq 10 digits>.json
app/trust-root.json
enroll/<name>-<keyIdShort>.json
diag/<keyId>/<uuidv7>.json
```

`diag/` holds error reports ([diag.md](diag.md)). They are not ops: the scan and the replay do not read them.

The domain maps each scope to its folder (`Domain.scopeDir`). See [domain.md](domain.md).

## Op envelope

```json
{ "v": 1, "opId": "…", "scope": "…", "authorKeyId": "k…", "seq": 1, "prevHash": null,
  "hlc": { "t": 0, "c": 0 }, "wallTime": "…", "type": "…", "payload": {}, "sig": "…" }
```

- `sig`: Ed25519 over the JCS of the envelope without `sig`.
- `sig` must be the canonical base64url text (unused bits are 0). Thus 1 signature has only 1 text.
- `prevHash`: `sha256:<hex>` of the JCS of the previous valid op of the same author and scope.
- `hlc.t` is at most 253 402 300 799 999 (the year 9999) and `hlc.c` is at most 2 147 483 647. Larger values make the op invalid.

## Chain (format 2)

Each author has 1 chain of ops in each scope.

- Only validly signed ops of the author are chain members. Other files in the author folder are issues, and the chain skips them.
- The chain follows the `prevHash` links.
- `seq` must increase but can have gaps.
- The HLC must increase along the chain of an author.
- An op whose previous op is missing waits (`chain-gap`).
- 2 valid ops with the same `seq` or the same `prevHash` are a fork.
- The writer takes the smallest free number above its own last valid op. Thus a NEW file of another person under the next number cannot block an author.

Limits:

- A person who changes or deletes an EXISTING op file of an author stops that chain at the next op (`chain-gap`). The chain stays stopped until somebody restores the file (for example from the OneDrive version history or recycle bin).
- An author can also stop the own chain with a second signed op after an old own op (a fork).

## Total order

All clients replay the ops in this order: `(hlc.t, hlc.c, authorKeyId, seq, scope)`.
