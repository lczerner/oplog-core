# The Domain

An app gives a `Domain` object (`src/domain.ts`). The source file has a comment for each function. This file gives the rules that apply across functions.

The `Domain` contains:

- The scopes and their folders (`scopeDir`, `scopeFromDir`, `discoverScopes`).
- The op catalogue: the schema and `effects()` for each op type.
- `authorize()`: the only permission gate.
- The initial state from the trust root (`rootState`).
- The owner of a key (`keyOwner`) and the admins (`isAdmin`).
- The keys that an op registers (`keysIn`) and the revocation cutoffs (`revocations`, `isRevocation`).
- The remove writes for a Revert (`removeWrites`).
- Optional: derived writes (`normalize`), state checks (`checkState`) and derived fields (`isDerived`).

All domain functions must be pure and deterministic. The test domain `test/notes-domain.ts` is a complete example.

## Limit of `keysIn`

A domain must not register more than `MAX_BATCH` (500) keys in 1 op. Else the replay result is not defined: a later key is valid only if another file registers it.

## Optional hooks and fields

If a domain does not use these hooks and fields, the replay works as before.

### `scopeKind(scope)`

The kind of a scope that the app makes at run time (for example `team` for the scope `team:a1`).

- If it is given, the replay compares `OpDef.scopes` with `scopeKind(scope)` of the op.
- If it is not given, the replay compares `OpDef.scopes` with the scope itself.
- An error rejects the op.

### `EffectCtx.revertTarget`

For a Revert, `authorize` (and the later domain functions of the Revert) get a read-only copy of the target op (`RevertTarget`: op ID, hash, scope, type, item types, user, writes). For example, `authorize` can let a user revert only own ops.

- The copy is frozen but shallow. The values `v` and `before` of the writes are the same objects as in the state, and the domain must not change them.
- The field is undefined if the target is not an applied op before the Revert, with the same hash and opId, in the same scope. Then the replay rejects the Revert after `authorize`.
- `Engine.check()` and `planRevert()` give the same field.

### `code` in a superseded result

`Superseded` is `{ superseded, code? }`. `effects`, `checkState` and `removeWrites` can return it. `code` is a machine-readable kind for the app, for example for a list of one kind of superseded change.

- The replay copies it to `ItemNote.code`.
- The replay also copies it to `AuditEntry.code` for a superseded op that is not a Batch.
- `Engine.write()` puts it in `SupersededError.code`.
- The core gives it no meaning.
- `checkState` can also return a text, as before (no code).

## URL field in a schema

For a URL field (`{ url: [...] }`), the replay checks a URL without the `URL` class, because URL parsers and IDNA tables differ between engines.

- The URL must not contain a control character, a bidirectional format character or white space.
- The scheme must be in the list (ASCII case-insensitive).
- For http, https, ws, wss and ftp, the URL needs a non-empty host after 0 or more `/` or `\`. The URL can have userinfo, an IPv6 host in `[...]` and a port of 65535 or less.
- For `file:` and the other schemes, there are no more rules (also `mailto:` alone is valid).
- The check accepts a superset of WHATWG URLs, also Unicode hosts and paths, and `\` in the query, the fragment and the path.
- The check does not normalize the URL. Its time is linear.
