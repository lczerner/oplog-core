# Replay rules

The replay (`src/replay.ts`) applies the verified ops in the total order ([format.md](format.md)). The same set of ops gives the same state on all clients. A change of these rules needs the approval of the owner (`AGENTS.md`).

1. **Keys.** The key must be known at the point of the op (`Domain.keyOwner` returns a string). The `seq` must not be above a revocation cutoff.
   - A cutoff applies to all ops of the key, in any order.
   - If a key has more than 1 cutoff, the lowest applies.
   - A scope that a cutoff does not list has the cutoff 0.
2. **opId.** An opId is unique only for 1 author key.
   - If an author key uses an opId again, also in another scope, the replay rejects the later op (`duplicate opId`). Rejected ops also count.
   - 2 different author keys can use the same opId. Thus an author cannot cancel the op of another author with a copied opId.
   - `ReplayResult.applied` uses the op hash as the key.
3. **Items.** Each item (a plain op, or each item of a `Batch`) is validated against its schema. Then it is authorized against the state after the earlier items.
   - A rejected item rejects the full op.
   - An empty `Batch` is rejected (`invalid-payload`), because it would skip `authorize`.
4. **Effects.** `effects()` returns writes, `noEffect` or `superseded` (with an optional `code`). A superseded item has no effect. The other items of a Batch apply.
5. **Derived writes and state checks.** After the writes of an item, `normalize` (derived writes) runs, then `checkState`. If `checkState` fails, the writes of the item are undone and the item is superseded.
6. **Root entities.** Ops cannot change entities with `root: true` (from the trust root).
7. **Revert.**
   - `authorize` runs first (with `ctx.revertTarget`).
   - The replay finds the target by `payload.target.hash`. The target must be an applied op in the same scope, before the Revert, and its opId must be `payload.target.opId`.
   - The replay computes the inverse itself (the `before` values, and `Domain.removeWrites` for created entities). The payload must contain the same inverse, without the computed fields.
   - `planRevert(result, { opId, hash }, …)` takes the opId and the hash of the target (an `AuditEntry` fits).
   - `AuditEntry.revertOf` and `AuditEntry.revertOfHash` name the target.
8. **Derived fields.** A field for which `Domain.isDerived` is true is not part of a Revert inverse. `normalize` computes it again.
9. **Errors in domain code.**
   - During the replay of an op: only that op is rejected (issue kind `domain`).
   - In `keysIn`: that item is ignored.
   - In `isRevocation`: the engine does a full replay.
   - In `keyOwner` or `isAdmin` during the checkpoint check: the pack is not trusted, and the engine reads the op files.
   - In `revocations`: the fixpoint stops with the cutoffs that it has, and an issue of kind `domain` shows it. **This fails open: ops of revoked keys can apply. A domain must never throw in `revocations`.**
10. **Future clock.** The replay reports an op whose HLC is more than 1 hour after its own wall time and after the HLCs of the earlier ops that count (issue kind `future-clock`).
    - These ops count: ops that the replay did not reject, and ops that the replay rejected only because of a revocation cutoff. Before the revocation, honest clients applied such an op and copied its HLC.
    - Other rejected ops do not count, for example an op of a key that nobody granted.
    - The engine clock is stricter: it copies only the HLCs of ops that the replay did not reject and whose HLC is at most 1 hour after the time of this computer.
    - Limit: a key that an admin revoked can still hide the future clock of later ops of other keys. Its own first far-future op is still reported.
11. **Audit status.** The status of an op is `applied`, `no-effect`, `superseded` or `rejected`. Only rejected ops are integrity issues.
