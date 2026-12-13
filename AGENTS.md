# AGENTS.md – instructions for coding agents

`oplog-core` is the shared, security-critical core of serverless op-log apps. It is a TypeScript library with no runtime dependencies. It runs in the browser and in Node 22. `README.md` gives the overview. `docs/` contains the specification.

## Commands

```sh
make help                                 # all targets
make install                              # npm ci
make check                                # typecheck + all tests + SBOM check. Must pass before each commit.
make typecheck                            # tsc --noEmit
npx vitest run test/unit/replay.test.ts   # 1 test file
npx vitest run -t "detects a fork"        # tests whose name matches
```

There is no build step and no formatter. The package exports the TypeScript sources directly. Use the style of the code around your change.

## Invariants (never break)

1. **Op files are immutable.** `Storage.writeNew()` and `writeNewBytes()` fail if the file exists. `Storage.remove()` is only for content-addressed blobs after an admin purge in an app.
2. **The replay is deterministic.** The same set of ops gives the same state, in any input order and partition. Do not use `Date.now()`, randomness, the locale or an iteration order (of a Map, a Set, an object or a folder list) in `verify`, `replay` or the `Domain` functions.
3. **`Domain.authorize()` is the only permission gate.** The replay checks every op.
4. **No DOM access and no network access.** The code runs in the browser and in Node 22.
5. **The op format does not change** (envelope, JCS, paths, chain rules) without a new format version and the approval of the owner.
6. **No runtime dependencies.** `make sbom` fails if one exists. A new runtime dependency needs the approval of the owner.

## Stop and ask the owner before you

- change the op format ([docs/format.md](docs/format.md)) or the replay rules ([docs/replay.md](docs/replay.md)).
- change the key derivation constants or the master key file format.
- add a runtime dependency.
- change the public API in a way that breaks an app (see "Apps that use oplog-core").

The known-answer tests in `test/unit/master-key.test.ts` protect the key derivation and the file format. Never change these tests to make a change pass.

## Project map

| Path | Content | Specification |
|---|---|---|
| `src/index.ts` | Browser entry point. It exports all modules except `node-fs`. | |
| `src/types.ts` | Envelope, state, writes, trust root, issue kinds, audit entries | [docs/format.md](docs/format.md) |
| `src/canonical.ts` | RFC 8785 (JCS) canonical JSON | |
| `src/paths.ts` | File paths and names of ops and checkpoints | [docs/format.md](docs/format.md) |
| `src/hlc.ts` | Hybrid logical clock | [docs/format.md](docs/format.md) |
| `src/verify.ts` | Parse, path check, `KeyMap`, signatures, chain check | [docs/format.md](docs/format.md), [docs/keys.md](docs/keys.md) |
| `src/domain.ts` | The `Domain` interface that each app implements | [docs/domain.md](docs/domain.md) |
| `src/validate.ts` | Payload schemas (also the URL check) | [docs/domain.md](docs/domain.md) |
| `src/replay.ts` | Deterministic replay, revocation fixpoint, Revert inverse | [docs/replay.md](docs/replay.md) |
| `src/revert.ts` | `planRevert` for the UI | [docs/replay.md](docs/replay.md) |
| `src/engine.ts` | Scan, incremental replay, write, checkpoints, cache, trust root | [docs/engine.md](docs/engine.md) |
| `src/crypto.ts` | Ed25519 checks, master key file, app keys, AES-GCM | [docs/keys.md](docs/keys.md) |
| `src/enrollment.ts` | Access requests of new users | [docs/keys.md](docs/keys.md) |
| `src/diag.ts` | Error reports: entries, outbox, signed report files in `diag/`, reader | [docs/diag.md](docs/diag.md) |
| `src/ids.ts` | UUIDv7 and name-based IDs | |
| `src/encoding.ts` | UTF-8, hex, base64url, base32 | |
| `src/storage/` | `Storage` interface and the adapters `fsa`, `memory`, `node-fs` | [docs/storage.md](docs/storage.md) |
| `scripts/sbom.mjs` | SBOM and the check "no runtime dependencies" | |

The comments in `src/domain.ts` and `src/types.ts` are part of the API documentation. Keep them correct.

## Tests

- `test/notes-domain.ts`: the test domain (users, keys, admins, notes, likes, team scopes). Its header comment lists its rules. Add a new `Domain` hook here, with a test.
- `test/helpers.ts`: `world()` makes a storage with a root admin and a granted user. `rawOp()` writes a hand-made op file. `fakeClock()` gives a deterministic clock.
- `test/property/convergence.test.ts`: property tests with `fast-check`. Different orders and partial syncs must give the same state. **This test must pass after each change.**
- `test/unit/*.test.ts`: tests for each module and topic. The `*-hardening.test.ts` and `review-regressions.test.ts` files contain tests for found attacks and review findings. Never remove such a test.

Each change has tests. A bug fix has a test that fails without the fix. Use only synthetic data in tests.

## Code rules

- No domain code in this repository. If an app needs a new hook, add it to `Domain`, with a test in `test/notes-domain.ts`. Make the hook optional if possible, so that the existing apps keep working.
- Each new source file starts with the SPDX header:

  ```ts
  // SPDX-License-Identifier: MIT
  // Copyright 2026, Lukáš Czerner <lukas@czerner.cz>
  ```

- Read data from the state and from payloads with own-property checks (`hasOp`, `ctx.get`). A key such as `constructor` must never find a member of `Object.prototype`.
- Treat every file in the shared folder as hostile input. Limit the size, the depth and the CPU time for each file.
- Docs, comments and commit messages: English in Simplified Technical English style.

## Documentation

`README.md` is for people who use the library. Keep it short. Put the rules in `docs/`, and link to them.

If a change changes a behavior, update the specification file in the same commit:

| Change | File |
|---|---|
| Op file, path, chain or order | `docs/format.md` |
| `Domain` interface or a schema type | `docs/domain.md` and the comments in `src/domain.ts` |
| Replay rule | `docs/replay.md` |
| Engine, trust root, scan, checkpoint or limit | `docs/engine.md` |
| Keys, signatures, master key file, enrollment | `docs/keys.md` |
| `Storage` or an adapter | `docs/storage.md` |
| New module, command or public entry point | `README.md` and the project map in `AGENTS.md` |

## Apps that use oplog-core

The users are `mytasker` and other apps of the owner. Each app links oplog-core as `file:../oplog-core` and pins a commit in its `.oplog-core-ref`. The CI of the app checks out that commit.

- A commit that an app uses must be pushed.
- After a merge, each app pins the commit on `master` again. A squash merge or a rebase merge makes a new commit, so the commit of the branch is not on `master`.
- A change of the API must keep all apps working. The owner keeps the list of the apps in the local file `CLAUDE.local.md`, which git ignores. Read it before an API change. Then run `npx tsc --noEmit` and `npx vitest run` in each app against the change.

## Git workflow

Remote: `github.com/lczerner/oplog-core`. The default branch `master` is protected. 2 rulesets in the repository settings (Settings → Rules → Rulesets) protect it. If you change a ruleset, update this list.

- `master`: applies to everyone, with no bypass. The ruleset blocks deletion and force push. Changes come only through a pull request. The CI check "Typecheck, tests and SBOM" must pass. A change that GitHub cannot attribute to a person needs an extra approval.
- `master: owner merges`: applies to everyone. The repository admin (the owner) can bypass it, but only in a pull request. Only the admin can update `master` (`update` rule). The owner is the only admin, so only the owner can merge. The ruleset also requires 1 approval and a code owner review (`.github/CODEOWNERS`). A new push removes old approvals. The person who pushed last cannot give the approval.

Nobody can push to `master` directly. The owner also cannot push to `master` directly. The owner always merges with "bypass rules", so the merge of the owner is the approval. The approval rule has an effect only if somebody removes the `update` rule from `master: owner merges`. Then the approval rule applies only to users without the bypass. The bypass skips only `master: owner merges`, so the CI check stays required. An agent uses the GitHub account of the owner, so the rulesets do not stop an agent from a merge. Only rule 5.4 below stops it.

1. **Never commit on `master`, and never push `master`.** All changes come to `master` through a pull request.
2. **Work on a branch.** Start each piece of work on a new branch from the current `origin/master`: `git fetch origin && git switch -c <short-topic> origin/master`. Use 1 branch for 1 topic. If the owner asks for several changes on 1 branch, keep them on that branch.
3. **Before each commit:**
   1. Run `make check`. It must pass.
   2. Get an independent expert review. In Claude Code, use a subagent with a model at least as strong as the model of the author, with no `model` or `effort` override. Give the reviewer the diff, not your conclusions.
   3. Fix the findings. Then run `make check` again.
   4. If a fix changes more than the finding asks for, get a new review.
   5. If you do not fix a finding, tell the owner why, and write the reason in the commit message.

   This rule applies to all changes, also to small changes and to changes of documentation only.
4. **Commit messages** are in Simplified Technical English. They have a "Review:" paragraph: what the reviewer found and what you did with each finding.
5. **Push and create the pull request only when the owner says so.**
   1. `git push -u origin <branch>`.
   2. `gh pr create --base master` with the summary, the checks, the review result and the attribution line.
   3. Watch the CI (`gh pr checks`). If it fails, fix the cause on the same branch and push again. The command of the owner for this pull request covers these fixes.
   4. The owner merges. Never merge, close or force-push without the command of the owner.
6. **After the merge** (when the owner says so): `git switch master && git pull --ff-only`. Then delete the local branch.

## CI, SBOM and Dependabot

- **CI** (`.github/workflows/ci.yml`) runs for each pull request and for each push to `master`: typecheck, tests, SBOM with its check and `npm audit`. A pull request must have a green CI before the merge.
- **SBOM:** `make sbom` writes `sbom/runtime.cdx.json` and `sbom/build.cdx.json` (`SBOM_FORMAT=spdx` for SPDX). It also checks that oplog-core has no runtime dependencies. `make check` and the CI make the SBOM again. Run `make sbom` after each change of `package.json` or `package-lock.json`. `sbom/` is generated, and git ignores it.
- **Dependabot** (`.github/dependabot.yml`) opens weekly pull requests for npm and GitHub Actions, and security updates at once. The checks and the review apply to them too. Push to a Dependabot branch only on the command of the owner.

## Definition of done

- [ ] `make check` passes.
- [ ] New or changed behavior has tests. `test/property/convergence.test.ts` passes.
- [ ] The specification in `docs/` and the comments in `src/` agree with the code.
- [ ] An independent reviewer checked the change. You fixed or explained each finding.
- [ ] The commit message is in STE and has a "Review:" paragraph.
- [ ] If the API changed: the tests of all apps pass.
- [ ] The commit is on a branch, not on `master`.
