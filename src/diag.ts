// SPDX-License-Identifier: MIT
// Copyright 2026, Lukáš Czerner <lukas@czerner.cz>
// Error reports (diagnostics): each client records its errors and writes them as signed report
// files to diag/<authorKeyId>/<uuidv7>.json. An admin of the app reads the reports of all clients.
// Reports are not ops: the scan and the replay do not read them, so they cannot change the state.
// docs/diag.md is the specification.

import { canonicalize } from './canonical';
import { importPublicKey, verifyBytes } from './crypto';
import { utf8 } from './encoding';
import type { Signer } from './engine';
import { uuidv7 } from './ids';
import { DIAG_DIR, KEY_ID_RE } from './paths';
import type { Storage } from './storage/types';
import { WriteError } from './storage/types';
import { isIso, isPlainObject } from './validate';

/** The limits of an entry and of a report file. A reader refuses a report that breaks a limit. */
export const DIAG_LIMITS = {
  /** Entries in 1 report and in the outbox. */
  entries: 200,
  kind: 32,
  name: 128,
  message: 2000,
  stack: 4000,
  /** Keys in `ctx`. */
  ctxKeys: 12,
  ctxValue: 500,
  /** `app` and `agent` of a report. */
  meta: 300,
  /** The size of a report file in bytes. */
  fileBytes: 1024 * 1024,
  /** The size of the outbox (JSON of its entries) in bytes. It is smaller than fileBytes, so that 1 report holds all entries. */
  outboxBytes: 512 * 1024,
} as const;

/** The minimum time between 2 report files of 1 client that apps must keep (docs/diag.md). */
export const DIAG_MIN_INTERVAL_MS = 10 * 60 * 1000;
/** A reader ignores a file name whose time is more than this after its own clock. */
export const DIAG_FUTURE_TOLERANCE_MS = 24 * 60 * 60 * 1000;

/** The maximum count of an entry. A larger count stays at this value. */
export const DIAG_MAX_COUNT = 1_000_000_000;

const KIND_RE = /^[a-z][a-z0-9-]*$/;
const CTX_KEY_RE = /^[a-zA-Z][a-zA-Z0-9]{0,31}$/;
const FILE_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.json$/;

/**
 * 1 error, or the same error several times. Entries with the same `kind`, `name` and `message`
 * become 1 entry: `count` is the number of times, `first` and `last` are the ISO times of the
 * first and the last time. `ctx` is the context of the last time (for example the step and the
 * path of a WriteError, or the scope and the op type of a write). Never put payload values into
 * an entry: a report can be read by all users who can read the folder diag/.
 */
export interface DiagEntry {
  kind: string;
  name: string;
  message: string;
  stack?: string;
  ctx?: Record<string, string>;
  count: number;
  first: string;
  last: string;
}

/** A report file. `sig` is the Ed25519 signature of the author key over the JCS of the other fields. */
export interface DiagReport {
  format: string;
  v: 1;
  /** The UUIDv7 of the file name. A copy of a report under another name is thus not valid. */
  id: string;
  authorKeyId: string;
  /** The ISO time of the write (self-reported). */
  at: string;
  /** The app and its version, for example "system-vzdelavani 0.4.0 (b4da363)". */
  app: string;
  /** The browser (navigator.userAgent) or the runtime. */
  agent: string;
  entries: DiagEntry[];
  sig: string;
}

const cut = (s: string, n: number): string => (s.length > n ? s.slice(0, n - 1) + '…' : s);

/** Gives the text of a value. Never throws. */
function text(v: unknown): string {
  try {
    return String(v);
  } catch {
    return 'unknown error';
  }
}

/**
 * Makes the entry of an error. The name, the message and the stack come from the error.
 * A WriteError adds `step` and `path` to `ctx`. A value that is not an error gives its text.
 * The function cuts each field to the limits of DIAG_LIMITS and never throws.
 * `kind` must match /^[a-z][a-z0-9-]*$/ (at most 32 characters). Else it is "other".
 */
export function diagEntry(kind: string, error: unknown, ctx: Record<string, string> = {}, now: Date = new Date()): DiagEntry {
  let at: string;
  try {
    at = now.toISOString();
  } catch {
    at = new Date(0).toISOString(); // an invalid Date
  }
  const entry: DiagEntry = { kind: 'other', name: '', message: '', count: 1, first: at, last: at };
  try {
    if (typeof kind === 'string' && kind.length <= DIAG_LIMITS.kind && KIND_RE.test(kind)) entry.kind = kind;
  } catch {
    /* keep "other" */
  }
  try {
    const e = (typeof error === 'object' && error !== null) || typeof error === 'function' ? (error as { name?: unknown; message?: unknown; stack?: unknown }) : null;
    if (e && (typeof e.name === 'string' || typeof e.message === 'string')) {
      entry.name = typeof e.name === 'string' ? cut(e.name, DIAG_LIMITS.name) : '';
      entry.message = typeof e.message === 'string' ? cut(e.message, DIAG_LIMITS.message) : '';
      if (typeof e.stack === 'string' && e.stack) entry.stack = cut(e.stack, DIAG_LIMITS.stack);
    } else entry.message = cut(text(error), DIAG_LIMITS.message);
  } catch {
    entry.message ||= 'unknown error';
  }
  const c: Record<string, string> = {};
  try {
    if (error instanceof WriteError) Object.assign(c, { step: error.step, path: cut(error.path, DIAG_LIMITS.ctxValue) });
  } catch {
    /* ignore */
  }
  try {
    for (const k of Object.keys(ctx)) {
      if (Object.keys(c).length >= DIAG_LIMITS.ctxKeys) break;
      const v = ctx[k];
      if (CTX_KEY_RE.test(k) && typeof v === 'string') c[k] = cut(v, DIAG_LIMITS.ctxValue);
    }
  } catch {
    /* a hostile context: keep what is read */
  }
  if (Object.keys(c).length) entry.ctx = c;
  return entry;
}

const strOk = (v: unknown, max: number): v is string => typeof v === 'string' && v.length <= max;

/** True if `x` is an entry within the limits. */
export function isDiagEntry(x: unknown): x is DiagEntry {
  if (!isPlainObject(x)) return false;
  const e = x as Record<string, unknown>;
  const allowed = new Set(['kind', 'name', 'message', 'stack', 'ctx', 'count', 'first', 'last']);
  if (Object.keys(e).some((k) => !allowed.has(k))) return false;
  if (!strOk(e.kind, DIAG_LIMITS.kind) || !KIND_RE.test(e.kind)) return false;
  if (!strOk(e.name, DIAG_LIMITS.name) || !strOk(e.message, DIAG_LIMITS.message)) return false;
  if (e.stack !== undefined && !strOk(e.stack, DIAG_LIMITS.stack)) return false;
  if (!Number.isSafeInteger(e.count) || (e.count as number) < 1 || (e.count as number) > DIAG_MAX_COUNT) return false;
  if (!isIso(e.first) || !isIso(e.last) || e.first > e.last) return false;
  if (e.ctx !== undefined) {
    if (!isPlainObject(e.ctx)) return false;
    const c = Object.entries(e.ctx as Record<string, unknown>);
    if (c.length > DIAG_LIMITS.ctxKeys || c.some(([k, v]) => !CTX_KEY_RE.test(k) || !strOk(v, DIAG_LIMITS.ctxValue))) return false;
  }
  return true;
}

/** The part of the Web Storage API that the outbox uses (localStorage, or a store in memory). */
export interface KeyValueStore {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/** A store in memory (tests, a demo). */
export function memoryKeyValueStore(): KeyValueStore {
  const m = new Map<string, string>();
  return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => void m.set(k, v), removeItem: (k) => void m.delete(k) };
}

const sameError = (a: DiagEntry, b: DiagEntry) => a.kind === b.kind && a.name === b.name && a.message === b.message;

/**
 * The entries that a client did not write to the shared folder yet, in a KeyValueStore under 1 key.
 * - add(): merges an entry with an entry of the same error (count, first, last, ctx and stack of
 *   the last time). If the outbox has DIAG_LIMITS.entries entries, it removes the entry with the
 *   oldest `last`.
 * - A broken value in the store gives an empty outbox. An error of the store never goes to the
 *   caller: the outbox then loses the entry. A report must never break the app.
 * 2 clients with the same store (2 tabs) can write the same entries 2 times.
 */
export class DiagOutbox {
  constructor(
    private readonly store: KeyValueStore,
    private readonly key: string,
  ) {}

  /** The entries, in the order of their first addition. Ignores entries that are not valid. */
  entries(): DiagEntry[] {
    try {
      const raw = this.store.getItem(this.key);
      if (raw === null) return [];
      const v: unknown = JSON.parse(raw);
      return Array.isArray(v) ? v.filter(isDiagEntry).slice(-DIAG_LIMITS.entries) : [];
    } catch {
      return [];
    }
  }

  get size(): number {
    return this.entries().length;
  }

  add(entry: DiagEntry): void {
    if (!isDiagEntry(entry)) return;
    const list = this.entries();
    const old = list.find((x) => sameError(x, entry));
    if (old) {
      old.count = Math.min(DIAG_MAX_COUNT, old.count + entry.count);
      if (entry.first < old.first) old.first = entry.first;
      if (entry.last >= old.last) {
        old.last = entry.last;
        if (entry.ctx) old.ctx = entry.ctx;
        else delete old.ctx;
        if (entry.stack !== undefined) old.stack = entry.stack;
      }
    } else list.push(entry);
    // Remove the entries with the oldest `last` until the outbox is within its limits.
    let bytes = utf8(JSON.stringify(list)).length;
    while (list.length > 1 && (list.length > DIAG_LIMITS.entries || bytes > DIAG_LIMITS.outboxBytes)) {
      let oldest = 0;
      for (let i = 1; i < list.length; i++) if (list[i].last < list[oldest].last) oldest = i;
      bytes -= utf8(JSON.stringify(list[oldest])).length + 1;
      list.splice(oldest, 1);
    }
    this.save(list);
  }

  /**
   * Removes the entries of a report that the client wrote (`sent`, from entries()). An entry that
   * got new times after the call of entries() (a later `last`, or a larger count) stays, with the
   * counts that are not sent (at least 1).
   */
  ack(sent: readonly DiagEntry[]): void {
    const list = this.entries();
    const out: DiagEntry[] = [];
    for (const x of list) {
      const s = sent.find((y) => sameError(x, y));
      if (!s || x.first > s.last) out.push(x); // not sent, or removed and added again after the snapshot
      else if (x.last > s.last || x.count > s.count) {
        const first = s.last > x.first ? s.last : x.first;
        out.push({ ...x, count: Math.max(1, x.count - s.count), first: first > x.last ? x.last : first });
      }
    }
    this.save(out);
  }

  private save(list: DiagEntry[]): void {
    try {
      if (list.length) this.store.setItem(this.key, JSON.stringify(list));
      else this.store.removeItem(this.key);
    } catch {
      /* a full or blocked store: the outbox loses the change */
    }
  }
}

/** The folder of the reports of 1 author. */
export const diagDir = (keyId: string): string => `${DIAG_DIR}/${keyId}`;

/** The ISO time that the UUIDv7 name of a report file gives, or null if the name is not valid. */
export function diagFileTime(name: string): string | null {
  const m = FILE_RE.exec(name);
  if (!m) return null;
  const ms = parseInt(m[1].replace(/-/g, '').slice(0, 12), 16);
  const d = new Date(ms);
  return Number.isFinite(d.getTime()) ? d.toISOString() : null;
}

/**
 * Signs a report and writes it as a new file diag/<keyId>/<uuidv7>.json. The report holds the
 * longest prefix of `entries` that fits into DIAG_LIMITS.fileBytes: `sent` gives these entries
 * (give them to DiagOutbox.ack()). Throws if `entries` is empty or not valid, or if the write fails
 * (WriteError of the adapter; then an empty or partial file can stay, and a reader shows it as
 * not valid). Apps must keep DIAG_MIN_INTERVAL_MS between 2 attempts of 1 client: a failed
 * attempt also counts.
 */
export async function writeDiagReport(
  storage: Storage,
  signer: Signer,
  format: string,
  meta: { app: string; agent: string },
  entries: readonly DiagEntry[],
  now: Date = new Date(),
): Promise<{ path: string; report: DiagReport; sent: DiagEntry[] }> {
  if (!entries.length || entries.length > DIAG_LIMITS.entries || !entries.every(isDiagEntry)) throw new Error('invalid diagnostic entries');
  const id = uuidv7(now.getTime());
  const head = { format, v: 1 as const, id, authorKeyId: signer.keyId, at: now.toISOString(), app: cut(meta.app, DIAG_LIMITS.meta), agent: cut(meta.agent, DIAG_LIMITS.meta) };
  // The fields, the signature (86 characters) and the JSON syntax take less than 4 KiB.
  let budget = DIAG_LIMITS.fileBytes - utf8(canonicalize(head)).length - 4096;
  const sent: DiagEntry[] = [];
  for (const e of entries) {
    const size = utf8(canonicalize(e)).length + 1;
    if (size > budget) break;
    budget -= size;
    sent.push(e);
  }
  if (!sent.length) throw new Error('invalid diagnostic entries');
  const rest = { ...head, entries: sent };
  const report: DiagReport = { ...rest, sig: await signer.sign(utf8(canonicalize(rest))) };
  const path = `${diagDir(signer.keyId)}/${id}.json`;
  await storage.writeNew(path, canonicalize(report));
  return { path, report, sent };
}

/**
 * Checks the fields and the signature of a report. `publicKeyOf` gives the public key (base64url)
 * of a key ID, or null if the key is not known. `keyId` is the key ID of the folder of the file:
 * a report in the folder of another key is not valid. `id`, if given, is the UUID of the file name:
 * a report under another name is not valid. Never throws, also if `publicKeyOf` throws.
 */
export async function verifyDiagReport(r: unknown, format: string, keyId: string, publicKeyOf: (keyId: string) => string | null, id?: string): Promise<boolean> {
  try {
    if (!isPlainObject(r)) return false;
    const x = r as unknown as DiagReport;
    const allowed = new Set(['format', 'v', 'id', 'authorKeyId', 'at', 'app', 'agent', 'entries', 'sig']);
    if (Object.keys(x).some((k) => !allowed.has(k))) return false;
    if (x.format !== format || x.v !== 1 || x.authorKeyId !== keyId || !isIso(x.at) || typeof x.sig !== 'string') return false;
    if (typeof x.id !== 'string' || diagFileTime(`${x.id}.json`) === null || (id !== undefined && x.id !== id)) return false;
    if (!strOk(x.app, DIAG_LIMITS.meta) || !strOk(x.agent, DIAG_LIMITS.meta)) return false;
    if (!Array.isArray(x.entries) || !x.entries.length || x.entries.length > DIAG_LIMITS.entries || !x.entries.every(isDiagEntry)) return false;
    const pk = publicKeyOf(keyId);
    if (pk === null) return false;
    const { sig, ...rest } = x;
    return await verifyBytes(await importPublicKey(pk), sig, utf8(canonicalize(rest)));
  } catch {
    return false;
  }
}

/**
 * 1 report file, or 1 folder of a key that the app does not know. `report` is null if the file
 * is not valid; `problem` then gives the reason.
 */
export interface DiagFile {
  /** The path of the file, or of the folder for `unknown-key`. */
  path: string;
  authorKeyId: string;
  /** The time of the file name (UUIDv7), or null for the folder of an unknown key. */
  time: string | null;
  report: DiagReport | null;
  problem?: 'unreadable' | 'invalid' | 'unknown-key';
}

export interface DiagListOptions {
  /** Do not read files whose name time is before this ISO time. */
  since?: string;
  /** The current time of the reader (default: the clock). Names later than now + 1 day are ignored. */
  now?: Date;
  /** At most this number of files (default 2000), the newest first. */
  maxFiles?: number;
  /** At most this number of files of 1 key (default 500): 1 folder cannot use all of maxFiles. */
  maxFilesPerKey?: number;
  /**
   * Start no new read after this number of bytes in total (default 64 MiB). 16 reads run at the
   * same time, so the total can be larger by up to 16 files (16 × DIAG_LIMITS.fileBytes).
   */
  maxTotalBytes?: number;
}

/**
 * Reads the reports in diag/. Returns null if the adapter gives null for diag/ (the folder does not
 * exist or is not readable). An exception of the adapter for diag/ goes to the caller.
 * - Reads only folders with a valid key ID and files with a valid UUIDv7 name. The folder of a key
 *   that `publicKeyOf` does not know gives 1 `unknown-key` item: its files are not listed.
 * - Ignores names whose time is before `since` or more than 1 day after `now`. Thus old files cost
 *   only the listing, and invented future names cannot hide the real reports.
 * - Reads the newest files first, within maxFiles, maxFilesPerKey and maxTotalBytes. `truncated`
 *   is true if a limit stopped the reads.
 * - A file that is larger than DIAG_LIMITS.fileBytes, not readable or not valid JSON gives
 *   `unreadable`. A file with a bad field, a bad signature or another name than its `id` gives
 *   `invalid`. An error of the listing of 1 key folder gives 1 `unreadable` item for the folder.
 * The files are sorted by time, the newest first, then by path. The unknown-key items come last.
 */
export async function listDiagReports(
  storage: Storage,
  format: string,
  publicKeyOf: (keyId: string) => string | null,
  opts: DiagListOptions = {},
): Promise<{ files: DiagFile[]; truncated: boolean } | null> {
  const authors = await storage.list(DIAG_DIR);
  if (authors === null) return null;
  const known = (k: string) => {
    try {
      return publicKeyOf(k) !== null;
    } catch {
      return false;
    }
  };
  const nowMs = opts.now?.getTime();
  const maxMs = (Number.isFinite(nowMs) ? (nowMs as number) : Date.now()) + DIAG_FUTURE_TOLERANCE_MS;
  const sinceMs = opts.since === undefined ? -Infinity : Date.parse(opts.since);
  const perKey = opts.maxFilesPerKey ?? 500;
  const found: { path: string; keyId: string; time: string; id: string }[] = [];
  const other: DiagFile[] = [];
  let truncated = false;
  for (const a of [...authors].sort((x, y) => (x.name < y.name ? -1 : 1))) {
    if (a.kind !== 'dir' || !KEY_ID_RE.test(a.name)) continue;
    const dir = diagDir(a.name);
    if (!known(a.name)) {
      other.push({ path: dir, authorKeyId: a.name, time: null, report: null, problem: 'unknown-key' });
      continue;
    }
    let files;
    try {
      files = (await storage.list(dir)) ?? [];
    } catch {
      other.push({ path: dir, authorKeyId: a.name, time: null, report: null, problem: 'unreadable' });
      continue;
    }
    const mine: typeof found = [];
    for (const f of files) {
      if (f.kind !== 'file') continue;
      const time = diagFileTime(f.name);
      const ms = time === null ? NaN : Date.parse(time);
      if (time === null || !(ms <= maxMs) || ms < sinceMs) continue;
      mine.push({ path: `${dir}/${f.name}`, keyId: a.name, time, id: f.name.slice(0, -5) });
    }
    mine.sort((x, y) => (x.time === y.time ? (x.path < y.path ? -1 : 1) : x.time < y.time ? 1 : -1));
    if (mine.length > perKey) truncated = true;
    found.push(...mine.slice(0, perKey));
  }
  found.sort((x, y) => (x.time === y.time ? (x.path < y.path ? -1 : 1) : x.time < y.time ? 1 : -1));
  const max = opts.maxFiles ?? 2000;
  if (found.length > max) truncated = true;
  const chosen = found.slice(0, max);
  const results: (DiagFile | undefined)[] = new Array(chosen.length);
  let budget = opts.maxTotalBytes ?? 64 * 1024 * 1024;
  let next = 0;
  const worker = async () => {
    while (next < chosen.length && budget > 0) {
      const i = next++;
      const f = chosen[i];
      const base = { path: f.path, authorKeyId: f.keyId, time: f.time };
      let data: unknown;
      try {
        const raw = await storage.read(f.path, { maxBytes: DIAG_LIMITS.fileBytes });
        if (raw === null) throw new Error('not readable');
        budget -= utf8(raw).length;
        data = JSON.parse(raw);
      } catch {
        results[i] = { ...base, report: null, problem: 'unreadable' };
        continue;
      }
      results[i] = (await verifyDiagReport(data, format, f.keyId, publicKeyOf, f.id)) ? { ...base, report: data as DiagReport } : { ...base, report: null, problem: 'invalid' };
    }
  };
  await Promise.all(Array.from({ length: Math.min(16, chosen.length) }, worker));
  const files = results.filter((x): x is DiagFile => x !== undefined);
  if (files.length < chosen.length) truncated = true;
  return { files: [...files, ...other], truncated };
}
