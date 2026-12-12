// SPDX-License-Identifier: MIT
// Copyright 2026, Lukáš Czerner <lukas@czerner.cz>
// Error reports (src/diag.ts). Synthetic data only.
import { canonicalize } from '../../src/canonical';
import { generateSigningKey, signBytes } from '../../src/crypto';
import {
  DIAG_LIMITS, DIAG_MAX_COUNT, DiagOutbox, diagEntry, diagFileTime, isDiagEntry, listDiagReports, memoryKeyValueStore, verifyDiagReport, writeDiagReport,
  type DiagEntry, type KeyValueStore,
} from '../../src/diag';
import { utf8 } from '../../src/encoding';
import { uuidv7 } from '../../src/ids';
import { MemoryStorage } from '../../src/storage/memory';
import { WriteError } from '../../src/storage/types';

const T0 = new Date('2026-12-12T10:00:00.000Z');
const at = (s: number) => new Date(T0.getTime() + s * 1000);
const FORMAT = 'app-diag';
const META = { app: 'app 1.0', agent: 'test' };

async function key() {
  const k = await generateSigningKey();
  return { k, signer: { keyId: k.keyId, sign: (b: Uint8Array) => signBytes(k.privateKey, b) } };
}

describe('diagEntry', () => {
  it('takes the name, the message and the stack of an error, and step and path of a WriteError', () => {
    const e = new WriteError('data/ops/k/0000000001.json', 'close', new DOMException('busy', 'NoModificationAllowedError'));
    const d = diagEntry('write', e, { scope: 'data', opType: 'AddNote' }, T0);
    expect(d).toMatchObject({
      kind: 'write',
      name: 'WriteError',
      message: 'close failed for data/ops/k/0000000001.json: NoModificationAllowedError: busy',
      ctx: { step: 'close', path: 'data/ops/k/0000000001.json', scope: 'data', opType: 'AddNote' },
      count: 1,
      first: '2026-12-12T10:00:00.000Z',
      last: '2026-12-12T10:00:00.000Z',
    });
    expect(typeof d.stack).toBe('string');
    expect(isDiagEntry(d)).toBe(true);
  });

  it('accepts any value, cuts long fields, refuses bad kinds and context keys, and never throws', () => {
    expect(diagEntry('x', 'text', {}, T0)).toMatchObject({ name: '', message: 'text' });
    expect(diagEntry('x', null, {}, T0).message).toBe('null');
    const hostile = { get name(): string { throw new Error('no'); } };
    expect(() => diagEntry('x', hostile, {}, T0)).not.toThrow();
    const long = diagEntry('Bad Kind', new Error('m'.repeat(5000)), { 'bad key': 'x', ok: 'v'.repeat(900), __proto__x: 'y' }, T0);
    expect(long.kind).toBe('other');
    expect(long.message.length).toBe(DIAG_LIMITS.message);
    expect(long.ctx).toEqual({ ok: 'v'.repeat(DIAG_LIMITS.ctxValue - 1) + '…' });
    expect(isDiagEntry(long)).toBe(true);
  });
});

describe('isDiagEntry', () => {
  it('refuses entries that break a limit or have extra fields', () => {
    const ok = diagEntry('scan', new Error('x'), {}, T0);
    expect(isDiagEntry(ok)).toBe(true);
    for (const bad of [
      { ...ok, extra: 1 },
      { ...ok, count: 0 },
      { ...ok, count: 1.5 },
      { ...ok, count: DIAG_MAX_COUNT + 1 },
      { ...ok, first: 'yesterday' },
      { ...ok, first: at(5).toISOString(), last: T0.toISOString() },
      { ...ok, message: 'm'.repeat(DIAG_LIMITS.message + 1) },
      { ...ok, ctx: { a: 1 } },
      { ...ok, ctx: Object.fromEntries(Array.from({ length: DIAG_LIMITS.ctxKeys + 1 }, (_, i) => [`k${i}`, 'v'])) },
      { ...ok, kind: 'Bad' },
      null,
      [],
    ])
      expect(isDiagEntry(bad)).toBe(false);
  });
});

describe('DiagOutbox', () => {
  it('merges the same error into 1 entry with a count and the context of the last time', () => {
    const box = new DiagOutbox(memoryKeyValueStore(), 'k');
    for (let i = 0; i < 240; i++) box.add(diagEntry('scan', new Error('offline'), { n: String(i) }, at(i * 15)));
    box.add(diagEntry('write', new Error('offline'), {}, at(1)));
    const l = box.entries();
    expect(l).toHaveLength(2);
    expect(l[0]).toMatchObject({ kind: 'scan', count: 240, first: at(0).toISOString(), last: at(239 * 15).toISOString(), ctx: { n: '239' } });
    expect(l[1]).toMatchObject({ kind: 'write', count: 1 });
  });

  it('keeps at most DIAG_LIMITS.entries entries and removes the entry with the oldest last time', () => {
    const box = new DiagOutbox(memoryKeyValueStore(), 'k');
    for (let i = 0; i <= DIAG_LIMITS.entries; i++) box.add(diagEntry('x', new Error(`e${i}`), {}, at(i)));
    const l = box.entries();
    expect(l).toHaveLength(DIAG_LIMITS.entries);
    expect(l[0].message).toBe('e1');
  });

  it('ack() removes the sent entries and keeps the counts that came after the snapshot', () => {
    const box = new DiagOutbox(memoryKeyValueStore(), 'k');
    box.add(diagEntry('scan', new Error('a'), {}, at(0)));
    box.add(diagEntry('scan', new Error('b'), {}, at(1)));
    const sent = box.entries();
    box.add(diagEntry('scan', new Error('a'), {}, at(2)));
    box.add(diagEntry('scan', new Error('c'), {}, at(3)));
    box.ack(sent);
    expect(box.entries().map((e) => [e.message, e.count])).toEqual([
      ['a', 1],
      ['c', 1],
    ]);
    box.ack(box.entries());
    expect(box.size).toBe(0);
  });

  it('a broken value gives an empty outbox; an error of the store never goes to the caller', () => {
    const store = memoryKeyValueStore();
    for (const bad of ['{', 'null', '{"a":1}', JSON.stringify([null, { kind: 'x' }])]) {
      store.setItem('k', bad);
      expect(new DiagOutbox(store, 'k').entries()).toEqual([]);
    }
    const broken: KeyValueStore = {
      getItem: () => {
        throw new DOMException('denied', 'SecurityError');
      },
      setItem: () => {
        throw new DOMException('full', 'QuotaExceededError');
      },
      removeItem: () => {
        throw new DOMException('denied', 'SecurityError');
      },
    };
    const box = new DiagOutbox(broken, 'k');
    expect(() => box.add(diagEntry('x', new Error('e'), {}, T0))).not.toThrow();
    expect(() => box.ack([])).not.toThrow();
    expect(box.entries()).toEqual([]);
  });
});

describe('report files', () => {
  it('writes a signed report that the reader verifies, and lists it with the time of its name', async () => {
    const { k, signer } = await key();
    const s = new MemoryStorage();
    const entries = [diagEntry('write', new Error('e'), { scope: 'data' }, T0)];
    const { path, report } = await writeDiagReport(s, signer, FORMAT, META, entries, at(10));
    expect(path).toMatch(new RegExp(`^diag/${k.keyId}/[0-9a-f-]{36}\\.json$`));
    expect(diagFileTime(path.split('/')[2])).toBe(at(10).toISOString());
    const known = (id: string) => (id === k.keyId ? k.publicKey : null);
    expect(await verifyDiagReport(report, FORMAT, k.keyId, known)).toBe(true);
    expect(await verifyDiagReport(report, 'other-diag', k.keyId, known)).toBe(false);
    const list = await listDiagReports(s, FORMAT, known, { now: at(10) });
    expect(list).toEqual({ files: [{ path, authorKeyId: k.keyId, time: at(10).toISOString(), report }], truncated: false });
    expect(report.id).toBe(path.split('/')[2].slice(0, -5));
  });

  it('refuses empty or bad entries before the write', async () => {
    const { signer } = await key();
    const s = new MemoryStorage();
    await expect(writeDiagReport(s, signer, FORMAT, META, [], T0)).rejects.toThrow('invalid diagnostic entries');
    await expect(writeDiagReport(s, signer, FORMAT, META, [{ kind: 'x' } as DiagEntry], T0)).rejects.toThrow('invalid diagnostic entries');
    expect(await s.list('diag')).toBeNull();
  });

  it('the reader marks forged, broken, misplaced and unknown files, and never throws', async () => {
    const a = await key();
    const b = await key();
    const s = new MemoryStorage();
    const entries = [diagEntry('scan', new Error('e'), {}, T0)];
    const { report } = await writeDiagReport(s, a.signer, FORMAT, META, entries, at(1));
    const name = (n: number) => `${uuidv7(at(n).getTime())}.json`;
    // A changed message: the signature does not match.
    await s.writeNew(`diag/${a.k.keyId}/${name(2)}`, JSON.stringify({ ...report, entries: [{ ...entries[0], message: 'forged' }] }));
    // The report of a in the folder of b.
    await s.writeNew(`diag/${b.k.keyId}/${name(3)}`, JSON.stringify(report));
    // An empty file after a failed write.
    await s.writeNew(`diag/${a.k.keyId}/${name(4)}`, '');
    // A key that the app does not know: its folder gives 1 item, its files are not listed.
    const c = await key();
    await writeDiagReport(s, c.signer, FORMAT, META, entries, at(5));
    // A copy of the valid report under a new name.
    await s.writeNew(`diag/${a.k.keyId}/${name(6)}`, JSON.stringify(report));
    // Names and folders that the reader ignores.
    await s.writeNew(`diag/${a.k.keyId}/notes.txt`, 'x');
    await s.writeNew('diag/not-a-key/x.json', 'x');
    await s.writeNew(`diag/${a.k.keyId}/${uuidv7(at(0).getTime()).replace(/-7/, '-4')}.json`, 'x');
    const known = (id: string) => (id === a.k.keyId ? a.k.publicKey : id === b.k.keyId ? b.k.publicKey : null);
    const list = (await listDiagReports(s, FORMAT, known, { now: at(10) }))!.files;
    expect(list.map((f) => [f.time, f.problem ?? 'ok'])).toEqual([
      [at(6).toISOString(), 'invalid'],
      [at(4).toISOString(), 'unreadable'],
      [at(3).toISOString(), 'invalid'],
      [at(2).toISOString(), 'invalid'],
      [at(1).toISOString(), 'ok'],
      [null, 'unknown-key'],
    ]);
    expect(list[5].path).toBe(`diag/${c.k.keyId}`);
  });

  it('since and maxFiles limit the files that the reader reads; a missing folder gives null', async () => {
    const { k, signer } = await key();
    const s = new MemoryStorage();
    expect(await listDiagReports(s, FORMAT, () => null)).toBeNull();
    for (let i = 0; i < 5; i++) await writeDiagReport(s, signer, FORMAT, META, [diagEntry('x', new Error(`e${i}`), {}, at(i))], at(i));
    const known = (id: string) => (id === k.keyId ? k.publicKey : null);
    const msgs = (r: Awaited<ReturnType<typeof listDiagReports>>) => r!.files.map((f) => f.report!.entries[0].message);
    const since = await listDiagReports(s, FORMAT, known, { since: at(3).toISOString(), now: at(9) });
    expect([msgs(since), since!.truncated]).toEqual([['e4', 'e3'], false]);
    const max = await listDiagReports(s, FORMAT, known, { maxFiles: 2, now: at(9) });
    expect([msgs(max), max!.truncated]).toEqual([['e4', 'e3'], true]);
    for (let i = 5; i < 25; i++) await writeDiagReport(s, signer, FORMAT, META, [diagEntry('x', new Error(`e${i}`), {}, at(i))], at(i));
    const bytes = await listDiagReports(s, FORMAT, known, { maxTotalBytes: 1, now: at(30) });
    expect(bytes!.truncated).toBe(true);
    expect(bytes!.files.length).toBeLessThanOrEqual(16);
  });

  it('a report with an extra field or a too large file is not valid', async () => {
    const { k, signer } = await key();
    const s = new MemoryStorage();
    const { report } = await writeDiagReport(s, signer, FORMAT, META, [diagEntry('x', new Error('e'), {}, T0)], T0);
    const known = (id: string) => (id === k.keyId ? k.publicKey : null);
    const { sig: _sig, ...rest } = report;
    const extra = { ...rest, extra: 1 };
    const signed = { ...extra, sig: await signer.sign(utf8(canonicalize(extra))) };
    expect(await verifyDiagReport(signed, FORMAT, k.keyId, known)).toBe(false);
    await s.writeNew(`diag/${k.keyId}/${uuidv7(at(9).getTime())}.json`, ' '.repeat(DIAG_LIMITS.fileBytes + 1));
    expect((await listDiagReports(s, FORMAT, known, { now: at(9) }))!.files[0].problem).toBe('unreadable');
  });
});

describe('review findings', () => {
  const big = (i: number) => diagEntry('x', Object.assign(new Error(`${i} ` + 'é'.repeat(1990)), { stack: 'at f\n'.repeat(800) }), { a: 'v'.repeat(500), b: 'w'.repeat(500) }, at(i));

  it('a full outbox of maximum-size entries fits into 1 report, and the report takes all of them', async () => {
    const box = new DiagOutbox(memoryKeyValueStore(), 'k');
    for (let i = 0; i < DIAG_LIMITS.entries; i++) box.add(big(i));
    const l = box.entries();
    expect(new TextEncoder().encode(JSON.stringify(l)).length).toBeLessThanOrEqual(DIAG_LIMITS.outboxBytes);
    expect(l[l.length - 1].message.startsWith(`${DIAG_LIMITS.entries - 1} `)).toBe(true);
    const { signer } = await key();
    const r = await writeDiagReport(new MemoryStorage(), signer, FORMAT, META, l, T0);
    expect(r.sent).toHaveLength(l.length);
    box.ack(r.sent);
    expect(box.size).toBe(0);
  });

  it('writeDiagReport() sends the longest prefix that fits into a file', async () => {
    const { signer } = await key();
    const many = Array.from({ length: DIAG_LIMITS.entries }, (_, i) => big(i));
    const r = await writeDiagReport(new MemoryStorage(), signer, FORMAT, META, many, T0);
    expect(r.sent.length).toBeLessThan(many.length);
    expect(new TextEncoder().encode(canonicalize(r.report)).length).toBeLessThanOrEqual(DIAG_LIMITS.fileBytes);
  });

  it('names in the far future do not hide the real reports, and 1 key folder has a quota', async () => {
    const { k, signer } = await key();
    const s = new MemoryStorage();
    await writeDiagReport(s, signer, FORMAT, META, [diagEntry('x', new Error('real'), {}, T0)], T0);
    for (let i = 0; i < 5; i++) await s.writeNew(`diag/${k.keyId}/${uuidv7(Date.UTC(9000, 0, 1) + i)}.json`, 'x');
    const known = (id: string) => (id === k.keyId ? k.publicKey : null);
    const r = (await listDiagReports(s, FORMAT, known, { now: at(60), maxFiles: 2 }))!;
    expect(r.files.map((f) => f.problem ?? f.report!.entries[0].message)).toEqual(['real']);
    for (let i = 1; i <= 3; i++) await s.writeNew(`diag/${k.keyId}/${uuidv7(at(i).getTime())}.json`, 'x');
    const q = (await listDiagReports(s, FORMAT, known, { now: at(60), maxFilesPerKey: 2 }))!;
    expect([q.files.length, q.truncated]).toEqual([2, true]);
  });

  it('diagEntry() never throws: hostile context, invalid date, kind that is not a string', () => {
    const getter = Object.defineProperty({}, 'a', { enumerable: true, get: () => { throw new Error('no'); } });
    const proxy = new Proxy({}, { ownKeys: () => { throw new Error('no'); } });
    expect(() => diagEntry('x', new Error('e'), getter as Record<string, string>, T0)).not.toThrow();
    expect(() => diagEntry('x', new Error('e'), proxy as Record<string, string>, T0)).not.toThrow();
    const d = diagEntry('x', new Error('e'), {}, new Date(NaN));
    expect(d.first).toBe('1970-01-01T00:00:00.000Z');
    expect(diagEntry(Symbol('s') as unknown as string, new Error('e'), {}, T0).kind).toBe('other');
    expect(isDiagEntry(d)).toBe(true);
  });

  it('ack() keeps a new time after an eviction and a new addition, and after a clock that moved back', () => {
    const box = new DiagOutbox(memoryKeyValueStore(), 'k');
    for (let i = 0; i < 5; i++) box.add(diagEntry('x', new Error('E'), {}, at(i)));
    const sent = box.entries();
    for (let i = 0; i < DIAG_LIMITS.entries; i++) box.add(diagEntry('x', new Error(`o${i}`), {}, at(10 + i)));
    box.add(diagEntry('x', new Error('E'), {}, at(1000)));
    box.ack(sent);
    expect(box.entries().find((e) => e.message === 'E')).toMatchObject({ count: 1, last: at(1000).toISOString() });

    const b2 = new DiagOutbox(memoryKeyValueStore(), 'k');
    b2.add(diagEntry('x', new Error('E'), {}, at(100)));
    const s2 = b2.entries();
    b2.add(diagEntry('x', new Error('E'), {}, at(50))); // the clock moved back
    b2.ack(s2);
    const left = b2.entries();
    expect(left).toHaveLength(1);
    expect(isDiagEntry(left[0])).toBe(true);
  });

  it('ack() keeps all counts of an entry that was removed and added again during a write', () => {
    const box = new DiagOutbox(memoryKeyValueStore(), 'k');
    for (let i = 0; i < 5; i++) box.add(diagEntry('x', new Error('E'), {}, at(i)));
    const sent = box.entries();
    for (let i = 0; i < DIAG_LIMITS.entries; i++) box.add(diagEntry('x', new Error(`o${i}`), {}, at(10 + i)));
    for (let i = 0; i < 3; i++) box.add(diagEntry('x', new Error('E'), {}, at(1000 + i)));
    box.ack(sent);
    expect(box.entries().find((e) => e.message === 'E')?.count).toBe(3);
  });

  it('an invalid now uses the clock', async () => {
    const { k, signer } = await key();
    const s = new MemoryStorage();
    await writeDiagReport(s, signer, FORMAT, META, [diagEntry('x', new Error('e'), {}, new Date())], new Date());
    const r = await listDiagReports(s, FORMAT, (id) => (id === k.keyId ? k.publicKey : null), { now: new Date(NaN) });
    expect(r!.files).toHaveLength(1);
  });

  it('an exception of publicKeyOf or of the listing of 1 folder does not reject the call', async () => {
    const a = await key();
    const s = new MemoryStorage();
    await writeDiagReport(s, a.signer, FORMAT, META, [diagEntry('x', new Error('e'), {}, T0)], T0);
    const throwing = () => {
      throw new Error('no');
    };
    const r = (await listDiagReports(s, FORMAT, throwing, { now: at(1) }))!;
    expect(r.files.map((f) => f.problem)).toEqual(['unknown-key']);
    const failing = Object.assign(Object.create(s), { list: (d: string) => (d === 'diag' ? s.list(d) : Promise.reject(new Error('io'))) });
    const known = (id: string) => (id === a.k.keyId ? a.k.publicKey : null);
    expect((await listDiagReports(failing, FORMAT, known, { now: at(1) }))!.files.map((f) => f.problem)).toEqual(['unreadable']);
  });
});
