// SPDX-License-Identifier: MIT
// Copyright 2026, Lukáš Czerner <lukas@czerner.cz>
// Storage abstraction. Paths are relative to the shared root and use "/".
// Adapters: File System Access (browser), Node fs and in-memory (tests, simulation).

export interface DirEntry {
  name: string;
  kind: 'file' | 'dir';
}

export class FileExistsError extends Error {
  constructor(path: string) {
    super(`file exists: ${path}`);
  }
}

/**
 * The step of `writeNew()` or `writeNewBytes()` that failed:
 * - `create-folder`: the adapter could not create a parent folder. `path` is the path of the file.
 *   No file stays. Parent folders that the adapter created before the failure can stay.
 * - `create`: the adapter could not create the empty file.
 * - `open-writable`: the empty file exists, but the adapter could not open it for the write (browser only).
 * - `write`: the adapter could not write the data.
 * - `close`: the adapter could not close the file. In the browser, close() moves the swap
 *   file over the target. In Node, the content can be complete.
 */
export type WriteStep = 'create-folder' | 'create' | 'open-writable' | 'write' | 'close';

/**
 * Gives the cause text of a WriteError. Never throws. The rules:
 * - If the cause is an object or a function with a string `name` or a string `message` (for example an
 *   Error or a DOMException), the text is "<name>: <message>". The text does not include
 *   a part that is empty or that is not a string.
 * - Else the text is the text of the value (String()).
 * - If the text is empty, or if the function cannot get the text, the text is "unknown error".
 */
function describeCause(cause: unknown): string {
  try {
    let text: string;
    const { name, message } = (typeof cause === 'object' && cause !== null) || typeof cause === 'function' ? (cause as { name?: unknown; message?: unknown }) : {};
    if (typeof name === 'string' || typeof message === 'string') {
      text = [name, message].filter((p): p is string => typeof p === 'string' && p !== '').join(': ');
    } else {
      text = String(cause);
    }
    return text || 'unknown error';
  } catch {
    return 'unknown error';
  }
}

/**
 * A step of a write failed. `cause` is the original error. An empty or partial file can stay
 * at `path` (see `Storage.writeNew()`). The adapters FsaStorage and NodeFsStorage throw it.
 * A file that exists gives FileExistsError, not WriteError.
 */
export class WriteError extends Error {
  override readonly name = 'WriteError';
  constructor(
    readonly path: string,
    readonly step: WriteStep,
    override readonly cause: unknown,
  ) {
    super(`${step} failed for ${path}: ${describeCause(cause)}`, { cause });
  }
}

/** The file has more bytes than `ReadOptions.maxBytes`. The adapter did not read its content. */
export class FileTooLargeError extends Error {
  constructor(
    readonly path: string,
    readonly maxBytes: number,
  ) {
    super(`file is larger than ${maxBytes} bytes: ${path}`);
  }
}

export interface ReadOptions {
  /**
   * The maximum size of the file in bytes. If the file is larger, the adapter throws
   * FileTooLargeError and does not read the content into memory.
   */
  maxBytes?: number;
}

/** Throws RangeError if the caller gives `v` and `v` is not a non-negative safe integer (for example NaN, -1 or 1.5). */
export function checkMaxBytes(v: number | undefined): void {
  if (v !== undefined && !(Number.isSafeInteger(v) && v >= 0)) throw new RangeError(`invalid maxBytes: ${v}`);
}

/**
 * Throws for a path that can leave the shared root: an empty segment, ".", "..",
 * a backslash, a drive letter or a leading "/".
 */
export function checkPath(path: string): void {
  if (path === '') return;
  const parts = path.split('/');
  if (parts.some((p) => p === '' || p === '.' || p === '..' || p.includes('\\') || p.includes(':'))) throw new Error(`invalid storage path: ${path}`);
}

export interface Storage {
  /** Lists a folder. Returns null if the folder does not exist or is not readable. */
  list(dir: string): Promise<DirEntry[] | null>;
  /** Reads a text file. Returns null if it does not exist or is not readable. See ReadOptions. */
  read(path: string, opts?: ReadOptions): Promise<string | null>;
  /**
   * Creates a NEW file with this content, and the parent folders if necessary.
   * Throws FileExistsError if the file exists. Never overwrites.
   * If a step of the write fails, FsaStorage and NodeFsStorage throw WriteError.
   * If the write fails, an empty or partial file can stay. The adapter does not delete it.
   * Thus FileExistsError does not mean that the content is complete. The caller of a fixed
   * path (for example the trust root or a blob) must read the file and check its content.
   */
  writeNew(path: string, data: string): Promise<void>;
  /** Reads a binary file. Returns null if it does not exist or is not readable. See ReadOptions. */
  readBytes(path: string, opts?: ReadOptions): Promise<Uint8Array | null>;
  /** Creates a NEW binary file. Throws FileExistsError if the file exists. The rules of writeNew() about a failed write apply. */
  writeNewBytes(path: string, data: Uint8Array): Promise<void>;
  /**
   * Deletes 1 file. Returns false if it did not exist.
   * Only for content-addressed blobs after an admin purge. Never use it for op,
   * checkpoint or trust-root files: they are immutable.
   */
  remove(path: string): Promise<boolean>;
}
