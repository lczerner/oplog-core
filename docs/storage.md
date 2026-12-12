# Storage

`Storage` (`src/storage/types.ts`) is the interface to the shared folder. The adapters are:

| Adapter | Import | Use |
|---|---|---|
| `FsaStorage` | `oplog-core` | Browser, File System Access API |
| `MemoryStorage` | `oplog-core` | Tests |
| `NodeFsStorage` | `oplog-core/node-fs` | Node only |

## Paths

Paths are relative to the shared root and use `/`. The adapters refuse empty segments, `.`, `..`, `\`, `:` and a leading `/`.

## Writes

- `writeNew()` and `writeNewBytes()` create a new file. They fail with `FileExistsError` if the file exists.
- `remove()` is only for content-addressed blobs.
- The browser adapter uses a Web Lock for each new file, so that 2 tabs cannot write the same file at the same time.

### Failed writes

A failed write can leave an empty or partial file. The adapters do not delete it, because a delete by path can remove the op of another writer.

- For op and checkpoint files, the engine skips such a file and the writer takes the next free number.
- For a file at a fixed path (trust root, enrollment request, blob `files/<sha256>`), nothing skips the file. A retry then gives `FileExistsError`, but the content can be incomplete. **The caller must read the file and check its content.**
- The Node adapter is not atomic for a reader: a reader can see a partial file while the write continues. The engine reads a file with a parse error again in a quick scan.

If a step of the write fails, `FsaStorage` and `NodeFsStorage` throw `WriteError`. An app can log its fields to find the cause:

| Field | Value |
|---|---|
| `name` | `'WriteError'` |
| `path` | The path of the file |
| `step` | `'create-folder'`, `'create'`, `'open-writable'` (browser only), `'write'` or `'close'` |
| `cause` | The original error |
| `message` | `<step> failed for <path>: <cause text>` |

The cause text has these rules:

- If the cause is an object or a function with a string `name` or a string `message` (for example an `Error` or a `DOMException`), the cause text is `<cause.name>: <cause.message>`. The cause text does not include a part that is empty or that is not a string.
- Else the cause text is the text of the value (`String(cause)`).
- If the cause text is empty, or if `WriteError` cannot get the text, the cause text is `unknown error`.

The steps:

- `create-folder`: the adapter could not create a parent folder. `path` is the path of the file, not of the folder. No file stays. Parent folders that the adapter created before the failure can stay.
- `create`: the adapter could not create the empty file.
- `open-writable`: the empty file exists, but the browser could not open its swap file (`createWritable()`).
- `write`: the adapter could not write the data. An empty or partial file stays.
- `close`: the adapter could not close the file. In the browser, `close()` moves the `.crswap` swap file over the target. A sync client or an antivirus that holds the file can cause this failure. In Node, the content can be complete.

A file that exists gives `FileExistsError`, not `WriteError`.

## Reads

- `read()` and `readBytes()` accept `{ maxBytes }`. The value must be a non-negative safe integer, or the adapter throws `RangeError`.
- If the file is larger, the adapter throws `FileTooLargeError` and does not read the content into memory.
- A file that does not exist, or a folder at the path, gives null.
- All adapters decode text as UTF-8 and remove a UTF-8 BOM.
