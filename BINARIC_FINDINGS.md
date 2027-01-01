# Binaric findings

Met while building this on `binaric 0.1+DEV` (`9ef33d4`), and checked again on v0.30 (`3fccd30`). No compiler file was
changed.

## Solved in v0.30

| Finding | Now | Used here |
|---|---|---|
| No BLAKE3 operation | `blake3` | all ids and object hashes; the ten vendored cells are gone |
| No lock in `fs_*` | `fs_lock`, and exclusive create (`32`) | `bi_locked`; no outside `flock` needed |
| A rename could not be made durable | `fs_sync_dir` | `bi_put`, `bi_mkdirs` |
| No half-close on a connection | `conn_shutdown` | `bs_drain`; a refused upload sees the end at once, not after up to 1 s |
| `sign_mldsa87` has one fixed context | `sign_mldsa87_ctx` | not needed by the relay, which signs heads under `binaric-crypto-v1` |

v0.29 brought `canon sync --relay`, which reads this relay without changes on either side.

## Smaller points, still open

- `project test` reads `expect_bytes` only as hex, while `args` also take UTF-8 text.
- `pkg record` with a bundle the record key has not signed says "bundle signature did not match any trusted public key",
  not that the record key must have signed it.
- A `call` must return every capability it is given, even when the callee closes it with a `/2` contract. Only `spawn` can
  hand one over for good. The error, "violates linear capability conservation", does not say so.
- `compile` has no option to strip. `bcanon_ingest` is 14.9 MB (8.8 MB stripped).

## What worked well

- Effects decide the size: `bcanon_serve`, which has no crypto, is 130 KB (114 KB stripped).
- `check --native` was right each time, and native binaries take `--key-slot` directly.
- `fs_rename` replaces an existing file, which makes whole-file updates simple.
