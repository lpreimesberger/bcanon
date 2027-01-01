# Binaric findings

Met while building this on `binaric 0.1+DEV` (`9ef33d4`), and checked again on v0.30 (`3fccd30`) and v0.31
(`ca056fc`). No compiler file was changed.

## Solved in v0.30

| Finding | Now | Used here |
|---|---|---|
| No BLAKE3 operation | `blake3` | all ids and object hashes; the ten vendored cells are gone |
| No lock in `fs_*` | `fs_lock`, and exclusive create (`32`) | `bi_locked`; no outside `flock` needed |
| A rename could not be made durable | `fs_sync_dir` | `bi_put`, `bi_mkdirs` |
| No half-close on a connection | `conn_shutdown` | `bs_drain`; a refused upload sees the end at once, not after up to 1 s |
| `sign_mldsa87` has one fixed context | `sign_mldsa87_ctx` | not needed by the relay, which signs heads under `binaric-crypto-v1` |

v0.29 brought `canon sync --relay`, which reads this relay without changes on either side.

## Solved in v0.31

| Finding | Now |
|---|---|
| `project test` read `expect_bytes` only as hex | `expect_bytes_utf8` |
| `pkg record` did not say that the record key must have signed the bundle | the error names the key and the command to run |
| A `call` had to return every capability it was given | the callee may close it with a `/2` contract |
| `compile` could not strip | `compile --strip` (`bcanon_ingest`: 14.9 MB, 8.8 MB stripped) |

Nothing here uses these yet, so v0.30 is still enough to build. No finding is open.

## What worked well

- Effects decide the size: `bcanon_serve`, which has no crypto, is 130 KB (114 KB stripped).
- `check --native` was right each time, and native binaries take `--key-slot` directly.
- `fs_rename` replaces an existing file, which makes whole-file updates simple.
