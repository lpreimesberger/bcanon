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

Phase 2 uses `compile --strip`, `project test --fuel --jobs` and callees that close capabilities.

## Open after phase 2

Small, and worked around:

- `(cap clock)` and `(cap mono)` have no `/2` close ([#88](https://github.com/lpreimesberger/Binaric/issues/88)). A program that hands them to a
  `spawn` has to return a sum of "spawned" or "the caps came back" from its entry, and a native program prints that sum: a failed start of
  `bcanon_relay` prints `(sum 1 (cap clock) (cap mono))` after its error.
- A task that waits for one of two things (a job or a time) has no native way to do so, as `chan_send_after` runs on the
  interpreter only. The relay did not need it in the end.
- `project check` and `cloud audit` refuse a `spawn` of a cell that returns capabilities, here `br_gate` with
  `(cap clock)` and `(cap mono)`, as a "signature mismatch" with `-> ([])` (still in 0.1+59, [#85](https://github.com/lpreimesberger/Binaric/issues/85)). `check`,
  `check --native`, `compile`, `project build` and `bundle verify` accept it. So CI does not run `project check`.

Not the compiler, but the specifications of the relay:

- They give the wrong signing input for Ed25519 messages ([#86](https://github.com/lpreimesberger/Binaric/issues/86)). The relay does as the compiler does.
- There is one file per `bundle_id`, so of two authors with the same roots only one is served the file that their record
  pins ([#87](https://github.com/lpreimesberger/Binaric/issues/87)).

## What worked well

- Effects decide the size: `bcanon_serve`, which has no crypto, is 135 KB (118 KB stripped).
- `check --native` was right each time, and native binaries take `--key-slot` directly.
- `fs_rename` replaces an existing file, which makes whole-file updates simple.
