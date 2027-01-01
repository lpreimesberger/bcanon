# bcanon

A read-only Canon relay in pure Binaric, speaking `binaric-canon-relay/1`. Phase 1 of the federated Canon
(Refs #67). Two native programs:

- **`bcanon_ingest`**: offline admin tool. Checks a package record, message or bundle, appends it to a hash-chained
  log and signs a new head with the relay's ML-DSA-87 key.
- **`bcanon_serve`**: HTTP/1.1 server for the resulting directory. It has no key, no crypto and opens files read-only.

## Build and test

Needs `binaric` v0.30 (`0.1+55`) or later, for `blake3`, `fs_lock`, `fs_sync_dir` and `conn_shutdown`.

```sh
./build.sh                     # dist/bcanon_ingest, dist/bcanon_serve (and .stripped copies)
./tests/offline.sh             # unit tests, golden head vectors, verifier tests
./tests/integration_relay.sh   # real fixtures, ingest, tampering, crash recovery, live HTTP
```

`tests/verifier` is a separate Rust program written from the wire format. It shares no code with Binaric and uses
another ML-DSA implementation (`ml-dsa`; the compiler uses `fips204`).

## Run a relay

```sh
binaric key create --slot relay --alg ml_dsa_87 --backend file://$PWD/relay.hex
ingest() { dist/bcanon_ingest --fs-root data --key-slot relay=file://$PWD/relay.hex --binaric-end "$@"; }
mkdir -p data/in
ingest --init-empty
ingest --kind record --file in/foo.pkg.json       # paths are relative to, and must be inside, the data directory
ingest --kind msg    --file in/retract.bmsg.json
ingest --kind bundle --file in/foo.bnr            # --max-bundle-bytes <n> raises the 4 MiB limit
dist/bcanon_serve --fs-root data --binaric-end 127.0.0.1 8080 0    # last number: stop after n connections, 0 = never
```

Give `data/relay.bpub.json` to clients for `--trust`. Keep `--binaric-end` before the program's own arguments. Put a
TLS proxy in front for public use.

Ingests may overlap: each holds a lock on `ingest.lock` in the data directory, and the next one waits, without a time
limit. Two at once could otherwise sign two different heads with the same `seq`, which clients treat as equivocation.
The lock only works between processes that share a file system with working `flock`. **Back up `v1/log/`**: if `head.json` is lost, ingest refuses to start over at
`seq` 1 for the same reason, as long as `relay.bpub.json` or the chunks are still there.

## Behaviour worth knowing

- Ingest checks the head signature and the whole chunk chain before its first write. An item already in the log is a
  success that changes nothing. Any error exits 1 with a message on stderr.
- Files are replaced by rename, and the file and its directory are synced before the next step. The chunk is written before the head, so a crash in between leaves an entry no head
  covers. The server never sends such an entry, and the next ingest drops it.
- Only ML-DSA-87 signers are accepted. Messages are `note`, `review`, `retract`, `vouch`, `mute_list` (64 KiB) and
  `advisory` (1 MiB); records are at most 256 KiB. The limits apply to the file as given.
- Not accepted, as the specification does not list them: the `advisory_response` and `runtime_advisory` kinds.
- Records are checked field by field, except that the SPDX expression is not parsed. Escaped surrogate pairs
  (`\ud83d\ude00`) are refused; the same character as plain UTF-8, as the CLI writes it, is fine.
- For bundles, the layout, every object hash and the `bundle_id` are checked, but not signatures. The `bundle_id`
  covers only the roots, so two valid files (signed and unsigned, say) can share one. The first is kept and the second
  refused, so run `binaric bundle verify` with the author's key before ingesting.
- A record's `mirrors` are not covered by its signature. They are stored as given, so check them too.
- Ingesting an item again also repairs its stored file if that is missing or damaged.
- The server answers one request per connection, runs at most 256 at once and gives each answer 30 s plus its size at
  64 KiB/s. One client can still hold many connections, so limit connections per address in the proxy.
- A client that reads the head just before an ingest and the tail chunk just after sees a hash mismatch, and has to
  fetch the head again.

## Layout

`lib/bcanon_head` head and chunk formats, `lib/bcanon_ingest`, `lib/bcanon_serve`, `bin` entry points.
`lib/vendor_*` are unchanged MIT-licensed copies: JSON walking cells from binaric-topos, the JSON validator
from binaric-json.

MIT, see [LICENSE](LICENSE).
