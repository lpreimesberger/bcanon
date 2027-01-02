# bcanon

A federated Canon relay in pure Binaric, speaking `binaric-canon-relay/1`. Phases 1 and 2 of the federated Canon
(Refs #67). Five native programs work on one data directory:

- **`bcanon_serve`**: read-only HTTP/1.1 server. It has no key, no crypto and opens files read-only.
- **`bcanon_relay`**: the same, and takes submissions from the authors on an allowlist. Holds the relay key.
- **`bcanon_peer`**: pulls new items from other relays over HTTPS, under this relay's own allowlist. Holds the key.
- **`bcanon_ingest`**: offline admin tool. Adds a record, message or bundle, or takes one down. Holds the key.
- **`bcanon_waiting`**: lists, admits and drops what unknown signers sent, if they may wait. Needs the key to admit.

## Build and test

Needs `binaric` v0.31 (`0.1+56`) or later, for `compile --strip` and `project test --fuel`. The integration
tests need the CLI of v0.33 (`0.1+59`) or later.

```sh
./build.sh                     # the five programs, stripped, in dist/
./tests/offline.sh             # unit tests, golden vectors, verifier tests
./tests/integration_relay.sh   # ingest and serve: real fixtures, tampering, crash recovery
./tests/integration_phase2.sh  # submissions, takedowns, peering; about a minute
```

`tests/verifier` is a separate Rust program written from the wire format. It shares no code with Binaric and uses
another ML-DSA implementation (`ml-dsa`; the compiler uses `fips204`).

GitHub Actions (`.github/workflows/build.yml`) does the same on x86_64 and aarch64 for each pull request. A push to
`main` also publishes a release `0.1+N`: the tested binaries, and the bundle and its package record (`.pkg.json`, with
`seq` N), both signed with the secret `AUT_KEY`, whose public half is `keys/author.bpub.json`. The compiler version is pinned in `.github/actions/setup/action.yml`.

## Use relay 0x000

The first public relay is `https://r000.binariccanon.com`. Its key is [keys/r000.bpub.json](keys/r000.bpub.json), with the
fingerprint `88dd3271a704e7110c396bcad653982c43a977a179ab243546a3ce6c2cdd3207`. From a checkout of this repository:

```sh
binaric canon sync --relay https://r000.binariccanon.com --trust keys/r000.bpub.json
binaric canon search bcanon
```

To send it a package, made with `binaric pkg record`:

```sh
binaric canon submit --relay https://r000.binariccanon.com --trust keys/r000.bpub.json --record foo.pkg.json --bundle foo.bnr
```

If the relay does not know your key yet, the record waits for its operator, and the command ends with `HTTP status 202`.
Send both again once it is admitted. What is in the log stays there.

Releases of bcanon are not sent by the workflow, as log entries are permanent. Download `bcanon-0.1+N.bnr` and
`bcanon-0.1+N.pkg.json` from the release and submit them like this.

**Do not submit a release whose programs did not change.** Its `bundle_id` is then the one already in the log, but each
signing makes another file, and a relay keeps the one it has. It answers the new record with `409`. Relays up to `0.1+5` log
it, and then never have its file. Compare the `bundle_id` in both `.pkg.json` files first.

## Run a relay

```sh
binaric key create --slot relay --alg ml_dsa_87 --backend file://$PWD/relay.hex
K="--key-slot relay=file://$PWD/relay.hex"
mkdir -p data/in
dist/bcanon_ingest --fs-root data $K --binaric-end --init-empty
echo '{"format":"binaric-canon-allowlist/1","allowed_fps":["<sha256 of an author key>"]}' > data/allow.json
dist/bcanon_relay --fs-root data $K --binaric-end --listen 127.0.0.1:8080 --allowlist allow.json
```

Give `data/relay.bpub.json` to clients for `--trust`. Keep `--binaric-end` before the program's own arguments. Paths
in those arguments are relative to, and must be inside, the data directory.

`bcanon_relay` speaks plain HTTP: bind it to loopback, behind Caddy or nginx on port 443. The proxy can also send
`GET` and `HEAD` to a keyless `bcanon_serve` and only `POST /v1/submit/*` to the relay:

```sh
dist/bcanon_serve --fs-root data --binaric-end 127.0.0.1 8081 0    # last number: stop after n connections, 0 = never
```

Options of the relay: `--max-bundle-bytes` (4194304, at most 62914560), `--rate-limit-per-min` (60) and
`--allow-ed25519`. Relay, ingest and peer take `--allow-legacy-bundles`, see "What is accepted".

Offline, and to take something down:

```sh
dist/bcanon_ingest --fs-root data $K --binaric-end --kind record --file in/foo.pkg.json    # or msg, bundle
dist/bcanon_ingest --fs-root data $K --binaric-end --takedown --kind msg --id <64 hex> --reason "spam"
```

Pull from peers, once or every n seconds:

```sh
cat > data/peers.json <<'J'
{"format":"binaric-canon-peers/1","max_new_entries_per_sync":500,
 "peers":[{"url":"https://peer.example","pubkey_hex":"<5184 hex digits>"}]}
J
dist/bcanon_peer --fs-root data $K --binaric-end --peers peers.json --allowlist allow.json --once   # or --interval-secs 300
```

`--tls-ca <pem>`, before `--binaric-end`, trusts a private CA. `--once` exits 0 when every peer synced, 1 when one
failed or is in cooldown, 2 for a bad configuration.

Let unknown signers knock. With `--waiting-room`, relay and peer keep their messages, and the relay their packages, in a
private room until you decide, see [WAITING_ROOM.md](WAITING_ROOM.md):

```sh
N="--allow-keystore"    # instead of the key, which only admit needs
dist/bcanon_waiting --fs-root data $N --binaric-end list         # prints nothing when nothing waits, so cron stays quiet
dist/bcanon_waiting --fs-root data $N --binaric-end show <id>
dist/bcanon_waiting --fs-root data $N --binaric-end drop <id>
dist/bcanon_waiting --fs-root data $K --binaric-end admit <id>   # this item only
dist/bcanon_waiting --fs-root data $K --binaric-end admit <id> --allow allow.json   # and everything by its signer from now on
```

**Back up `v1/log/`**: if `head.json` is lost, nothing starts over at `seq` 1, as clients would see that as
equivocation.

## Upgrading from phase 1

- Ingest now locks `v1/.lock`, not `ingest.lock`. Do not run an old `bcanon_ingest` next to any of the new programs.
- A bundle is admitted once a record that names it is. That leaves a line in the marker `v1/expected-bundle/<bundle_id>`:
  the author's fingerprint and the record's `bundle_file_blake3`. Records from phase 1 have no marker: ingest them
  again, which adds nothing to the log but writes it.
- **The CLI writes `bundle_file_blake3` into records only from v0.33 on.** Bundles of older records are refused, unless
  relay, ingest or peer is started with `--allow-legacy-bundles`. CLIs before v0.33 take the signature of a record with
  the field for invalid.

## Behaviour worth knowing

Writing:

- Ingest, relay and peer take turns by a lock on `v1/.lock`, so they can run at the same time on one machine. It needs a
  file system with working `flock`.
- Each write first checks the head signature and the chunk chain. Files are replaced by rename and synced. The chunk
  comes before the head, so a crash in between leaves an entry that no head covers; it is never served, and the next
  write drops it. Killing any of the programs is safe.
- An item already in the log is a success that changes nothing, but its file is written again if missing or damaged.

What is accepted:

- ML-DSA-87 signers only, unless `--allow-ed25519`. Messages are `advisory` and `runtime_advisory` (1 MiB),
  `advisory_response` and `retract` (64 KiB); records are at most 256 KiB. Sealed messages are refused.
- Each kind of message has a fixed form, described in [MESSAGE_FORMS.md](MESSAGE_FORMS.md): known fields only, in compact
  JSON, each with its own limits. Relay, ingest and peer all check it. Whether a claim is true is for clients to decide.
- `note`, `review`, `vouch` and `mute_list` are no longer accepted. Those already in the log stay there and are served.
- **The `bundle_id` is `BLAKE3("binaric-bundle-v1" || ROOTS section)`**, as records carry it, and not the hash of the
  file. It covers only the roots, and so does the signature in a bundle, so the rest could be changed by anybody. Hence
  a bundle needs a valid signature by the author of an admitted record that names it, no invalid one and at most 16,
  and the file must have the BLAKE3 hash in that record (`bundle_file_blake3`).
- With `--allow-legacy-bundles` a record without that hash will do, and for ingest also no record at all. An altered
  copy can then take the place of the author's file, so submit to the relay before you publish elsewhere.
- Ed25519 counts for records, messages and bundles only with `--allow-ed25519`.
- Several authors may have a record for one bundle, each with a line in the marker (at most 64; later records are still
  logged, but do not let their file in). But there is one file per `bundle_id`, the first one admitted: clients that
  check `bundle_file_blake3` will refuse it for the record of any other author.
- A new record for another file of a bundle whose file is stored for an earlier record by the same author is a `409`, also
  for ingest and `bcanon_waiting admit`: signing again makes another file, and that one could never be stored. Records from
  peers and by other authors are still logged.
- No record replaces a damaged marker, as other authors' lines may be in it. Restore it, or remove it and ingest the
  records of that bundle again.
- A record's `mirrors` are not covered by its signature. They are stored as given.
- The SPDX expression of a record is not parsed. Escaped surrogate pairs (`\ud83d\ude00`) are refused; the same
  character as plain UTF-8 is fine.

Submissions:

- The checks run cheapest first, with the signature last. So a badly signed copy of an item in the log is a `200`
  duplicate, and one of an item taken down is a `410`.
- A damaged envelope or an unknown kind of message is a `400`. A whole envelope whose payload breaks the form of its kind
  is a `422`, and the error names the kind, the field and the rule. The form is checked before the allowlist.
- The allowlist is read for each submission, so an edit counts at once. If it cannot be read, the answer is 500.
- The rate limit has fixed windows of 60 s. It counts requests by address, once their head is in order, and validly
  signed records and messages by author. For a proxy on the same host the address is the last `X-Forwarded-For` entry,
  so the proxy must set or append that header. After 4096 clients in one window, new ones get 429. IPv6 addresses
  are not grouped by network. The waiting room does group them.
- At most 256 connections are served at once, each with its body in memory, and a stalled one is dropped after 10 s.
  Limit connections per address in the proxy.

The waiting room, off unless `--waiting-room`:

- What waits is not in the log, not served and not passed on. The sender gets a `202`, and hears what became of it by sending
  it again. Bundles never wait, nor do packages from peers.
- At most 256 messages and 64 packages wait, 5 and 2 from one network, for 45 days. So the proxy must set
  `X-Forwarded-For`, or all strangers count as one.
- A full room does not affect known signers, and does not stop a sync: what a peer has for it is then skipped for good.
- `waiting/` has the addresses of senders in its file names. They are deleted with the item.

Takedowns:

- The object is deleted, and its receipt is served with `410` by both servers. The log is not touched. A receipt is
  final: caches may keep it for ever, and a second takedown does not change it.
- They are local. A peer's `410` never deletes anything here.

Peering:

- A rollback, two heads for one `seq`, a rewritten chunk or a forged receipt stops that peer for 24 h, with
  `HARD BREAKER` in the output. After three errors in a row of another kind it waits 60 s, then twice as long each
  time, up to an hour. The state is in `v1/peer-state/`.
- An item that the peer lists but does not serve, or serves damaged, is tried again at each sync, for at most 256 items.
- A message that breaks its form, or is of a kind no longer accepted, is refused once: it is not tried again and does not
  count against the peer, as an honest relay may still serve it from before these rules.
- The time to read an answer grows with the square of its size, so do not raise `--max-bundle-bytes` far.

## Layout

`lib/bcanon_head` head, chunk and receipt formats, `lib/bcanon_ingest` storing and log, `lib/bcanon_admit` rules for
submitted and pulled items, `lib/bcanon_wait` the waiting room, `lib/bcanon_waiting` its tool, `lib/bcanon_serve`,
`lib/bcanon_relay`, `lib/bcanon_peer`, `bin` entry points. `lib/vendor_*` are unchanged MIT-licensed copies: JSON
walking cells from binaric-topos, the JSON validator from binaric-json.

MIT, see [LICENSE](LICENSE).
