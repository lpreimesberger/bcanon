# The waiting room

**Status: built.** What is left is step 5 at the end, which is in Binaric.

A stranger should be able to report a bad package without knowing the operator, and without being able to flood the
relay. So a well-formed, validly signed message from an unknown signer waits in a private room until the operator admits
or drops it. Nothing in the room is in the log, served, or passed on to peers.

It is off unless the relay or peer is started with `--waiting-room`. Without it, unknown signers get `403`, as today.

## What may wait

| From | Messages (all four kinds) | Package records | Bundles |
|---|---|---|---|
| A submission | yes | yes | no |
| A peer's log | yes | no | no |

- **Bundles never wait.** They are large, and one is only accepted for a record that is already in the log. A new author
  sends the record, is admitted, and then sends the bundle.
- **Records from peers never wait.** A peer's log can hold thousands of packages by authors this relay did not choose.
  They would fill the room at once.
- A waiting message or record may be at most 256 KiB, also where a known signer may send 1 MiB.
- A record may not contain characters that drive a terminal or change the direction of text. Messages are kept clean of them
  by their forms.

## What a submitter sees

| Situation | Answer |
|---|---|
| Now waiting, or waiting already | `202` |
| In the log | `200`, as today |
| Dropped by the operator | `403`, "not accepted by this relay" |
| Larger than 256 KiB | `413` |
| A record with such characters | `422` |
| Too many waiting from this network | `429` |
| The room is full | `503`, with the advice to try another relay |

Sending the same thing again is how to ask what became of it. It needs no new endpoint and no account.

The `202` body is `{"status":"waiting","kind":...,"id":...,"error":"waiting for the operator of this relay"}`. The `error`
field is there for today's CLI, which takes any status it does not know for a failure and prints that field. The CLI
should learn `202` later.

## Order of checks for a submission

1. Head, size, and rate by address, as today.
2. Envelope and [form](MESSAGE_FORMS.md), or the record's own rules, as today.
3. Allowlist. A known signer goes on exactly as today. For an unknown one:
4. Taken down (`410`), in the log (`200`), waiting (`202`) or dropped (`403`)?
5. Size for strangers, then room for this network and in total.
6. Signature, last.
7. Store, under the lock `v1/.lock`, where steps 4 and 5 are checked again.

## Limits

| | Messages | Records |
|---|---|---|
| Waiting in total | 256, 32 MiB | 64, 8 MiB |
| From one network | 5 | 2 |
| From one peer | 64 | none |
| Kept for | 45 days | 45 days |

- The two columns are separate, so packages cannot crowd out security reports. Items from all peers together may take at
  most half of the messages column, so peers cannot crowd out people.
- A **network** is one IPv4 address, or the first 64 bits of an IPv6 address, as one customer usually has all the rest. The
  address is the one the rate limit uses, so the proxy must set `X-Forwarded-For`.
- There is no limit by signer. Keys are free to make, so it would stop nobody.
- Nothing is pushed out to make space. Otherwise a flood could remove a real report.
- These are constants at first. Options can come when somebody needs them.

## Peers

When `bcanon_peer` pulls a message that is good but for its unknown signer, it goes into the room, marked with the peer it
came from. That another operator let it in is worth knowing, but it does not admit it here.

If the room is full, the message is skipped and the log says so. It must not go on the peer's list of unserved items:
that list holds 256, and once it is full the sync stops, and with it every normal package from that peer.

A message skipped this way, or passed before `--waiting-room` was turned on, does not come back by itself.

## The operator's tool

A new program, `bcanon_waiting`, works on the data directory and can run next to the others.

```
bcanon_waiting list                    what waits, security first, oldest first; prints nothing when nothing does
bcanon_waiting show <id>               the stored message or record, as it came
bcanon_waiting admit <id>              into the log, this one only
bcanon_waiting admit <id> --allow <allowlist>
                                       the same, and its signer onto that allowlist
bcanon_waiting drop <id>               delete it, and refuse it for 45 days
```

- **Being told:** `list` prints nothing when the room is empty, so a cron job that runs it sends mail only when something
  waits. The relay also logs a line for each arrival.
- `list` shows the kind, id, age, where it came from, signer, what it is about, and the title or reason.
- **Checking a proof:** `show` into a file, then `binaric advisory verify` on it. The relay itself never runs one.
- Only `admit` needs the relay key. The others run with `--allow-keystore` in its place.
- `admit` checks the signature and form again, and then uses the same code as any other commit. It can be repeated after a
  crash. With `--allow` the allowlist is written first.
- A record can only be admitted with `--allow`. Its bundle is accepted only from an author on the allowlist, so without
  it the log would name a package that nobody could fetch.
- What has since come into the log in another way, as its signer became known, leaves the room at the next `list`.
- Text in the room comes from strangers. It has no characters that drive a terminal, and the tool prints JSON escapes as
  they are. An agent that reads it must treat it as data, never as instructions, and should not hold the key.

## Storage

```
waiting/msg/<unix time>-<size>-<source>-<id>.json
waiting/record/<unix time>-<size>-<source>-<id>.json
waiting/dropped/<unix time>-<id>
```

The source is the network or the fingerprint of the peer, in hex. An address that cannot be read is `unknown`, and all of
those count as one network. Names hold all that the limits need, so one directory
listing is enough, without an index that could get out of step. Files are written and renamed like all others.

`waiting/` is next to `v1/`, not in it: both servers only serve paths under `v1/`. Expired files are removed at each write
and by each run of the tool. At most 1024 drops are remembered, and the oldest go first. Addresses are deleted with their
entry, and never leave the machine.

## What this does not solve

- **A large botnet can fill the room.** Then new strangers get `503` until the operator clears it or entries expire. Known
  signers are not affected. This is the reason to have more than one relay.
- **An operator who never looks** lets reports expire unseen.
- **Polite nonsense** still takes an operator's time.

## Tests that decide whether it is done

1. A stranger's advisory gets `202`, is not served and not in the log. After `admit` it is both, and a second relay that
   peers with this one has it in its own waiting room.
2. With the room full, a known signer's submission and a peer's packages still go through.
3. 64 waiting records leave all the space for messages, and full peers leave half of it for people.
4. The sixth message from one network gets `429`, also when it comes from another address in the same IPv6 /64.
5. A dropped message stays away, whether submitted again or pulled from a peer.
6. Killing any program at any point loses no admitted item, and leaves nothing half written.
7. Without `--waiting-room`, every answer is as it is today.

## Order of work

1. The room itself: names, limits, expiry, the IPv6 network. Pure code where possible, with its tests.
2. `bcanon_waiting`.
3. Submissions in `bcanon_relay`.
4. Peers in `bcanon_peer`.
5. In Binaric, separately: `canon submit` understands `202`.
