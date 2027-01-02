# Message forms

What a relay checks inside a `binaric-msg-v1` message before it accepts one. This is step 1 and 2 of the
[roadmap](ROADMAP.md). Packages are not messages: they keep their own signed record and bundle.

The forms follow what the `binaric` CLI writes and checks. Where a relay is stricter than the CLI, this page says so.
The relay checks form only. Whether a claim is true, and whether its signer counts, is for the client to decide.

## Kinds

| Kind | Says | Meant to come from | File size |
|---|---|---|---|
| `advisory` | this cell is bad, and here's why | anyone | 1 MiB |
| `runtime_advisory` | this Binaric release is bad | anyone | 1 MiB |
| `advisory_response` | I agree or disagree with that advisory | the package's author | 64 KiB |
| `retract` | don't use my cell | the package's author | 64 KiB |

The list is closed. `note`, `review`, `vouch` and `mute_list` were accepted before and are now refused: the first two
are free text, and the other two have no defined form yet. Messages already in a relay's log stay there and are still
served.

A relay does not check that a response or retraction comes from the package's author. Clients do. Who may submit at all
is still decided by the allowlist.

## Rules for every payload

1. It is one JSON object in UTF-8, in compact form: no white space between tokens. Member order is free.
2. It has every required field, no unknown field and no repeated field, at every level. An optional field is left out
   when unused, never `null`.
3. `seq` equals the envelope's `seq`.
4. A **hash** is 64 lowercase hex digits.
5. A **number** is digits only, without a sign, fraction, exponent or leading zero, and fits in 64 bits unsigned.
6. A **choice** is exactly one of the listed words.
7. **Text** has a length limit in bytes of UTF-8 after unescaping, and something other than spaces, tabs and line feeds.
   It has none of these characters, which can disguise text or drive a terminal:
   - U+0000 to U+001F, except that *long text* may have tab and line feed
   - U+007F to U+009F
   - U+202A to U+202E and U+2066 to U+2069 (text direction)
8. Only text, `args` and `detail` may contain JSON escapes. Field names and all other strings are written plainly. A
   character above U+FFFF, such as an emoji, is always written directly and never as a pair of `\u` escapes.

The CLI reads payloads that break rule 1 on white space, rule 2 on `null`, the character list of rule 7 or rule 8, but
writes none that break rule 1, 2 or 8. In one case the relay is looser: to the CLI, text of only Unicode spaces such as
U+00A0 is blank too.

## `advisory`

| Field | | Form |
|---|---|---|
| `target_hash` | required | hash of the cell |
| `severity` | required | `bug`, `security` or `critical` |
| `title` | required | text, 1 to 256 bytes |
| `description` | required | long text, 1 to 16384 bytes |
| `seq` | required | number |
| `witness` | optional | object, below |

`witness`:

| Field | | Form |
|---|---|---|
| `target_hash` | required | the same hash as the advisory's |
| `expected` | required | object, below |
| `args` | optional | array of at most 64 strings, together at most 65536 bytes after unescaping |
| `fuel` | optional | number, 1 to 10000000 |
| `store_bundle_hex` | optional | lowercase hex of a `.bnr` file with a valid outline, below |

`expected`:

| Field | | Form |
|---|---|---|
| `kind` | required | `trap`, `out_of_fuel` or `wrong_output` |
| `detail` | for `trap` and `wrong_output` | string, 1 to 4096 bytes; for `out_of_fuel` optional, and may be empty |

`args` and `detail` are program data, so the character list in rule 7 does not apply to them. Clients must escape them
before showing them. The 65536-byte limit on `args` is stricter than the CLI.

The outline of a `.bnr` file is valid when it has bundle version 1 and hash version 3, has the sections ROOTS, INDEX,
OBJECTS and IMPORTS and no unknown critical one, repeats none, and its sections fill the rest of the file without a gap
or overlap. The table may list them in any order.

An advisory without a witness is accepted. The relay never replays a witness; clients do.

## `runtime_advisory`

| Field | | Form |
|---|---|---|
| `component` | required | `binaric`, `binaric-ui`, `binaric-embed` or `any` |
| `affected_before` | required | release |
| `severity` | required | `bug`, `security` or `critical` |
| `title` | required | text, 1 to 256 bytes |
| `description` | required | long text, 1 to 16384 bytes |
| `seq` | required | number |
| `os` | optional | `any`, `linux`, `windows` or `macos` |
| `affected_from` | optional | release, lower than `affected_before` |
| `affected_effects` | optional | array of effect names, none repeated |
| `url` | optional | text, at most 512 bytes, starting with `https://` and without U+0020 |

A **release** is `<major>.<minor>+<build>` with an optional `v` in front. Each part is a number as in rule 5, but major
and minor fit in 32 bits. Releases compare by major, then minor, then build. The CLI also takes leading zeros, and spaces
around a release.

Effect names are those of package records. Requiring one name per entry, without repeats, is stricter than the CLI, and
so is refusing spaces in `url`.

## `advisory_response`

| Field | | Form |
|---|---|---|
| `advisory_hash` | required | `message_id` of the advisory |
| `status` | required | `acknowledged` or `disputed` |
| `rationale` | required | long text, 1 to 4096 bytes |
| `seq` | required | number |
| `superseded_by` | optional | hash of the cell to use instead |

The advisory need not be on this relay: a relay may have missed or removed it, and the answer should still get through.

## `retract`

| Field | | Form |
|---|---|---|
| `target_hash` | required | hash of the cell |
| `severity` | required | `bug`, `security` or `critical` |
| `reason` | required | long text, 1 to 1024 bytes |
| `seq` | required | number |
| `superseded_by` | optional | hash, different from `target_hash` |

## Refusals

- A kind that is not on the list gets `400`, as any unknown kind does now.
- A payload that breaks its form gets **`422`**, with an error that names the kind, the field and the rule, such as
  `advisory: title must be 1 to 256 bytes of text`. `400` stays for a damaged envelope.
- The form is checked after the envelope and before the allowlist, and the signature is still checked last.
- So a message that is already in the log, but breaks these rules, is refused when it is submitted again, and not
  answered as a duplicate.
- `bcanon_ingest` applies the same forms and prints the same error.
- `bcanon_peer` skips an item that breaks its form. It does not retry it, and does not count it against the peer: an
  honest relay may still serve messages from before these rules.

## Known gap

A bundle inside a witness is checked only for its outer structure, so arbitrary bytes can still hide in one. Clients
check the contents when they replay it.
