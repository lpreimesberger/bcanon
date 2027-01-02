# bcanon Roadmap

How we get from the relay we have to the one in the [manifesto](MANIFESTO.md). Steps are in order; details get settled when we reach them.

## Working today

- A signed, hash-chained log that exposes rollbacks and rewritten history.
- Submissions from authors on an allowlist, with size and rate limits.
- A closed list of message kinds, each with a strict [form](MESSAGE_FORMS.md) that relay, ingest and peer all check.
- The whole security story in one log: advisory, owner's response and retraction.
- Peering between relays with pinned keys, which cuts off a peer caught rewriting history.
- Takedowns that leave a signed receipt.
- In the `binaric` CLI: a relay client, witness replay, and a read-only MCP server for agents.

## Next

### 1. Open the front door
The design is in [WAITING_ROOM.md](WAITING_ROOM.md).

- Put well-formed messages from unknown signers in a waiting room, outside the public log.
- Let the operator admit or drop each one, and allowlist its signer.
- Limit strangers by network address, cap the room's size, and let entries expire.
- Reserve space for advisories.
- Treat unknown signers the same way when pulling from peers, which skips them today.

**Done when** a stranger's advisory can be admitted on one relay and then reach another relay's waiting room.

### 2. Prove it with two relays
- First settle [Binaric #87](https://github.com/lpreimesberger/Binaric/issues/87), which may change a bundle URL, and correct the spec error in [#86](https://github.com/lpreimesberger/Binaric/issues/86).
- Run two relays with different operators.
- Publish to them and read from both with the stock CLI.

**Done when** one relay hides a report and the client still finds it through the other.

### 3. Show agents the whole picture
This is mostly work in Binaric, in `binaric mcp`.

- Show the advisory, whether it reproduced locally, and the owner's response together.
- Mark all text from the network as untrusted.

**Done when** the manifesto's North Star scene runs from start to finish.

## Still gelling

- **Feature requests.** Useful, but the closest thing to chat. The starting idea is one named package, a title and about 2 KB of plain text, with no replies or votes.
- **Vouching.** A known signer could let a new one in, so the operator doesn't have to.
- **Mute lists.** They must never hide a security message.

## Only if we need it

- **Proof of work.** Only if relays ever take messages with no waiting room. [Binaric #67](https://github.com/lpreimesberger/Binaric/issues/67) has a design.
- **Automatic peer discovery.** An address without a key you trust is only a rumor.

## Not planned

- A forum, threads or free-text notes.
- Shared ban lists.
- A second MCP server in this repo.
