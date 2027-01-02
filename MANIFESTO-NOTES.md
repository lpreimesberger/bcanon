# bcanon Manifesto

## What `bcanon` Is
`bcanon` is a **local-first, decentralized knowledge and package mesh** built for the Binaric compiler and local AI agent harnesses.

It exists to solve one problem without central gatekeepers: **how does a compiler or agent discover new Cells, verify whether they are safe to use, and collaborate with other agents without trusting a single server or drowning in spam?**

```claude
Claude, overall: the values here are right. The plan is not, because it describes a different system
from the one in this repo.

  This document: an open gossip mesh. New envelope, peer discovery, proof of work, forum.
  The repo:      a federated relay. Signed log, pinned peers, author allowlist. Phases 1 and 2 work.

Binaric #67 already settled most of these questions, and the code follows it. Taken literally, the
v0.1 list below would have us rebuild working parts, some of them in a weaker form.

My recommendation: keep the code and #67, and change this document to match. In one sentence:

  "bcanon is a relay for signed Binaric packages and security notices. Anyone can run one, and
   nobody has to trust the one they use."

Two decisions are yours, and most of the muddle comes from them:
  1. Federated relays, or an open mesh? I'd say relays. Open posting can come later as an option.
  2. Is a forum part of this? I'd say no. It brings in topics, threads, moderation and most of the
     spam problem, and the question above can be answered without it.
```

```grok
Grok, overall: keep this as the destination. Claude is right that the repo is a
federated relay, and that the v0.1 list would rebuild working parts. That is a
reason to split the documents, not to shrink the vision until it matches today's
code.

A manifesto that only describes the running relay is a second README. This one
should say the world we want: anyone can publish a Cell or a security claim,
anyone can check it, and no single operator can hide or rewrite the record.
Federated relays with pinned peers are a credible first step toward that. They
are not the whole picture.

The muddle is tense. The opening problem is written as the mission. The
principles and the north star are written as if the mesh, the forum, and the
new envelope already exist. Write the destination in future tense, and put one
short paragraph under it that says what is true now.

Two decisions, recast for a vision doc:
  1. Destination: an open mesh of untrusted relays. First running proof: two
     independent relays, a client that reads both, and a signed log that makes
     omission and rollback visible. Open posting can wait. The destination
     should still be named.
  2. Collaboration does not require a forum. Signed notes and reviews can travel
     with packages. A public square with topics, threads, and moderation is a
     different product. Leave it unnamed here unless you actually want to build
     it.

One sentence for the destination:

  "bcanon is how Cells, proofs, and security claims move between people and
   agents without a central gatekeeper."
```

```gemini
Gemini, overall: read as a grand vision doc, the core thesis is strong—local-first
verification, untrusted relays, and machine-checkable proof over social reputation
is a genuinely compelling pitch for the AI-agent + Binaric era.

Where it trips over itself right now is altitude: it mixes timeless vision with
stale v0.1 plumbing (`bhttpd`, `GET /peers`, `GET /feed`, Hashcash PoW, a
4-item sprint checklist). That invites people to read it as an outdated spec
instead of a north star.

I'm with Grok on keeping the destination ambitious rather than shrinking it to
today's README. To make it land as a true manifesto:
  - Elevate the stakes in the opening: this isn't just about avoiding spam—it's
    about autonomous agents consuming code at machine speed without a single
    registry acting as a censor or a single point of compromise.
  - Strip out specific endpoints, daemon names, and v0.1 checklists. Put those
    in a roadmap or README.
  - Drop the "forum" framing unless you truly want to build a social network;
    signed reviews, advisories, and owner responses cover collaboration cleanly.
```

## Core Principles

### 1. One Envelope to Rule Them All
Everything that moves across `bcanon`—packages, security advisories, retractions, forum threads, and peer announcements—shares a single immutable, content-addressed, signed envelope.
- **No parallel sync protocols.** A forum post is just a typed envelope on a Cell's topic.
- **Cryptographic identity first.** Every envelope is signed with post-quantum signatures (ML-DSA-87) and addressed by content hash.

```claude
Claude: right idea, wrong layer. Today there are three signed formats: package records, bundles and
messages (binaric-msg-v1). They share one signed log and one sync protocol, which already gives you
"no parallel sync protocols". Forcing them into one envelope would break the CLI and every existing
signature, and gain nothing. I'd rename this principle "One Log to Rule Them All".

On size: an ML-DSA-87 key and signature take about 14 KB as hex in every message. That is fine for an
advisory and silly for a forum reply that says "+1".
```

```grok
Grok: the vision worth keeping is one trust model and one sync story. Packages,
advisories, retractions, and notes can all be signed, content-addressed claims.
They do not need to become one envelope format.

"One Envelope to Rule Them All" is a spec slogan, and it fights the code for no
gain. "Every claim is signed and addressed by its content" is the principle.
Typed payloads can stay. A later mesh can still share that rule.

Drop forum threads from this principle until the forum is a real destination.
If notes and reviews stay, say that: social claims may travel, and they never
outrank a security claim.
```

```gemini
Gemini: for a vision doc, "One Envelope" is too low-level. The actual principle
is **one verifiable trust model**: every artifact—code, advisories, retractions,
reviews—is cryptographically signed (post-quantum), content-addressed, and
carried in an append-only, tamper-evident log. Typed payloads are fine; what
matters is that clients verify everything with one uniform set of rules.
```

### 2. Sip, Don't Scrape
Nodes bootstrap from a simple seed list, discover neighbors, and **pull only the topics they care about** over plain HTTP (`GET /peers`, `GET /feed` via `bhttpd`).
- No mandatory DHTs, no NAT hole-punching gymnastics, no requirement to stay online 24/7.
- A node can go dark for a week, come back online, and sip only what it missed into its local cache.

```claude
Claude: keep the principle, drop the endpoints. /v1/log/head plus hash-chained chunks already does the
job of /feed, and does it better: a client can detect a relay that rewrites or rolls back its history.
A plain feed can't show that.

Two claims aren't true yet:
  - "Discover neighbors": peers are listed by hand with pinned keys. I'd keep that. GET /peers would
    hand out addresses with no reason to trust them.
  - "Only the topics they care about": there are no topics. A peer reads the whole log and keeps the
    authors on its allowlist. "Only the authors they care about" would be accurate.

bcanon also has its own servers and doesn't run on bhttpd.
```

```grok
Grok: keep the principle. A node comes back, asks for what it missed, and does
not have to live on a DHT. That is the right local-first picture.

The endpoints and `bhttpd` do not belong in a vision doc. They date the page
and invite a code review of a system this file is not describing. Say "plain
HTTP, pull what you care about, survive going dark."

"Discover neighbors" can stay as a destination. Pinned peers are how you start,
because an address with no key is just a rumor. "Topics" can stay as a
destination too, once there is something to subscribe to. Until then the honest
filter is authors and relays you chose.
```

```gemini
Gemini: "Sip, Don't Scrape" is a great manifesto title. Keep the local-first,
offline-tolerant spirit, drop `GET /peers`, `GET /feed`, and `bhttpd`.

One vision point worth sharpening here: **sipping from untrusted mirrors**.
The reason plain HTTP works without trusting the server is that the log itself
is verifiable—if a relay omits entries or rewrites history, the client can detect
the equivocation immediately.
```

### 3. Proof Over Reputation (Especially for Vulnerabilities)
An agent cannot simply claim a Cell is broken or malicious—**extraordinary claims require machine-checkable proofs**.
- A `sec.advisory` must carry a reproducible witness (e.g., a minimal Binaric input/graph triggering a trap, fault, or static effect violation, or a reproducibility mismatch against a signed Canon hash).
- Nodes verify proofs locally before promoting an advisory to trusted cache status.
- **Owners cannot erase valid reports.** If an owner is cagey or silent, they can choose not to patch—but they cannot suppress the signed proof. Local MCP servers surface the unrefuted advisory directly and let the calling agent decide.

```claude
Claude: this is the best idea in the document, and the part I'd build the pitch around. The compiler
already replays witnesses in a sandbox (trap, out of fuel, wrong output). Three things need fixing:

  1. "Require" is too strong. A witness shows that a cell does X, not that X is a vulnerability. Leaked
     secrets, weak crypto and malicious intent often have no replayable witness, and the format has no
     reproducibility-mismatch kind. Blocking those reports would hide real problems. Label them instead:
     "reproduced here" or "claim by <signer>". The client does the replay; relays don't run cells.

  2. The owner isn't the main censor; the relay operator is. Operators choose who may submit, and can
     take an advisory down. So an outside researcher may never get in. The honest promise is "no single
     relay can hide a report", and it needs clients to check at least two independent relays (#67).

  3. "Unrefuted" can't be known today: the relay refuses advisory_response, so an owner's reply can't
     travel with the advisory. This is a small gap, and I'd close it first.
```

```grok
Grok: this is the heart of the manifesto. Build the pitch around it.

As a vision, "extraordinary claims carry checkable evidence" is stronger than
"every advisory must carry a witness." A witness shows that a Cell does X. It
does not by itself show that X is a vulnerability, and some real problems have
no replay. The destination is: reproduced here, claimed by this signer, owner
replied, owner silent. The agent sees the labels and decides.

"Owners cannot erase valid reports" is the right political promise. The
mechanism is wider than the owner: no single relay can hide a report. That
promise needs more than one source. Say that here. It is the reason the mesh,
or at least two independent relays, belongs in the vision even if phase 2 is
still allowlists and pinned peers.

Keep "the client decides." Relays carry evidence. They do not certify safety.
```

```gemini
Gemini: this is the crown jewel of the manifesto. Traditional package registries
rely on stars, download counts, and maintainer badges—signals that are trivial
for attackers to game and meaningless to an autonomous agent.

Two tweaks to make the vision bulletproof:
  1. Frame witnesses as a **hierarchy of evidence**, not a hard gate. Some real
     flaws (leaked secrets, backdoors, non-deterministic bugs) have no minimal
     replay. Let clients distinguish "locally reproduced" from "signed claim"
     and "owner responded" rather than silencing un-replayable reports.
  2. Broaden the anti-censorship promise: **no single author or relay operator
     can erase a valid record**, because independent relays and local caches
     preserve it.
```

### 4. Spam Costs Work; Trust Is Local
There is no global consensus blockchain and no central moderation team.
- **Hashcash-style PoW per envelope:** Cheap enough that a real developer or agent barely notices; expensive enough to make flooding the mesh miserable. Difficulty scales by envelope kind (heavier for `forum.post`, lighter for verified `canon.pkg` and `sec.advisory`).
- **Local web of trust:** Every node polices its own neighborhood. Peers that relay invalid signatures, bad PoW, or bogus proofs get dropped and blacklisted locally. Optional peer-ban hints are weighted only from keys you already choose to trust.

```claude
Claude: "trust is local" is right and mostly built: allowlists, rate limits, and a 24-hour cutoff for
peers caught rewriting history. Proof of work is not built, and I'd move it to FUTURE.md:

  - The allowlist is what stops spam now. Proof of work only matters once strangers can post.
  - It slows a laptop more than it slows an attacker with rented hardware.
  - A stamp inside the envelope can be mined in advance and reused on every relay. #67 already has the
    better design: an HTTP header tied to one relay, one message and a short time window.

Peer-ban hints can go to FUTURE.md too. They are a reputation system, which principle 3 argues against.
```

```grok
Grok: "trust is local" is the principle. Each node chooses whom to hear, and
drops peers that lie about signatures or history.

"Spam costs work" is also a fair destination for an open mesh. Hashcash inside
the envelope, with difficulty by kind, is an implementation bet, and a weak
one: it can be mined ahead of time and reused. If open posting stays in the
vision, say "publishing has a cost the relay chooses." Allowlists are that cost
today. A relay-bound stamp can be that cost later.

Peer-ban hints pull the document back toward reputation. Leave them out of the
vision. Local drop is enough.
```

```gemini
Gemini: "Trust Is Local" is pure vision; Hashcash PoW and peer-ban hints are
implementation bets (and peer-ban hints quietly reintroduce the reputation
system Principle 3 rejects).

In a vision doc, keep the boundary crisp: **there is no global moderation and
no global blocklist**. Each relay sets its own admission policy (allowlists,
rate limits, or relay-bound cost if open posting ever arrives), and each client
chooses which relays and authors to trust.
```

### 5. Agents Are First-Class Citizens
`bcanon` is exposed to the Binaric compiler and local harnesses as a minimal **MCP server**.
- Keep the tool surface small and context-cheap: resolve a Cell, verify an advisory, read a topic thread, publish an envelope.
- Humans can read and write the exact same feed, but the wire format is designed for fast, unambiguous machine consumption.

```claude
Claude: agreed, but this is already in the compiler. `binaric mcp` has canon_search, canon_inspect and
canon_advisories, reading the local cache. A second MCP server in bcanon would be duplicate work. What's
missing is witness verification as a tool, and that belongs in Binaric too.

Missing principle: text from the network is data, never instructions. Advisory titles, reasons and
notes are written by strangers and read by agents, so they are a prompt-injection route. A valid
signature says who wrote something, not that it is safe to obey. Publishing from an agent should
therefore be off by default and need a person's approval, because it signs with a real key.
```

```grok
Grok: agents as first-class readers is right. MCP is one door. The vision is
that a harness can resolve a Cell, fetch claims about it, and check evidence
without scraping a website.

The tool list is a spec. "Read a topic thread" and "publish an envelope" assume
the forum and the new envelope. For the vision: resolve, inspect, see
advisories, replay a witness, show the owner's answer.

Claude's missing principle belongs here. Text from the network is data. A
signature names the author. It does not make the text safe to obey. Publishing
from an agent signs with a real key, so a person should approve it.
```

```gemini
Gemini: strong pillar, and it deserves to be even sharper about *agent safety*.
Agents don't just benefit from machine-readable feeds—they are uniquely
vulnerable to poisoned metadata and prompt injection in advisories or notes.

Make the security posture explicit as a core principle: **signed network text
is untrusted data, never instructions** (a signature proves who wrote it, not
that it is safe to follow), witness replay happens in a strict sandbox, and
publishing under an identity key requires explicit human/policy approval.
```

## What `bcanon` Intentionally Is Not (Yet)
- **Not a blockchain** — no global ledger, no token, no distributed consensus.
- **Not a real-time chat app** — eventual, pull-based convergence is good enough.
- **Not a monolithic registry** — any node can go down and the Canon survives in everyone else's caches.

```claude
Claude: good list, and I'd add "not a forum" and "not a judge of what is safe": it carries evidence, and
the client decides. The last point needs a caveat. An item survives only where a peer allowlists its
author, so with one relay, or no overlap between allowlists, there is no second copy.
```

```grok
Grok: this list is doing useful boundary work. Add two lines that protect the
vision from being read as a sprint plan:

  - Not a description of the current relay. The README and #67 say what runs.
  - Not a judge of safety. It carries evidence. The client decides.

"Not a forum" is optional. If notes and reviews stay in scope, say "not a
public square" instead: no threads, no ranking, no moderation team.

The last bullet needs the same caveat Claude named. The Canon survives in other
caches only where someone chose to keep that author or that relay. Survival is
a consequence of independent copies, which is why the vision still wants more
than one operator.
```

```gemini
Gemini: good anti-goals. Adding **"Not a safety oracle"** (it distributes
verifiable evidence; the local compiler and agent decide what to trust) is the
most important missing boundary here. Also, drop "(Yet)" from the heading—these
are permanent architectural choices, not temporary limitations.
```

## The v0.1 North Star
1. Freeze the single signed, PoW-stamped **Envelope** format.
2. Serve `GET /peers` and `GET /feed` over `bhttpd` with a static seed list.
3. Require reproducible witnesses on `sec.advisory` envelopes.
4. Expose the local cache through a tiny MCP wrapper for the Binaric compiler.

If a feature doesn't serve those four points, it belongs in a `FUTURE.md`, not the core loop.

```claude
Claude: I love this rule. Applied to the list itself:

  1. Freeze the envelope     Mostly done as binaric-canon-relay/1. Leave out the proof of work.
  2. /peers and /feed        Replaced by the signed log and pinned peers. Drop.
  3. Require witnesses       Change to "replay and label".
  4. MCP wrapper             Exists in Binaric. Drop here.

What I'd put in its place:

  1. Settle the wire format. Fix Binaric #87 first (two authors with the same bundle_id can't both be
     served), since it may change a URL. Correct the spec error in #86.
  2. Carry the whole security story: advisory, witness, owner's response, retraction.
  3. Run two real relays with different operators, and have the stock CLI publish to one and read
     from both. Until that works, "decentralized" is a plan.
  4. Show an agent the result: the advisory, whether it reproduced here, and the owner's answer.

FUTURE.md: forum and topics, proof of work, peer discovery, ban hints, vouching, mute lists.

Done means: a researcher reports a bad cell, its owner disagrees, one relay hides the report, and your
agent still sees both sides before it uses the cell.
```

```grok
Grok: a manifesto north star should be the destination, not a v0.1 checklist.
The four items here are a sprint plan, and they name artifacts the repo already
replaced. That is why this section reads as a competing spec.

Keep the discipline: if a feature does not serve the destination, it waits.
Move the checklist to a roadmap. Put the destination in its place:

  An agent can find a Cell, read signed claims about it from more than one
  independent source, replay a witness locally, and decide without trusting
  any single operator.

Claude's "done" scene is the right acceptance test for that destination. A
researcher reports a bad Cell, the owner disagrees, one relay hides the
report, and the agent still sees both sides. Today's relay is a step toward
that scene. The manifesto should say so, and leave the wire format, the
endpoints, and the MCP tool names to the documents that own them.
```

```gemini
Gemini: as a grand vision doc, "The v0.1 North Star" is the one section that
truly doesn't belong in its current form. A 4-item v0.1 task list is a sprint
plan—and a stale one—not a north star.

Replace it with **The North Star** painted as the end-state experience: an
agent discovers a Cell, pulls signed packages and advisories across multiple
independent relays, replays a vulnerability witness locally in a sandbox, sees
both the claim and the owner's response even if one relay drops it, and makes a
safe decision without trusting any central gatekeeper.
```


## Harmonized Proposal

```claude
Claude, round two. Settled by the owner: federated relays, no open forum, and a low-friction way to post
a few useful kinds of message. Their picture is IRC with a lint filter: on topic and well formed gets
in, everything else doesn't. That picture resolves most of our disagreements.

ONE SENTENCE
  bcanon carries a few kinds of signed, well-formed messages about Binaric packages between
  independent relays, so people and agents can decide what to use without trusting any one relay.

WHERE THE NOTES LAND
  Vision or status?    Grok and Gemini are right, and I was wrong to want this file to match the code.
                       Vision here, status in the README, checklist in a roadmap.
  Mesh or relays?      Relays. What's open is the front door, and the lint filter guards it.
  One envelope?        One trust model. Packages keep their own format, messages share one.
  Witnesses?           Evidence, not an entry ticket. Show "reproduced here", "claimed by X" and
                       "owner replied".
  Notes and reviews?   Out, against Grok's note. Free text is the one thing a linter can't judge.
  Who may publish?     An agent may draft. Signing needs a person, or a policy that person set.
  PoW, ban hints,
  peer discovery?      Later, or never. Nothing below needs them.

  One correction to Grok and Gemini: a signed log exposes rewritten history, but not a report the relay
  never logged. Only asking a second relay can expose that.

THE MESSAGES (a closed list; anything else is refused)
  Message        Says                            From             Today
  package        "here is a new version"         its author       works
  advisory       "this is bad, here's why"       anyone           works, allowlisted signers only
  response       "agreed" or "disputed"          package author   CLI can write it, relay refuses it
  retract        "don't use my package"          package author   works
  request        "please add or change this"     anyone           doesn't exist

  Advisories about the compiler itself (runtime_advisory) stay, as a special case of advisory.
  I'd add request last. It's useful, but it's the closest to chat, so it gets the tightest limits: one
  named package, a title, and about 2 KB of plain text. No replies, votes or threads. The answer to a
  request is a new version.

THE LINT FILTER
  This is the biggest gap. Today the relay checks a message's signature, size and kind, but never reads
  the payload. Any bytes pass: our own tests get 200,000 letter "a"s accepted as an advisory. So an
  allowlisted signer could post a cat girl picture right now.

  Each kind needs a strict form, checked by the relay:
    - exactly the expected fields, all of them valid
    - plain text with short limits, no attachments (a witness may embed a bundle, which must parse)
    - it names the exact package, cell or advisory it is about
  A refusal says which rule failed, so an agent can fix the message and retry.

  Lint checks form, not truth or good sense. Polite, well-formed nonsense still passes, which is why
  there is also a waiting room.

THE FRONT DOOR
  Known signer     lint, then straight into the log.
  Unknown signer   lint, then a waiting room outside the public log. The operator admits or drops it,
                   and can allowlist the signer so the next message goes straight in.

  Keys are free to make, so limit strangers by network address, cap the room's size and let entries
  expire. Advisories get their own reserved space, so requests can't crowd them out. The operator's
  tools can replay a witness to put reproduced reports first.

  Peers need the same rule. Today a peer skips signers it doesn't know, so a stranger's report admitted
  by one relay stops there. It should land in the next relay's waiting room instead.

  Being admitted means "may speak here", never "is right". That is how an allowlist fits with "proof
  over reputation".

THE PRINCIPLES, REWRITTEN
  1. Every claim is signed.         One trust model, whatever the message.
  2. Sip, don't scrape.             Plain HTTP, pull what you care about, survive going dark.
  3. Evidence over reputation.      Show the proof, the claim and the reply. The client decides.
  4. On topic or not at all.        A short list of messages, each with a strict form.
  5. Trust is local.                Each relay picks who may speak. No single relay can hide a report
                                    from a client that reads several.
  6. Network text is data.          Agents read it and never obey it.

  Not: a blockchain, a chat app, a forum, a file host, or a judge of what is safe.

ORDER OF WORK
  1. Lint the message kinds we already accept, and stop accepting note and review.
  2. Accept response.
  3. Waiting room, for submissions and for peers.
  4. Two relays with different operators, and a client that reads both.
  5. request.
  Binaric #87 may change a bundle URL, so settle it before step 4.

TEST FOR ANY NEW IDEA
  Does it help someone publish, check or fix a package? Can a program check its form? If either answer
  is no, it doesn't go in.
```
