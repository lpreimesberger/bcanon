# bcanon Manifesto

**bcanon carries signed, well-formed messages about Binaric packages between independent relays, so people and agents can decide what to use without trusting any one relay.**

Agents now find and run code faster than any person can review it. When they all depend on one registry, that registry can hide a warning, lose a package, or be compromised for everyone at once. We want the evidence about a package to travel as freely as the package itself.

Think of IRC with a lint filter: on topic and well formed gets in, everything else doesn't.

This is where we're going. The [README](README.md) says what runs today, and the [roadmap](ROADMAP.md) says what comes next.

## Principles

### 1. Every claim is signed
Packages, warnings, replies and retractions are all signed by their author and addressed by their content. Anyone can check them, wherever the copy came from.

### 2. Sip, don't scrape
Plain HTTP. Pull what you care about, keep it locally, go dark for a week, and catch up on what you missed.

### 3. Evidence over reputation
A warning should carry a proof that your own machine can replay. Some real problems can't be replayed, so we label claims instead of blocking them: reproduced here, claimed by this signer, answered by the owner. The client decides.

### 4. On topic or not at all
There is a short, closed list of message kinds, each with a strict form that a program can check:

- **Package:** here is a new version.
- **Advisory:** this is bad, and here's why.
- **Response:** the owner agrees or disagrees.
- **Retraction:** don't use my package.

A refused message is told which rule it broke. Strangers are welcome to knock: their first messages wait for the relay's operator to let them in.

### 5. Trust is local
Each relay picks who may speak, and each client picks which relays to read. Being let in means "may speak here", never "is right". There is no global blocklist and no central moderator. No owner can erase a report, and no single relay can hide one that another relay carries from a client that reads both.

### 6. Network text is data
Agents read messages and never obey them. A signature proves who wrote something, not that it is safe to follow. Agents may draft messages, but signing one needs a person's approval, or a policy that person set.

## What bcanon is not

- **Not a blockchain.** No global ledger, token or consensus.
- **Not a chat app or a forum.** No threads, votes or small talk.
- **Not a file host.** No attachments beyond packages and the proofs in advisories.
- **Not a judge of safety.** It carries the evidence. You decide.

## The North Star

A researcher reports a bad package. Its owner disagrees. One relay hides the report. Your agent still sees both sides, replays the proof on your machine, and decides before running a line of the code.

## The test for new ideas

1. Does it help someone publish, check or fix a package?
2. Can a program check its form?

If either answer is no, it doesn't go in.
