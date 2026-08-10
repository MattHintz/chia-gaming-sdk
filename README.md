# Chia Gaming SDK

An Apache-2.0, transport-neutral TypeScript extension layer for building two-party
Chia Gaming applications with verifiable mental-poker openings and state-channel
evidence.

The SDK deliberately does **not** replace Chia Gaming. Chia Gaming remains the
channel, timeout, unroll, and referee foundation. This package removes repeated
application plumbing around:

- versioned two-player opening messages;
- strict, bounded wire validation;
- encrypted-deck chunking and ordered reassembly;
- key, deck, and acknowledgement replay protection;
- deterministic transcript construction and hashing;
- independently replayable public key-possession evidence;
- per-hole, context-separated Hold'em deal requests with encrypted burn positions;
- private hole-card recovery from only the opponent's verified share;
- two-share public board recovery and salted private-card receipts;
- terminal hidden-card reveals and full cryptographic transcript replay;
- transport-neutral live-deal commands, bilateral monotonic checkpoints, reconnect replay, and
  timeout handoff records;
- portable validation of pinned-Rust channel-to-unroll, stale-state preemption, and timeout spend
  artifacts before player/watchtower submission; and
- explicit separation of development preflight from official Groth16 verification.

In other words, it can replace a game's ad hoc mental-poker opening glue; it is not a replacement
for the upstream Chia Gaming channel SDK.

## Security status

`0.1.0-alpha.4` supports a `well_formed_only` development opening and authoritative per-hole deal
transcript. It proves that
both clients possess distinct encryption keys and agree on the same well-formed
encrypted deck commitment. Injected Bandersnatch/WASM verification rejects malformed share proofs,
binds each share to a unique per-hole context and encrypted card, and permits private/public card
recovery without giving a relay the complete deck. It does not prove that a shuffle is a private
permutation. This alpha deliberately exposes no official verifier adapter and refuses
`groth16_verified` outright. A future audited release must add an adapter pinned to its frozen
circuit, proving key, verifier, WASM, and CLVM hashes before that mode can open a channel.

`verifyDealEvidence()` verifies canonical encoding and the evidence root only. A referee, archive,
or independent verifier must use `verifyDealEvidenceCryptographically()` (and the corresponding
terminal function) with the frozen opening, encrypted deck, and curve adapter before trusting card
values. Transports must sign/channel-bind SDK messages and reject reuse of an opening root for more
than one hole.

The alpha checkpoint uses the frozen per-hole Bandersnatch keys to make relay advancement
bilateral, and a relay waits for both clients to verify and acknowledge the assembled signatures.
It is not a second state channel. A checkpoint becomes authoritative only when the consuming game
deterministically derives it from the same Chia Gaming referee state committed by the native
channel; attaching a request hash or database label to a valid spend is not sufficient.

`validateChiaGamingDirectSpend()` validates the portable wire shape, exact pinned revision, coin
metadata, sequence, amount, path, and timeout before submission. Spend construction and consensus
execution remain in pinned Chia Gaming Rust/CLVM.

The coordinator retains a player's secret scalar and permutation witness only in private,
ephemeral memory; it never exposes them through the API or transport and drops its references on
`destroy()`. The SDK is agnostic to Nakama, WebSocket, WebRTC, Chia DataLayer, and direct peer
transport. A consuming application provides its crypto and transport adapters.

## Reference integration

Yellow Jacket Tour is the first reference consumer. Its browser supplies a Bandersnatch WASM
adapter, Nakama relays bounded opaque messages, and the live engine pauses until both clients
verify each encrypted-card checkpoint. Nakama never receives a private card before terminal
showdown evidence; folded holdings remain private, and generic state frames never carry hole cards.
Yellow Jacket's host-evidence hook additionally replays each legal betting action before the SDK
checkpoint is signed, then nests that checkpoint under the application's ordered BLS Chia Gaming
state. The SDK itself intentionally owns neither poker rules nor the upstream channel lifecycle.

## Standalone repository

The canonical public repository is `MattHintz/chia-gaming-sdk`. The package is also developed and
tested in the Yellow Jacket workspace so every API change is exercised by a real game before its
public prerelease is advanced.
