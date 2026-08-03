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
- independently replayable public key-possession evidence; and
- explicit separation of development preflight from official Groth16 verification.

In other words, it can replace a game's ad hoc mental-poker opening glue; it is not a replacement
for the upstream Chia Gaming channel SDK.

## Security status

`0.1.0-alpha` supports a `well_formed_only` development opening. It proves that
both clients possess distinct encryption keys and agree on the same well-formed
encrypted deck commitment. It does not prove that a shuffle is a private
permutation. This alpha deliberately exposes no official verifier adapter and refuses
`groth16_verified` outright. A future audited release must add an adapter pinned to its frozen
circuit, proving key, verifier, WASM, and CLVM hashes before that mode can open a channel.

The coordinator retains a player's secret scalar and permutation witness only in private,
ephemeral memory; it never exposes them through the API or transport and drops its references on
`destroy()`. The SDK is agnostic to Nakama, WebSocket, WebRTC, Chia DataLayer, and direct peer
transport. A consuming application provides its crypto and transport adapters.

## Reference integration

Yellow Jacket Tour is the first reference consumer. Its browser supplies a
Bandersnatch WASM adapter, Nakama relays bounded opaque messages, and the completed
opening transcript is committed into the match result destined for Chia anchoring.

## Planned standalone repository

The canonical public repository is `MattHintz/chia-gaming-sdk`. Until that
repository is published, this package is developed and tested in the Yellow Jacket
workspace so every API change is exercised by a real game.
