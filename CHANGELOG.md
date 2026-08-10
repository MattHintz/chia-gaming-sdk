# Changelog

## 0.1.0-alpha.4

- Add a transport-neutral `MaterializedChiaSpendV1` wire validator for channel-to-unroll,
  stale-state preemption, and timeout artifacts emitted by pinned Rust Chia Gaming.
- Share Yellow Jacket's deterministic accepted-game spend metadata vector across Rust and
  TypeScript tests.
- Keep application request hashes out of native spend artifacts; consuming games must derive their
  display state from the same upstream referee state instead of trusting a database association.

This validates portable spend material but does not construct or replace Chia Gaming conditions.

## 0.1.0-alpha.3

- Carry opaque host-game evidence beside action/fold checkpoint proposals.
- Require the consuming game to validate that evidence before either player signs the checkpoint.
- Preserve the frozen checkpoint wire body: the evidence remains outside the signed body while its
  canonical hash is committed by `artifactRoot`.
- Exercise the hook in Yellow Jacket's BLS-signed Chia Gaming channel integration.

This remains an unaudited testnet-alpha extension layer, not a replacement state-channel SDK.

## 0.1.0-alpha.2

- Add transport-neutral live-deal orchestration for private cards, board streets, and terminal reveals.
- Add monotonic opening/deal checkpoints signed by both frozen per-hole keys.
- Require each client to verify both signatures before acknowledging relay advancement.
- Add an exact 120-second reconnect/15-block Chia Gaming timeout handoff record.
- Add idempotent checkpoint replay for reconnecting clients.
- Add state-signature domain separation and malicious context/seat/message/key tests.

These checkpoint signatures protect the relay transcript; a consuming Chia game must still carry
the checkpoint root in the upstream BLS-signed channel state before unroll or timeout.

## 0.1.0-alpha.1

- Add a canonical per-hole heads-up Hold'em deal plan with three encrypted burn positions.
- Derive a unique partial-decryption proof context from the match, opening root, hole, and button.
- Add strict Chaum-Pedersen share envelopes, recipient rules, replay handling, and withholding state.
- Add private owner-only card recovery plus salted, non-revealing receipt commitments.
- Add bilateral public-board recovery and terminal private-card receipt openings.
- Add root-only and full cryptographic replay APIs with duplicate-card detection.
- Let a completed opening create a deal coordinator without exposing its secret scalar or final deck.
- Add two-client, forged-proof, wrong-context, conflicting-replay, withholding, and deck-substitution tests.

This release is an unaudited testnet-alpha protocol brick. It is not an official-game release.

## 0.1.0-alpha.0

- Add versioned two-player mental-poker opening records and suggested relay opcodes.
- Add strict key, point, chunk, acknowledgement, and transcript validation.
- Add bounded 13-by-4 encrypted-deck chunk reassembly with replay protection.
- Add a transport-neutral client coordinator with injected crypto, transport, randomness, and hash adapters.
- Fail closed when official Groth16 mode is requested without an official verifier adapter.
- Add malicious-relay, evidence-substitution, malformed-message, and sparse-array regression tests.
- Bound the reference relay integration to a non-resettable opening deadline.
- Validate every key, deck, and root returned by an injected crypto adapter before transport.
- Reject short secure-random buffers instead of allowing permutation sampling to spin indefinitely.

This release is a development preflight. It is not an audited official-game release.
