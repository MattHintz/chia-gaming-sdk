# Changelog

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
