# Security

## Alpha boundary

Version `0.1.x-alpha` verifies key possession, strict encrypted-card encodings through the injected
curve adapter, ordered deck roots, bounded chunk framing, bilateral acknowledgements, and the public
transcript root. Its `well_formed_only` mode does **not** prove that a private shuffle is a valid
permutation. Do not issue official match certificates from this mode.

The current alpha has no official verifier adapter and refuses `groth16_verified` outright. A
future official release must supply and pin an audited Groth16 verifier, circuit, proving key,
WASM, CLVM verifier, and ceremony manifest before enabling that mode.

The host must provide a cryptographically secure random byte source. Secret scalars and shuffle
witnesses must never be logged, persisted, sent through the relay, or included in public evidence.

## Reporting

Until the public repository enables private vulnerability reporting, send reports privately to the
maintainer named in the repository security contact. Do not open a public issue for an unpatched
vulnerability. Include the affected version, minimal reproduction, impact, and any proposed fix.
