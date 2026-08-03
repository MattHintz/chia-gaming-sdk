# Security

## Alpha boundary

Version `0.1.x-alpha` verifies key possession, strict encrypted-card encodings through the injected
curve adapter, ordered deck roots, bounded chunk framing, bilateral acknowledgements, and the public
transcript root. Its `well_formed_only` mode does **not** prove that a private shuffle is a valid
permutation. Do not issue official match certificates from this mode.

The deal coordinator verifies Chaum-Pedersen shares through the injected curve adapter, derives a
fresh proof context from the opening root and hole number, keeps burn cards encrypted, recovers
private cards only for their owner, and requires both shares for public cards. SDK request and
evidence hashes are commitments, not player signatures: the host must co-sign/channel-bind them,
use a fresh opening root for every hole, and route withholding into its Chia Gaming timeout path.
Call the full `verify*Cryptographically` functions when making correctness decisions; the shorter
`verifyDealEvidence` functions check transcript hashes only.

The current alpha has no official verifier adapter and refuses `groth16_verified` outright. A
future official release must supply and pin an audited Groth16 verifier, circuit, proving key,
WASM, CLVM verifier, and ceremony manifest before enabling that mode.

The host must provide a cryptographically secure random byte source. Secret scalars and shuffle
witnesses must never be logged, persisted, sent through the relay, or included in public evidence.
Private-card recovery objects include a commitment salt and must remain local until terminal reveal.

## Reporting

Until the public repository enables private vulnerability reporting, send reports privately to the
maintainer named in the repository security contact. Do not open a public issue for an unpatched
vulnerability. Include the affected version, minimal reproduction, impact, and any proposed fix.
