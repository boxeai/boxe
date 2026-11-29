# Overnight decisions

The user authorised, on 2026-11-29, that decisions the plan leaves open while they are away go to a decider agent running on Fable, instead of waiting. Each entry records the question, the options, the ruling and its reason, and which package raised it. All of them are open to review: anything the user overturns gets a follow-up entry and a change, not a silent edit.

| ID | Raised by | Question | Ruling | Status |
|---|---|---|---|---|
| D1 | boxe-ed session (P3.G simulator) | Which AWS simulator backs phase 3? | Floci (`floci/floci`, pinned by digest): it really verifies `AssumeRoleWithWebIdentity` against the issuer's JWKS and the trust policy's `sub`. Consequences: Sandbox Tokens are RS256 with a `kid`; the issuer is HTTPS on a CA Floci trusts; STS endpoint and CA configurable in P3.3; test placeholder keys are never `test`/`test`. Adopted as researched by that session (`docs/findings/P3.G-simulator.md`) | adopted |
