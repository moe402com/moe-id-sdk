# Security Policy — MoE-ID SDK

## Cryptographic Guarantees & Honest Boundaries

MoE-ID is designed for **Zero-PII privacy**, **fail-closed verification**, and **Post-Quantum signature resilience**:

1. **Zero Data Egress (Harvest-Now-Decrypt-Later Immune):**
   - Local-RAM identity commitments (`createLocalZeroPiiCommitment`) and local AES-256-GCM vault encryption (`biometricVault.ts`) never transmit raw personal documents, secret salts, or PII over any network.
   - Unsalted PII hashes are never returned; malformed `customSaltHex` values throw rather than silently swapping to a random salt.

2. **Independent Post-Quantum Signatures (`NIST FIPS 204 ML-DSA-65`):**
   - Hybrid receipts are dual-signed with classical **EIP-712 (`secp256k1`)** and **NIST FIPS 204 `ML-DSA-65`** (NIST Security Level 3 · `1,952 B` public key · `3,309 B` signature) via `@noble/post-quantum`.
   - The `ML-DSA-65` seed (`MOE402_PQ_ATTESTOR_SEED`) **MUST** be cryptographically independent from the ECDSA signing key; `signVerdictReceipt()` throws if `pqSeed === privateKey` or if PQ signing fails.
   - `verifyVerdictReceipt()` fails closed: it requires an explicit `expectedSigner` and `expectedPqFingerprint`, requires the `postQuantum` block by default (`requirePostQuantum = true`), validates EIP-712 domain parameters, checks `verdictLabel` consistency against the signed `verdict` code, binds the EIP-712 domain into the `ML-DSA-65` payload, and rejects expired receipts.
   - `verifyPassport()` additionally recomputes `promptHash` from outer passport and `agentDelegation` fields so no unsigned outer metadata (`decision`, `maxDailyUsd`, `allowedActions`, `humanBacked`) can be forged.

3. **Human → AI Agent Delegation Authorization:**
   - The hosted MoE402 Passport API (`POST /api/x402/passport` with `mode: "agent_delegation"`) never accepts self-asserted `humanVerified` flags. It requires a fresh, cryptographically verified EIP-191 `ownerSignature` (or a server-verified ZKPassport proof) and determines `humanBacked` exclusively from server-side Base EAS or ZKPassport verification.
   - Relying-party middleware must also verify caller proof-of-possession (`delegatedAgentAddress`) and enforce cumulative daily spend limits server-side.

4. **Device Vault Storage (`AES-256-GCM`):**
   - Uses WebAuthn PRF (`HKDF-SHA256` → `AES-256-GCM`) where supported, or `PBKDF2-SHA256` (**600,000 iterations**, minimum 10-character passphrase) fallback.
   - Creating a new vault refuses to silently overwrite an existing local vault unless `{ overwrite: true }` is explicitly passed.
   - Browser WebAuthn PRF output passes through JS before `HKDF-SHA256` derivation (standard WebCrypto boundary). On Safari, script-written `localStorage` can be evicted after 7 days unless installed to the Home Screen — always prompt users to save an encrypted backup via `exportEncryptedVaultJson()`.

5. **Honest Upstream Boundaries:**
   - Underlying L1 wallet transactions (`secp256k1`/`Ed25519`) and government-issued NFC passport chip signatures (ICAO 9303 RSA/ECDSA) remain classical until those upstream standards migrate to Post-Quantum primitives.

## Responsible Disclosure

Please report any cryptographic or smart-contract vulnerabilities privately to **hello@moe402.com**. Do not open public issues for active security vulnerabilities.
