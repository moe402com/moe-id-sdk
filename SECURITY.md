# Security Policy — MoE-ID SDK

## Cryptographic Guarantees & Honest Boundaries

MoE-ID is designed for **Zero-PII privacy** and **Post-Quantum signature resilience**:

1. **Zero Data Egress (Harvest-Now-Decrypt-Later Immune):**
   - Local-RAM identity commitments (`createLocalZeroPiiCommitment`) and local AES-256-GCM vault encryption (`biometricVault.ts`) never transmit raw personal documents, secret salts, or PII over any network.
2. **Post-Quantum Signatures (`NIST FIPS 204 ML-DSA-65`):**
   - Every hybrid receipt and MoE-ID Passport is dual-signed with classical **EIP-712 (`secp256k1`)** and **NIST FIPS 204 `ML-DSA-65`** (NIST Security Level 3 · `1,952 B` public key · `3,309 B` signature) via `@noble/post-quantum`.
   - `verifyVerdictReceipt()` verifies **both** signatures and fails closed on any 1-bit tamper or expired timestamp.
3. **Device Vault Storage (`AES-256-GCM`):**
   - Uses hardware **WebAuthn PRF** (Apple Secure Enclave / Android StrongBox) where supported, with PBKDF2-SHA256 (250,000 iterations) fallback. AES-256-GCM provides 128-bit Post-Quantum security against Grover's algorithm.
4. **Honest Upstream Boundaries:**
   - Underlying L1 wallet transactions (`secp256k1`/`Ed25519`) and government-issued NFC passport chip signatures (ICAO 9303 RSA/ECDSA) remain classical until those upstream standards migrate to Post-Quantum primitives.

## Responsible Disclosure

Please report any cryptographic or smart-contract vulnerabilities privately to **hello@moe402.com**. Do not open public issues for active security vulnerabilities.
