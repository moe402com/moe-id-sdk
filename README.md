# MoE-ID SDK (`@moe402/moe-id-sdk`)

> **Open-source Zero-PII Post-Quantum Digital Identity (`NIST FIPS 204 ML-DSA-65` + `EIP-712`), Phone Secure Enclave Vault (`AES-256-GCM`), Base EAS Bridge & AI Agent Delegation SDK for [MoE402](https://moe402.com/id).**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

MoE-ID solves the privacy + compliance bottleneck for **humans, institutions, and autonomous AI agents** across **7 live blockchains** (Ethereum L1, Base, Arbitrum One, Solana, Circle Arc, HyperEVM, and Bitcoin L1):

- **Zero PII Stored or Uploaded:** Raw documents, physical NFC passport data (via Apache 2.0 ZKPassport), and private local credentials never leave the user's device — immune to **Harvest-Now-Decrypt-Later (HNDL)**.
- **Hybrid Classical + Post-Quantum Signatures:** Every MoE-ID Passport and Oracle Verdict Receipt is dual-signed with **EIP-712 (`secp256k1`)** (verifiable on-chain via `MoE402ReceiptVerifier.sol`) AND **NIST FIPS 204 `ML-DSA-65`** (`3,309 B` signature, verified in ~2 ms locally in browser or Node).
- **Phone Secure Enclave Vault:** Locks Zero-PII Identity Cards and local secret salts strictly on-device with **Face ID / Touch ID (WebAuthn PRF) + AES-256-GCM**.
- **Human → AI Agent Delegation:** Verified humans issue scoped, short-lived, revocable Passports (`maxDailyUsd`, `allowedActions`, `ownerZeroPiiCommitment`) so autonomous AI agents can transact safely with DeFi vaults, RWA platforms, and APIs without doxxing their human owner.
- **Universal Verification Rails:** Works globally via **Physical NFC Biometric Passports (130+ countries via ZKPassport)**, **Coinbase Verifications (Base EAS)**, or **Live On-Chain Neural Risk AI (`EVMN-v1` / Solana SBF)**.

---

## Live Mainnet Endpoints & Verified Constants

| Component | Value |
|---|---|
| **Live MoE-ID Mobile PWA** | https://moe402.com/id |
| **Passport API (25 Free Calls, then `$0.01`)** | `GET / POST https://moe402.com/api/x402/passport` |
| **Zero-Key MCP Server (28 Tools)** | `https://moe402.com/api/mcp` (`moe402_x402_passport`) |
| **Ethereum L1 `MoE402ReceiptVerifier.sol`** | `0xcdcc464fdd1ee0f51f937a1b26200b553d7e9e62` |
| **Trusted `EIP-712` Attestor** | `0x19dbDea29a4d5Da621a5612Ba82D13489b636B73` |
| **Live `ML-DSA-65` (FIPS 204) Key Fingerprint** | `0x062011d6e6cb81fe96af6386316efabb9dfb0ec1fe73275af54a0e85837c5f41` |
| **Base Coinbase Verifications Indexer (EAS)** | `0x2c7eE1E5f416dfF40054c27A62f7B357C4E8619C` |

---

## Quickstart

### 1. Verify a Hybrid `EIP-712` + `ML-DSA-65` MoE-ID Passport Locally (~2 ms)

```ts
import {
  verifyVerdictReceipt,
  MOE402_LIVE_CONSTANTS,
} from "@moe402/moe-id-sdk";

const res = await fetch("https://moe402.com/api/x402/passport", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    subjectAddress: "0x849151d7D0bF1F34b70d5caD5149D28CC2308bf1",
    chain: "base",
    mode: "privacy_pool",
  }),
});
const passport = await res.json();

// Verify BOTH classical EIP-712 AND NIST FIPS 204 ML-DSA-65 locally (zero server trust):
const check = await verifyVerdictReceipt({
  signed: passport.verdictReceipt,
  expectedPqFingerprint: MOE402_LIVE_CONSTANTS.pqAttestorFingerprint,
});

console.log(check);
// -> { valid: true, expired: false, eip712Valid: true, postQuantumValid: true, postQuantumAlgorithm: "ML-DSA-65" }
```

### 2. Create a Zero-PII Local-RAM Commitment (0 Bytes Uploaded)

```ts
import { createLocalZeroPiiCommitment } from "@moe402/moe-id-sdk";

const commit = await createLocalZeroPiiCommitment({
  walletAddress: "0xYourWallet",
  privateClaimText: "Accredited Investor Letter #994821", // NEVER leaves device RAM
});

// Send ONLY `commit.commitmentHex` to POST /api/x402/passport (0 bytes of PII sent)
```

### 3. Authorize an Autonomous AI Agent (Human → Agent Delegation)

```bash
curl -X POST https://moe402.com/api/x402/passport \
  -H "Content-Type: application/json" \
  -d '{
    "subjectAddress": "0xYourAIAgentWallet",
    "chain": "base",
    "mode": "agent_delegation",
    "ttlSeconds": 3600,
    "delegation": {
      "ownerCommitment": "0x<your-zero-pii-human-commitment>",
      "maxDailyUsd": 25,
      "allowedActions": ["oracle", "pay_x402", "swap"],
      "humanVerified": true
    }
  }'
```

### 4. Verify On-Chain in Solidity (`contracts/MoE402ReceiptVerifier.sol`)

```solidity
IMoE402ReceiptVerifier(0xcdcc464fdd1ee0f51f937a1b26200b553d7e9e62)
  .requireFreshPass(receipt, signature, 70, expectedModelWeightsHash);
```

---

## Run Tests Locally

```bash
npm install
npm run typecheck
npm test
```

## Repository Contents

- `src/postQuantumIdentity.ts` — NIST FIPS 204 `ML-DSA-65` signing, verification, and 256-bit Zero-PII salted commitments
- `src/verdictReceipt.ts` — Hybrid `EIP-712` + `ML-DSA-65` receipt signing & fail-closed verification
- `src/biometricVault.ts` — Hardware Secure Enclave (WebAuthn PRF Face ID / Touch ID) + `AES-256-GCM` device vault
- `src/coinbaseEasBridge.ts` — Live Base Mainnet Coinbase Verifications EAS attestation reader
- `contracts/MoE402ReceiptVerifier.sol` — Verified Ethereum L1 Solidity `EIP-712` receipt verifier
- `test/moeIdSdk.test.ts` — End-to-end cryptographic unit test suite

## License

MIT — see [LICENSE](./LICENSE).
