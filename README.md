# MoE-ID SDK (`@moe402/moe-id-sdk`)

> **Open-source Zero-PII Post-Quantum Digital Identity (`NIST FIPS 204 ML-DSA-65` + `EIP-712`), Phone Secure Enclave Vault (`AES-256-GCM`), Physical NFC Passport & Base EAS Bridge, and Human → AI Agent Delegation SDK for [MoE402](https://moe402.com/id).**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![CI](https://github.com/moe402com/moe-id-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/moe402com/moe-id-sdk/actions/workflows/ci.yml)
[![NIST FIPS 204](https://img.shields.io/badge/Post--Quantum-NIST%20FIPS%20204%20ML--DSA--65-blue.svg)](#post-quantum-cryptographic-matrix)
[![Live PWA](https://img.shields.io/badge/Live%20App-moe402.com%2Fid-brightgreen.svg)](https://moe402.com/id)

---

## Table of Contents

1. [Why MoE-ID Exists](#why-moe-id-exists)
2. [Architecture Overview](#architecture-overview)
3. [Post-Quantum Cryptographic Matrix (Honest Threat Model)](#post-quantum-cryptographic-matrix)
4. [Industry Use Cases](#industry-use-cases)
5. [Live Mainnet Contracts & Attestor Keys](#live-mainnet-contracts--attestor-keys)
6. [Installation](#installation)
7. [Developer Quickstarts](#developer-quickstarts)
   - [1. Verify a Hybrid EIP-712 + ML-DSA-65 Passport Locally (~2 ms)](#1-verify-a-hybrid-eip-712--ml-dsa-65-passport-locally-2-ms)
   - [2. Express / Next.js Middleware for Human-Backed AI Agents](#2-express--nextjs-middleware-for-human-backed-ai-agents)
   - [3. Zero-PII Local-RAM Identity Commitments (0 Bytes Uploaded)](#3-zero-pii-local-ram-identity-commitments-0-bytes-uploaded)
   - [4. Phone Secure Enclave Vault (Face ID / Touch ID + AES-256-GCM)](#4-phone-secure-enclave-vault-face-id--touch-id--aes-256-gcm)
   - [5. Bridge Coinbase Verifications (Base EAS) Across 7 Chains](#5-bridge-coinbase-verifications-base-eas-across-7-chains)
   - [6. Physical Biometric NFC Passports (ZKPassport, 130+ Countries)](#6-physical-biometric-nfc-passports-zkpassport-130-countries)
   - [7. Solidity Smart-Contract Verification with Replay Protection](#7-solidity-smart-contract-verification-with-replay-protection)
   - [8. Zero-Key MCP Integration for Autonomous AI Agents](#8-zero-key-mcp-integration-for-autonomous-ai-agents)
8. [REST API Reference (`/api/x402/passport`)](#rest-api-reference-apix402passport)
9. [SDK API Reference](#sdk-api-reference)
10. [Development & Testing](#development--testing)
11. [Roadmap](#roadmap)
12. [Security & License](#security--license)

---

## Why MoE-ID Exists

Humans, regulated enterprises, and autonomous AI agents face a fundamental identity paradox:

- **Web2 KYC is a honeypot:** Uploading passports, SSNs, or medical/corporate files to centralized vendors creates catastrophic breach liability and permanent loss of user privacy.
- **Public blockchains cannot hold PII:** Storing personal identity on-chain violates HIPAA/GDPR and permanently doxxes users.
- **Autonomous AI agents lack verifiable trust:** DeFi vaults, RWA issuers, and B2B APIs want to accept AI agents, but cannot distinguish a legitimate human-backed agent with spend limits from a sanctioned wallet, drainer, or sybil bot.

**MoE-ID solves all three with one composable stack:**
1. **Verify Privately on Device (0 Bytes of PII Uploaded):** Prove `Unique Human`, `18+`, and `Non-Sanctioned` via a physical biometric NFC passport (130+ countries via Apache 2.0 ZKPassport), an existing **Coinbase Verifications (Base EAS)** attestation, or a **Local-RAM salted commitment** — zero raw personal data ever touches MoE402 servers.
2. **Lock Locally in Hardware Silicon:** Store your Zero-PII Identity Cards and secret salts strictly encrypted on your phone via **Apple Secure Enclave / Android StrongBox (WebAuthn PRF) + `AES-256-GCM`**.
3. **Hybrid Post-Quantum Attestation + Live On-Chain Neural Risk AI:** Combine live 6-chain smart-contract neural risk checks (`wallet-risk-v1`, `tx-drainer-v1`, `rwa-compliance-v1`) with dual signatures — **classical `EIP-712`** (cheap Solidity verification) + **NIST FIPS 204 `ML-DSA-65`** (`3,309 B` post-quantum lattice signature, verified locally in ~2 ms).
4. **Human → AI Agent Delegation:** Verified humans mint scoped, short-lived, revocable Passports (`maxDailyUsd`, `allowedActions`, `ownerZeroPiiCommitment`) so autonomous AI agents can transact safely without revealing who owns them.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Device["User Phone / Browser RAM (0 Bytes PII Egress)"]
        A["Physical NFC Passport (ZKPassport) / Local Credential"]
        B["WebAuthn Secure Enclave (Face ID / Touch ID)"]
        C["AES-256-GCM Local Vault + 256-bit Secret Salt"]
        D["Irreversible Zero-PII Commitment (SHA-256)"]
        A --> D
        B --> C
        D --> C
    end

    subgraph OnChain["MoE402 7-Chain Network"]
        E["Coinbase Verifications (Base EAS)"]
        F["125 Live On-Chain Neural Nets (EVMN-v1 / Solana SBF)"]
        G["Hybrid Signer: EIP-712 + NIST FIPS 204 ML-DSA-65"]
        E --> G
        F --> G
    end

    subgraph Consumers["Verifiers (Zero Trust Required)"]
        H["Solidity Vaults & Privacy Pools (MoE402ReceiptVerifier.sol)"]
        I["Enterprise APIs & Healthcare / Fintech Backends"]
        J["Autonomous AI Agents (MCP / x402 Delegation)"]
    end

    D -- "Commitment Hash Only (No PII)" --> G
    G -- "Hybrid PQ Passport (300s-3600s TTL)" --> C
    G --> H
    G --> I
    G --> J
```

---

## Post-Quantum Cryptographic Matrix

We believe security teams deserve **complete cryptographic honesty** rather than marketing hype. Here is the exact quantum posture of every layer in MoE-ID today:

| Layer | Primitive Used | Post-Quantum Status Today | Notes |
|---|---|---|---|
| **User Privacy / PII Data** | Zero-Data-Egress Local RAM (0 bytes sent over wire) | **100% Immune (HNDL-Safe)** | No sensitive data crosses TLS or hits any server database; nothing exists to harvest & decrypt on Q-Day. |
| **Passport Signatures** | **NIST FIPS 204 `ML-DSA-65`** (`1,952 B` PK · `3,309 B` sig) + `EIP-712` | **Post-Quantum Safe (NIST Level 3 · 192-bit)** | Hybrid dual-signed via `@noble/post-quantum`. Cannot be forged by Shor's algorithm; verifies locally in ~2 ms. |
| **On-Device Vault Encryption** | **`AES-256-GCM`** (keyed via WebAuthn PRF or PBKDF2-SHA256) | **Post-Quantum Safe (128-bit Grover-Safe)** | Symmetric 256-bit keys retain 128-bit security against Grover's algorithm. |
| **Identity Commitments & Model Pins** | **`SHA-256` / `keccak256`** (256-bit salted) | **Post-Quantum Safe (128-bit Grover-Safe)** | Irreversible; quantum computers cannot invert salted 256-bit commitments to recover PII. |
| **On-Chain Neural AI Weights** | `OCAWv4` / `EVMN-v1` Int4/Int8 deterministic integer arithmetic | **Post-Quantum Safe** | Pure integer math pinned by `SHA-256`; zero elliptic curves inside inference. |
| **Upstream L1 Wallets & Gov NFC Chips** | `secp256k1` / `Ed25519` / ICAO 9303 RSA-ECDSA & Noir SNARKs | **Classical Upstream (Migrating)** | Depends on L1 PQ account abstraction & STARK migration; past user privacy remains protected because 0 bytes of PII ever leave the device. |

---

## Industry Use Cases

### 1. Coinbase / Base & Multi-Chain DeFi
- **Portable Verified Human:** Millions of Base wallets already hold non-revoked **Coinbase Verifications (Base EAS)** attestations. MoE-ID reads Base EAS live (`0x2c7e…619C`), wraps the status inside an unlinkable Zero-PII Commitment, and signs a **Hybrid `EIP-712` + `ML-DSA-65` Passport** portable to **Ethereum L1, Arbitrum One, Solana, Circle Arc, HyperEVM, and Bitcoin**.
- **Compliant Agentic Commerce (`x402` / AgentKit):** Verified humans delegate scoped daily spend caps (`$25/day`, `swap`, `pay_x402`) to their autonomous agents without exposing their personal wallet or identity.

### 2. Healthcare & Clinical AI (HIPAA Safe-Harbor)
- Pulls immutable 20 KB compliance models directly from on-chain bytecode into local browser/device RAM so Protected Health Information (PHI) never leaves the clinic's device (zero third-party cloud BAA exposure, HNDL-immune), paired with **NIST FIPS 204 `ML-DSA-65`** verifiable audit receipts.

### 3. Banking, RWA & Compliant Privacy Pools
- **Proof-of-Innocence:** Combines deterministic OFAC screening + live 138,397-gas on-chain neural scoring (`wallet-risk-v1`, `rwa-compliance-v1`) + Zero-PII human commitments so Privacy Pools and tokenized T-Bill vaults stay compliant without doxxing honest users.

### 4. Universal Human Verification (No Exchange Required)
- Anyone in **130+ countries** with a biometric ePassport can tap their passport to their phone via Apache 2.0 **ZKPassport**, prove `Unique Human` + `18+` + `Non-Sanctioned` locally, and mint a Hybrid Post-Quantum MoE-ID Passport with zero centralized KYC vendor.

---

## Live Mainnet Contracts & Attestor Keys

| Component | Network | Address / Endpoint |
|---|---|---|
| **MoE-ID Mobile PWA** | Web / iOS / Android | https://moe402.com/id |
| **Passport Mint & Discovery API** | HTTPS (`x402`) | `https://moe402.com/api/x402/passport` |
| **Zero-Key MCP Server (28 Tools)** | Streamable HTTP | `https://moe402.com/api/mcp` |
| **`MoE402ReceiptVerifier.sol`** | Ethereum Mainnet (1) | `0xcdcc464fdd1ee0f51f937a1b26200b553d7e9e62` |
| **Trusted `EIP-712` Attestor** | Multi-Chain | `0x19dbDea29a4d5Da621a5612Ba82D13489b636B73` |
| **Live `ML-DSA-65` (FIPS 204) Fingerprint** | Multi-Chain | `0x062011d6e6cb81fe96af6386316efabb9dfb0ec1fe73275af54a0e85837c5f41` |
| **Base Coinbase Verifications Indexer** | Base Mainnet (8453) | `0x2c7eE1E5f416dfF40054c27A62f7B357C4E8619C` |
| **Base Canonical EAS Predeploy** | Base Mainnet (8453) | `0x4200000000000000000000000000000000000021` |

---

## Installation

```bash
git clone https://github.com/moe402com/moe-id-sdk.git
cd moe-id-sdk
npm install
npm run build
```

Zero bloat: only two audited runtime dependencies — **`@noble/post-quantum`** (NIST FIPS 204 `ML-DSA-65`) and **`viem`** (`EIP-712` & Base EAS RPC).

---

## Developer Quickstarts

### 1. Verify a Hybrid `EIP-712` + `ML-DSA-65` Passport Locally (~2 ms)

```ts
import {
  verifyVerdictReceipt,
  MOE402_LIVE_CONSTANTS,
} from "@moe402/moe-id-sdk";

// 1. Mint a live Passport (25 free calls per IP/wallet, then $0.01 USDC)
const res = await fetch(MOE402_LIVE_CONSTANTS.passportApiUrl, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    subjectAddress: "0x849151d7D0bF1F34b70d5caD5149D28CC2308bf1",
    chain: "base",
    mode: "privacy_pool",
  }),
});
const passport = await res.json();

// 2. Independently verify BOTH classical EIP-712 AND post-quantum ML-DSA-65 locally:
const check = await verifyVerdictReceipt({
  signed: passport.verdictReceipt,
  expectedSigner: MOE402_LIVE_CONSTANTS.trustedEip712Attestor,
  expectedPqFingerprint: MOE402_LIVE_CONSTANTS.pqAttestorFingerprint,
});

if (!check.valid || !check.postQuantumValid) {
  throw new Error(`Invalid MoE-ID Passport: ${check.reason}`);
}

console.log({
  decision: passport.decision,                         // "ALLOW"
  verifiedHuman: passport.humanVerification.verifiedHuman, // true (Base EAS)
  eip712Valid: check.eip712Valid,                      // true
  postQuantumValid: check.postQuantumValid,            // true
  algorithm: check.postQuantumAlgorithm,               // "ML-DSA-65"
});
```

### 2. Express / Next.js Middleware for Human-Backed AI Agents

Gate any API route so only verified, non-sanctioned, human-backed AI agents within their delegated spend limit can execute:

```ts
import {
  verifyVerdictReceipt,
  MOE402_LIVE_CONSTANTS,
  type SignedVerdictReceipt,
} from "@moe402/moe-id-sdk";

export async function verifyAgentDelegationHeader(rawHeader: string, requiredAction: string, orderUsd: number) {
  const passport = JSON.parse(Buffer.from(rawHeader, "base64").toString("utf8")) as {
    decision: string;
    verdictReceipt: SignedVerdictReceipt;
    agentDelegation?: {
      delegatedAgentAddress: string;
      ownerZeroPiiCommitment: string;
      humanBacked: boolean;
      maxDailyUsd: number;
      allowedActions: string[];
    };
  };

  // 1. Cryptographically verify Hybrid EIP-712 + NIST FIPS 204 ML-DSA-65 signature & expiry
  const sigCheck = await verifyVerdictReceipt({
    signed: passport.verdictReceipt,
    expectedSigner: MOE402_LIVE_CONSTANTS.trustedEip712Attestor,
    expectedPqFingerprint: MOE402_LIVE_CONSTANTS.pqAttestorFingerprint,
  });
  if (!sigCheck.valid || !sigCheck.postQuantumValid) {
    return { allowed: false, reason: sigCheck.reason || "Invalid PQ signature" };
  }

  // 2. Enforce risk decision + delegation policy
  const del = passport.agentDelegation;
  if (passport.decision !== "ALLOW" || !del) {
    return { allowed: false, reason: "Missing valid agent delegation or blocked risk verdict" };
  }
  if (!del.allowedActions.includes(requiredAction)) {
    return { allowed: false, reason: `Action "${requiredAction}" not permitted by owner delegation` };
  }
  if (orderUsd > del.maxDailyUsd) {
    return { allowed: false, reason: `Order $${orderUsd} exceeds delegated cap $${del.maxDailyUsd}/day` };
  }

  return {
    allowed: true,
    agentAddress: del.delegatedAgentAddress,
    ownerZeroPiiCommitment: del.ownerZeroPiiCommitment,
    humanBacked: del.humanBacked,
  };
}
```

### 3. Zero-PII Local-RAM Identity Commitments (0 Bytes Uploaded)

Hash and salt sensitive credentials inside browser/device RAM before requesting a Passport:

```ts
import { createLocalZeroPiiCommitment } from "@moe402/moe-id-sdk";

const localCommit = await createLocalZeroPiiCommitment({
  walletAddress: "0xYourWallet",
  privateClaimText: "Accredited Investor CPA Letter #994821 — Jane Doe", // Stays strictly in RAM
});

console.log(localCommit.bytesUploaded); // 0
// Store `localCommit.saltHex` locally in your encrypted phone vault.
// Pass ONLY `localCommit.commitmentHex` in POST /api/x402/passport -> { localCommitment }.
```

### 4. Phone Secure Enclave Vault (Face ID / Touch ID + `AES-256-GCM`)

```ts
import {
  isPlatformPasskeyAvailable,
  createSecureEnclaveVault,
  unlockSecureEnclaveVault,
  createPassphraseVault,
  saveUnlockedVaultPayload,
  wipeLocalVault,
} from "@moe402/moe-id-sdk";

// On iPhone Safari, Android Chrome, or Mac Touch ID:
const hasBiometrics = await isPlatformPasskeyAvailable();
const vault = hasBiometrics
  ? await createSecureEnclaveVault() // WebAuthn PRF -> Hardware Secure Enclave -> AES-256-GCM
  : await createPassphraseVault("my-local-device-pin"); // PBKDF2-SHA256 (250k iters) -> AES-256-GCM
```

### 5. Bridge Coinbase Verifications (Base EAS) Across 7 Chains

```ts
import { checkCoinbaseVerificationsOnBase } from "@moe402/moe-id-sdk";

const eas = await checkCoinbaseVerificationsOnBase("0x849151d7D0bF1F34b70d5caD5149D28CC2308bf1");
console.log(eas);
// -> {
//   checkedOnBase: true,
//   verifiedHuman: true,
//   verifiedAccount: true,
//   attestationUid: "0x83f13fcd31e366a1832f99bc8fad4ce760f6830e8bbf21224176a8cee199225f",
//   provider: "Coinbase Verifications (Base EAS)",
//   portableCrossChain: true
// }
```

### 6. Physical Biometric NFC Passports (ZKPassport, 130+ Countries)

Open **[https://moe402.com/id](https://moe402.com/id)** → **Mint Human ID** → **`Scan Physical Passport (NFC)`**, or submit a verified `@zkpassport/sdk` proof payload directly to `POST /api/x402/passport`:

```json
{
  "subjectAddress": "0xYourWallet",
  "chain": "ethereum",
  "mode": "privacy_pool",
  "zkPassportProof": {
    "proofs": ["...Noir ZKProof results generated locally on phone..."],
    "queryResult": { "...": "..." },
    "requireAgeOver18": true,
    "requireSanctionsCheck": true
  }
}
```

MoE402 reconstructs the exact query server-side (`gte("age", 18)` + `sanctions("all", "all")`), rejects `devMode` mock proofs, verifies Tier 1 government-signed NFC chip credentials, and wraps the unique nullifier into a Hybrid `EIP-712` + `ML-DSA-65` Passport.

### 7. Solidity Smart-Contract Verification with Replay Protection

Copy [`contracts/MoE402ReceiptVerifier.sol`](./contracts/MoE402ReceiptVerifier.sol) or call the live Ethereum Mainnet deployment (`0xcdcc464fdd1ee0f51f937a1b26200b553d7e9e62`):

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MoE402ReceiptVerifier} from "./MoE402ReceiptVerifier.sol";

contract PrivacyVaultGate {
    MoE402ReceiptVerifier public immutable verifier;
    mapping(bytes32 => bool) public usedReceipts;

    constructor(address verifier_) {
        verifier = MoE402ReceiptVerifier(verifier_);
    }

    function depositWithPassport(
        MoE402ReceiptVerifier.VerdictReceipt calldata r,
        bytes calldata sig,
        bytes32 expectedPromptHash,
        bytes32 expectedModelWeightsHash
    ) external payable {
        require(r.chainId == block.chainid, "Wrong chain");
        require(r.promptHash == expectedPromptHash, "Context mismatch");

        bytes32 receiptId = verifier.hashReceipt(r);
        require(!usedReceipts[receiptId], "Receipt already consumed");
        usedReceipts[receiptId] = true;

        // Reverts unless validly signed by MoE402, unexpired, ALLOW/PASS, score >= 70, and exact weight pin
        verifier.requireFreshPass(r, sig, 70, expectedModelWeightsHash);

        // Proceed with compliant private deposit...
    }
}
```

### 8. Zero-Key MCP Integration for Autonomous AI Agents

Add MoE402's 28-tool Streamable HTTP MCP server to Claude, Cursor, Codex, or Bankr with **zero API keys**:

```json
{
  "mcpServers": {
    "moe402": {
      "url": "https://moe402.com/api/mcp"
    }
  }
}
```

Call tool `moe402_x402_passport` to mint or inspect a Hybrid `EIP-712` + `ML-DSA-65` Passport directly inside any agent workflow.

---

## REST API Reference (`/api/x402/passport`)

### `GET https://moe402.com/api/x402/passport`
Returns the live **Post-Quantum Attestor public key fingerprint** (`postQuantumAttestor`), x402 `$0.01` USDC billing schema, and supported chains/modes.

### `POST https://moe402.com/api/x402/passport`

| Field | Type | Required | Description |
|---|---|---|---|
| `subjectAddress` | `string` | Yes | `0x` EVM address or Base58 Solana address to attest. |
| `chain` | `string` | No | `ethereum`, `base` (default), `arbitrum`, `solana`, `arc`, or `hyperliquid`. |
| `mode` | `string` | No | `kya` (default), `privacy_pool`, `rwa_transfer`, or `agent_delegation`. |
| `localCommitment` | `0x...` (64 hex) | No | Optional 256-bit salted SHA-256 commitment computed locally in device RAM. |
| `zkPassportProof` | `object` | No | Optional physical NFC passport Noir ZK proof bundle (`proofs`, `queryResult`). |
| `delegation` | `object` | No | For `mode: "agent_delegation"`: `{ ownerCommitment, maxDailyUsd, allowedActions, humanVerified }`. |
| `targetContract` | `string` | No | Optional vault/hook contract address bound into `promptHash` to prevent cross-contract replay. |
| `action` | `string` | No | Optional action label (`deposit`, `withdraw`, `swap`) bound into `promptHash`. |
| `nonce` | `string` | No | Optional single-use nonce bound into `promptHash`. |
| `ttlSeconds` | `number` | No | Freshness window `60..3600` (default `300` seconds). |

**Pricing:** **25 free calls** per wallet/IP (500 free calls for registered partners at [moe402.com/partners](https://moe402.com/partners)), then **$0.01 Base USDC** via x402 or Universal `$0.50` Credits (`$0.00` on `[ABSTAIN]`).

---

## SDK API Reference

- **Post-Quantum Crypto (`src/postQuantumIdentity.ts`)**
  - `signVerdictPostQuantum(fields, seedSecret)` — Signs canonical verdict fields with NIST FIPS 204 `ML-DSA-65`.
  - `verifyVerdictPostQuantum({ fields, pq, expectedFingerprint })` — Cryptographically verifies a `3,309 B` `ML-DSA-65` signature (~2 ms).
  - `createLocalZeroPiiCommitment({ walletAddress, privateClaimText, customSaltHex })` — Generates a 256-bit salted Zero-PII commitment locally (`bytesUploaded: 0`).
  - `getPublicPqAttestorInfo(seedSecret)` — Returns algorithm metadata and SHA-256 public key fingerprint.
- **Hybrid Receipts (`src/verdictReceipt.ts`)**
  - `signVerdictReceipt(params)` — Issues a dual-signed `EIP-712` + `ML-DSA-65` `SignedVerdictReceipt`.
  - `verifyVerdictReceipt({ signed, expectedSigner, expectedPqFingerprint, nowSec })` — Fail-closed verification of both classical `EIP-712` and post-quantum `ML-DSA-65` signatures plus TTL expiry.
- **Phone Secure Enclave Vault (`src/biometricVault.ts`)**
  - `isPlatformPasskeyAvailable()` — Detects Face ID / Touch ID / Android StrongBox WebAuthn support.
  - `createSecureEnclaveVault()` / `unlockSecureEnclaveVault()` — WebAuthn PRF → `AES-256-GCM` device vault.
  - `createPassphraseVault(pin)` / `unlockPassphraseVault(pin)` — PBKDF2-SHA256 (250k rounds) → `AES-256-GCM` fallback.
  - `encryptVaultPayload(key, payload)` / `decryptVaultPayload(key, ivHex, ciphertextHex)` — Pure `AES-256-GCM` helpers.
- **Base EAS Bridge (`src/coinbaseEasBridge.ts`)**
  - `checkCoinbaseVerificationsOnBase(walletAddress)` — Reads live non-revoked Coinbase Verified Account & Verified Country EAS attestations from Base Mainnet.

---

## Development & Testing

```bash
npm install
npm run typecheck
npm run build
npm test
```

All cryptographic tests verify:
- Real **NIST FIPS 204 `ML-DSA-65`** keygen, signing (`3,309 B`), verification (`~1–2 ms`), and 1-bit tamper rejection.
- End-to-end **Hybrid `EIP-712` + `ML-DSA-65`** receipt verification and fail-closed rejection on mutated PQ signatures.
- **Zero-PII Local-RAM commitments** (zero plaintext leakage) and **`AES-256-GCM` vault** encryption/decryption + wrong-key rejection.

---

## Roadmap

- **Live Today:** Hybrid `EIP-712` + `NIST FIPS 204 ML-DSA-65` Passports, Physical NFC ePassports (ZKPassport), Coinbase Verifications (Base EAS) cross-chain bridge, Human → AI Agent Delegation, and Face ID / AES-256 Web PWA (`/id`).
- **Next:** Native iOS & Android **MoE-ID** mobile app with direct Apple **CoreNFC (`NFCISO7816Tag`)** + Android **`IsoDep`** passport scanning (zero companion app handoff).
- **Upcoming:** `zkTLS` web-proof connectors (prove bank/brokerage accreditation or GitHub org ownership without sharing logins), Confidential TEE document verification for unstructured enterprise KYB/HIPAA PDFs, and hash-based **STARK** client proofs for 100% end-to-end post-quantum identity.

---

## Security & License

- **Security disclosures:** See [SECURITY.md](./SECURITY.md) or email `hello@moe402.com`.
- **Live Demo & Docs:** [moe402.com/id](https://moe402.com/id) · [moe402.com/docs](https://moe402.com/docs) · [moe402.com/labs](https://moe402.com/labs)
- **License:** [MIT License](./LICENSE)
