# MoE-ID SDK (`@moe402/moe-id-sdk`)

> **Open-source Zero-PII Post-Quantum Digital Identity (`NIST FIPS 204 ML-DSA-65` + `EIP-712`), Browser/Phone Encrypted Vault (`AES-256-GCM` + WebAuthn PRF), Base EAS Bridge, and Fail-Closed Passport Verifier for [MoE402](https://moe402.com/id).**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![CI](https://github.com/moe402com/moe-id-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/moe402com/moe-id-sdk/actions/workflows/ci.yml)
[![NIST FIPS 204](https://img.shields.io/badge/Post--Quantum-NIST%20FIPS%20204%20ML--DSA--65-blue.svg)](#post-quantum-cryptographic-matrix)
[![Live PWA](https://img.shields.io/badge/Live%20App-moe402.com%2Fid-brightgreen.svg)](https://moe402.com/id)

---

## Scope & Honest Architecture

This repository ships the **client- and verifier-side TypeScript SDK + Solidity receipt verifier** (`contracts/MoE402ReceiptVerifier.sol`):
- **Included in this SDK:**
  - Fail-closed Hybrid `EIP-712` + `NIST FIPS 204 ML-DSA-65` receipt & passport verification (`verifyVerdictReceipt`, `verifyPassport`, `buildPassportPromptString`, `buildAgentDelegationAuthMessage`).
  - Independent-seed `ML-DSA-65` + `EIP-712` receipt signing (`signVerdictReceipt`, `signVerdictPostQuantum`).
  - Local-RAM 256-bit salted Zero-PII commitments (`createLocalZeroPiiCommitment`).
  - Browser/Phone `AES-256-GCM` vault with WebAuthn PRF / `PBKDF2-SHA256` (600,000 rounds), overwrite protection, and encrypted JSON backup export/import (`biometricVault.ts`).
  - Browser-safe Base Mainnet Coinbase Verifications EAS reader (`checkCoinbaseVerificationsOnBase`) verifying canonical attester, schema, recipient, revocation, and expiry.
  - Ethereum L1 / EVM Solidity verifier (`contracts/MoE402ReceiptVerifier.sol`).
- **Hosted on the MoE402 Server (`https://moe402.com/api/x402/passport`):**
  - Live 6-chain on-chain neural risk scoring (`wallet-risk-v1`, `rwa-compliance-v1`), OFAC screening, server-side `@zkpassport/sdk` NFC passport Noir proof verification, EIP-191 owner delegation signature verification, and issuing signed MoE-ID Passports using an independent production `MOE402_PQ_ATTESTOR_SEED`.

---

## Post-Quantum Cryptographic Matrix (Honest Threat Model)

| Layer | Primitive Used | Post-Quantum Status Today | Notes |
|---|---|---|---|
| **User Privacy / PII Data** | Zero-Data-Egress Local RAM (0 bytes sent over wire) | **100% Immune (HNDL-Safe)** | No raw PII crosses TLS or hits a server database; nothing exists to harvest & decrypt on Q-Day. |
| **Passport Signatures** | **NIST FIPS 204 `ML-DSA-65`** (`1,952 B` PK · `3,309 B` sig) + `EIP-712` | **Post-Quantum Safe (NIST Level 3 · 192-bit)** | Uses a **strictly independent** 256-bit `MOE402_PQ_ATTESTOR_SEED` (never derived from ECDSA keys). Cannot be forged by Shor's algorithm even if ECDSA breaks; verifies locally in ~2 ms. |
| **On-Device Vault Encryption** | **`AES-256-GCM`** via WebAuthn PRF + HKDF-SHA256 or PBKDF2-SHA256 (600k iters) | **Post-Quantum Safe (128-bit Grover-Safe)** | Non-extractable WebCrypto `CryptoKey`. Note: WebAuthn PRF output passes through browser JS before `HKDF-SHA256` derivation (standard browser WebCrypto boundary). |
| **Identity Commitments & Model Pins** | **`SHA-256` / `keccak256`** (256-bit salted) | **Post-Quantum Safe (128-bit Grover-Safe)** | Irreversible salted 256-bit commitments; no unsalted claim hashes are emitted. |
| **On-Chain Neural AI Weights** | `OCAWv4` / `EVMN-v1` Int4/Int8 deterministic integer arithmetic | **Post-Quantum Safe** | Pure integer math pinned by `SHA-256`; zero elliptic curves inside inference. |
| **Upstream L1 Wallets & Gov NFC Chips** | `secp256k1` / `Ed25519` / ICAO 9303 RSA-ECDSA & Noir SNARKs | **Classical Upstream (Migrating)** | Depends on L1 PQ account abstraction & STARK migration; past user privacy remains protected because 0 bytes of PII ever leave the device. |

---

## Live Mainnet Contracts & Attestor Keys

| Component | Network | Address / Endpoint |
|---|---|---|
| **MoE-ID Mobile PWA** | Web / iOS / Android | https://moe402.com/id |
| **Passport Mint & Discovery API** | HTTPS (`x402`) | `https://moe402.com/api/x402/passport` |
| **Zero-Key MCP Server (28 Tools)** | Streamable HTTP | `https://moe402.com/api/mcp` |
| **`MoE402ReceiptVerifier.sol`** | Ethereum Mainnet (1) | `0xcdcc464fdd1ee0f51f937a1b26200b553d7e9e62` |
| **EIP-712 Verifying Domain** | Base Mainnet (`chainId: 8453`) | `0xE290263A4aeD9c5E9f840BfC3B45300d79302476` (`MoEPaymentRouter`) |
| **Trusted `EIP-712` Attestor** | Multi-Chain | `0x19dbDea29a4d5Da621a5612Ba82D13489b636B73` |
| **Independent `ML-DSA-65` (FIPS 204) Fingerprint** | Multi-Chain | `0x559f2ae19a58e16554cdc1a0e0810313e4572d3a42233bc90f62916cfba3fee3` |
| **Base Coinbase Verifications Indexer** | Base Mainnet (8453) | `0x2c7eE1E5f416dfF40054c27A62f7B357C4E8619C` |
| **Base Canonical Coinbase EAS Attester** | Base Mainnet (8453) | `0x357458739F90461b99789350868CD7CF330Dd7EE` |
| **Base Canonical EAS Predeploy** | Base Mainnet (8453) | `0x4200000000000000000000000000000000000021` |

---

## Installation

Until `@moe402/moe-id-sdk` is published to npm, install directly from GitHub or build from source:

```bash
# Option A: Install directly from GitHub
npm install github:moe402com/moe-id-sdk

# Option B: Clone & build locally
git clone https://github.com/moe402com/moe-id-sdk.git
cd moe-id-sdk
npm ci
npm run build
```

Zero bloat: only two runtime dependencies — **`@noble/post-quantum`** (NIST FIPS 204 `ML-DSA-65`) and **`viem`** (`EIP-712`, `EIP-191`, & Base EAS RPC).

---

## Developer Quickstarts

### 1. Verify a Live Hybrid `EIP-712` + `ML-DSA-65` Passport (~2 ms)

Always use `verifyPassport()` (not raw receipt verification alone) so outer passport metadata (`decision`, `mode`, `chain`, `agentDelegation`) is cryptographically recomputed against the signed `promptHash`:

```ts
import { verifyPassport, MOE402_LIVE_CONSTANTS } from "@moe402/moe-id-sdk";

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

// 2. Fail-closed verification: pins trusted EIP-712 signer, independent ML-DSA-65 fingerprint,
//    canonical EIP-712 domain (8453 / 0xE290…2476), expiry, verdictLabel, AND recomputed promptHash:
const check = await verifyPassport({
  passport,
  expectedSigner: MOE402_LIVE_CONSTANTS.trustedEip712Attestor,
  expectedPqFingerprint: MOE402_LIVE_CONSTANTS.pqAttestorFingerprint,
});

if (!check.valid || !check.postQuantumValid || !check.promptHashMatched) {
  throw new Error(`Invalid MoE-ID Passport: ${check.reason}`);
}
```

### 2. Express / Next.js Middleware for Human-Backed AI Agents

A production middleware **MUST** verify three things:
1. **`verifyPassport()`** — pins the trusted EIP-712 signer + ML-DSA-65 fingerprint AND recomputes `promptHash` so the caller cannot raise `maxDailyUsd`, add scopes, or forge `humanBacked`.
2. **Caller Proof-of-Possession** — verifies an EIP-191 request signature from `delegatedAgentAddress` (with a fresh request nonce/timestamp) so nobody else can replay the agent's passport.
3. **Server-Side Cumulative Daily Spend Ledger** — tracks cumulative USD spent by `delegatedAgentAddress` over the current UTC day (checking `spentTodayUsd + orderUsd <= maxDailyUsd`), not just a single-order cap.

```ts
import { verifyMessage, type Address, type Hex } from "viem";
import {
  verifyPassport,
  MOE402_LIVE_CONSTANTS,
  type VerifiablePassportShape,
} from "@moe402/moe-id-sdk";

export async function verifyAgentRequest(params: {
  passportBase64: string;
  callerAddress: Address;
  callerRequestSignature: Hex;
  requestChallenge: string; // e.g. `${method}:${path}:${requestNonce}:${timestamp}`
  requiredAction: string;
  orderUsd: number;
  getCumulativeDailySpendUsd: (agentAddress: string) => Promise<number>;
}) {
  const passport = JSON.parse(
    Buffer.from(params.passportBase64, "base64").toString("utf8")
  ) as VerifiablePassportShape;

  // 1. Fail-closed signature + promptHash recomputation + action/human/agent binding
  const check = await verifyPassport({
    passport,
    expectedSigner: MOE402_LIVE_CONSTANTS.trustedEip712Attestor,
    expectedPqFingerprint: MOE402_LIVE_CONSTANTS.pqAttestorFingerprint,
    expectedDelegatedAgent: params.callerAddress,
    requiredAction: params.requiredAction,
    requireHumanBacked: true,
  });
  if (!check.valid || !check.postQuantumValid || !check.promptHashMatched) {
    return { allowed: false, reason: check.reason || "Invalid passport" };
  }
  if (passport.decision !== "ALLOW" || !passport.agentDelegation) {
    return { allowed: false, reason: "Passport verdict is not ALLOW" };
  }

  // 2. Prove the HTTP caller actually controls `delegatedAgentAddress`
  const callerControlsAgent = await verifyMessage({
    address: params.callerAddress,
    message: params.requestChallenge,
    signature: params.callerRequestSignature,
  });
  if (!callerControlsAgent) {
    return { allowed: false, reason: "Caller signature does not match delegatedAgentAddress" };
  }

  // 3. Enforce cumulative daily spend cap server-side (not per-order only)
  const spentTodayUsd = await params.getCumulativeDailySpendUsd(params.callerAddress);
  if (spentTodayUsd + params.orderUsd > passport.agentDelegation.maxDailyUsd) {
    return {
      allowed: false,
      reason: `Cumulative spend ($${spentTodayUsd + params.orderUsd}) exceeds daily cap $${passport.agentDelegation.maxDailyUsd}`,
    };
  }

  return {
    allowed: true,
    agentAddress: passport.agentDelegation.delegatedAgentAddress,
    ownerZeroPiiCommitment: passport.agentDelegation.ownerZeroPiiCommitment,
  };
}
```

### 3. Mint a Cryptographically Authorized Human → AI Agent Delegation

The server (`POST /api/x402/passport` with `mode: "agent_delegation"`) **never** trusts self-asserted `humanVerified` flags. The human owner must sign the canonical authorization message (`buildAgentDelegationAuthMessage`) with their wallet (`ownerSignature`), and the server independently checks Base EAS on `ownerAddress` (or verifies a `zkPassportProof`):

```ts
import { buildAgentDelegationAuthMessage, MOE402_LIVE_CONSTANTS } from "@moe402/moe-id-sdk";

const nonce = crypto.randomUUID();
const expiresAt = Math.floor(Date.now() / 1000) + 300;
const authMessage = buildAgentDelegationAuthMessage({
  ownerAddress,
  agentAddress,
  chain: "base",
  maxDailyUsd: 25,
  allowedActions: ["oracle", "pay_x402"],
  nonce,
  expiresAt,
});
const ownerSignature = await walletClient.signMessage({ message: authMessage });

const res = await fetch(MOE402_LIVE_CONSTANTS.passportApiUrl, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    subjectAddress: agentAddress,
    chain: "base",
    mode: "agent_delegation",
    ttlSeconds: 3600,
    delegation: {
      ownerAddress,
      ownerSignature,
      nonce,
      expiresAt,
      maxDailyUsd: 25,
      allowedActions: ["oracle", "pay_x402"],
    },
  }),
});
```

### 4. Zero-PII Local-RAM Identity Commitments (0 Bytes Uploaded)

```ts
import { createLocalZeroPiiCommitment } from "@moe402/moe-id-sdk";

const localCommit = await createLocalZeroPiiCommitment({
  walletAddress: "0xYourWallet",
  privateClaimText: "Accredited Investor CPA Letter #994821 — Jane Doe", // Stays strictly in RAM
});

// Store `localCommit.saltHex` locally in your encrypted vault (required to reopen).
// Passing a malformed `customSaltHex` throws an error (never silently swaps to a random salt).
```

### 5. Browser / Phone Encrypted Vault (`AES-256-GCM`, Overwrite Guard & Backup)

> **Safari ITP Warning:** Safari evicts script-written `localStorage` after 7 days of inactivity unless the web app is added to the iOS Home Screen. Always prompt users to export an encrypted backup (`exportEncryptedVaultJson()`) after saving secret salts.

```ts
import {
  isPlatformPasskeyAvailable,
  createSecureEnclaveVault,
  createPassphraseVault,
  exportEncryptedVaultJson,
  importEncryptedVaultJson,
} from "@moe402/moe-id-sdk";

const hasBiometrics = await isPlatformPasskeyAvailable();
const vault = hasBiometrics
  ? await createSecureEnclaveVault() // WebAuthn PRF -> HKDF-SHA256 -> AES-256-GCM (refuses silent overwrite)
  : await createPassphraseVault("correct-horse-battery-staple"); // >=10 chars, PBKDF2-SHA256 600,000 rounds

const encryptedBackupJson = exportEncryptedVaultJson();
// Later on a new browser/device:
// importEncryptedVaultJson(encryptedBackupJson!);
```

### 6. Bridge Coinbase Verifications (Base EAS) Across 7 Chains

```ts
import { checkCoinbaseVerificationsOnBase } from "@moe402/moe-id-sdk";

// Browser-safe (no process.env crash). Verifies canonical Coinbase attester, schema, recipient,
// revocationTime == 0, and non-expired timestamp on Base Mainnet.
const eas = await checkCoinbaseVerificationsOnBase("0x849151d7D0bF1F34b70d5caD5149D28CC2308bf1");
```

### 7. Solidity Smart-Contract Verification (Bound to `msg.sender` & Pinned Weights)

Never accept `expectedPromptHash` or `expectedModelWeightsHash` as untrusted caller arguments! Compute `expectedPromptHash` on-chain from `msg.sender` + `address(this)` and pin `EXPECTED_MODEL_WEIGHTS_HASH` as a contract `immutable`:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MoE402ReceiptVerifier} from "./MoE402ReceiptVerifier.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";

contract PrivacyVaultGate {
    MoE402ReceiptVerifier public immutable verifier;
    bytes32 public immutable EXPECTED_MODEL_WEIGHTS_HASH;
    mapping(bytes32 => bool) public usedReceipts;

    constructor(address verifier_, bytes32 expectedModelWeightsHash_) {
        verifier = MoE402ReceiptVerifier(verifier_);
        EXPECTED_MODEL_WEIGHTS_HASH = expectedModelWeightsHash_;
    }

    function depositWithPassport(
        MoE402ReceiptVerifier.VerdictReceipt calldata r,
        bytes calldata sig,
        string calldata nonce
    ) external payable {
        require(r.chainId == block.chainid, "Wrong chain");

        // Compute the exact canonical promptHash on-chain bound to msg.sender + address(this) + nonce
        // (matching MoE402's `buildPassportPromptString` when minted with subjectCommitment = sha256 or
        // direct wallet-bound mode, plus targetContract = address(this) and action = "deposit")
        string memory expectedPrompt = string.concat(
            "kya-passport:privacy_pool:ethereum:",
            Strings.toHexString(msg.sender),
            ":target=",
            Strings.toHexString(address(this)),
            ":action=deposit:nonce=",
            nonce
        );
        require(r.promptHash == keccak256(bytes(expectedPrompt)), "Caller or contract mismatch");

        bytes32 receiptId = verifier.hashReceipt(r);
        require(!usedReceipts[receiptId], "Receipt already consumed");
        usedReceipts[receiptId] = true;

        // Enforces trusted attestor signature, unexpired TTL, ALLOW/PASS verdict, score >= 70, and immutable model weights
        verifier.requireFreshPass(r, sig, 70, EXPECTED_MODEL_WEIGHTS_HASH);

        // Proceed with compliant deposit...
    }
}
```

### 8. Zero-Key MCP Integration for Autonomous AI Agents

```json
{
  "mcpServers": {
    "moe402": {
      "url": "https://moe402.com/api/mcp"
    }
  }
}
```

---

## REST API Reference (`POST https://moe402.com/api/x402/passport`)

| Field | Type | Required | Description |
|---|---|---|---|
| `subjectAddress` | `string` | Yes | `0x` EVM address or Base58 Solana address to attest. |
| `chain` | `string` | No | `ethereum`, `base` (default), `arbitrum`, `solana`, `arc`, or `hyperliquid`. |
| `mode` | `string` | No | `kya` (default), `privacy_pool`, `rwa_transfer`, or `agent_delegation`. |
| `localCommitment` | `0x...` (64 hex) | No | Optional 256-bit salted SHA-256 commitment computed locally in device RAM. |
| `zkPassportProof` | `object` | No | Optional physical NFC passport Noir ZK proof bundle verified server-side via `@zkpassport/sdk`. |
| `delegation` | `object` | For `agent_delegation` | `{ ownerAddress, ownerSignature, nonce, expiresAt, maxDailyUsd, allowedActions, ownerCommitment? }`. Requires valid EIP-191 `ownerSignature` (or verified `zkPassportProof`). |
| `targetContract` | `string` | No | Optional vault/hook contract address bound into `promptHash`. |
| `action` | `string` | No | Optional action label (`deposit`, `withdraw`, `swap`) bound into `promptHash`. |
| `nonce` | `string` | No | Optional single-use nonce bound into `promptHash`. |
| `ttlSeconds` | `number` | No | Freshness window **`60..3600`** seconds (default `300`). |

---

## Development & Testing

```bash
npm ci
npm run typecheck
npm run build
npm test
```

The adversarial test suite (`test/moeIdSdk.test.ts`) verifies all critical security invariants:
- Rejects reusing an ECDSA private key as the `ML-DSA-65` seed.
- Rejects self-signed attacker receipts, stripped `postQuantum` blocks, wrong PQ fingerprints, 1-bit signature mutations, wrong EIP-712 domains, and expired timestamps.
- Rejects mutated `verdictLabel` (`BLOCK` → `ALLOW`) and mutated outer `agentDelegation` caps/actions via `verifyPassport()` `promptHash` recomputation.
- Enforces `60s` minimum TTL, rejects malformed `customSaltHex`, omits unsalted `claimSha256`, enforces `>= 10`-char passphrases with `600,000` PBKDF2 rounds, blocks silent vault overwrites, and verifies encrypted backup export/import.

---

## Security & License

- **Security policy & responsible disclosure:** See [SECURITY.md](./SECURITY.md) or email `hello@moe402.com`.
- **Live PWA & Docs:** [moe402.com/id](https://moe402.com/id) · [moe402.com/docs](https://moe402.com/docs)
- **License:** [MIT License](./LICENSE)
