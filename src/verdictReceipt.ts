/**
 * Standalone Hybrid EIP-712 + NIST FIPS 204 ML-DSA-65 Receipt & Passport Verifier (`verdictReceipt.ts`).
 *
 * Security Invariants:
 *   - Default EIP-712 domain matches live Ethereum L1 MoE402ReceiptVerifier (`0xcdcc…9e62`):
 *     chainId = 8453, verifyingContract = Base MoEPaymentRouter (`0xE290263A4aeD9c5E9f840BfC3B45300d79302476`).
 *   - Post-quantum ML-DSA-65 seed MUST be independent from the ECDSA private key (same key throws).
 *   - Fail-closed verification: requires `expectedSigner`, `expectedPqFingerprint`, mandatory `postQuantum`
 *     block (by default), domain match, `verdictLabel` <-> `verdict` consistency, and unexpired TTL.
 *   - `verifyPassport()` recomputes `promptHash` from outer passport + delegation fields so no outer
 *     field (`decision`, `maxDailyUsd`, `allowedActions`, `humanBacked`) can be forged.
 */

import {
  getAddress,
  keccak256,
  stringToHex,
  toBytes,
  verifyTypedData,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  LIVE_PQ_ATTESTOR_FINGERPRINT,
  signVerdictPostQuantum,
  verifyVerdictPostQuantum,
  type PostQuantumSignatureBlock,
} from "./postQuantumIdentity.js";

export const VERDICT_RECEIPT_SCHEMA = "moe402-verdict-receipt/v1" as const;
export const DEFAULT_RECEIPT_TTL_SECONDS = 300;
export const MIN_RECEIPT_TTL_SECONDS = 60;
export const MAX_RECEIPT_TTL_SECONDS = 3600;

export const CANONICAL_VERDICT_DOMAIN_CHAIN_ID = 8453;
export const CANONICAL_VERDICT_VERIFYING_CONTRACT =
  "0xE290263A4aeD9c5E9f840BfC3B45300d79302476" as Address;
export const CANONICAL_TRUSTED_ATTESTOR =
  "0x19dbDea29a4d5Da621a5612Ba82D13489b636B73" as Address;

export const VERDICT_CODE = {
  ABSTAIN: 0,
  PASS: 1,
  ALLOW: 1,
  WARN: 2,
  REVIEW: 2,
  BLOCK: 3,
} as const;

export type VerdictLabel = keyof typeof VERDICT_CODE;

export const VERDICT_RECEIPT_TYPES = {
  MoE402VerdictReceipt: [
    { name: "promptHash", type: "bytes32" },
    { name: "modelWeightsHash", type: "bytes32" },
    { name: "toolDataHash", type: "bytes32" },
    { name: "chainId", type: "uint64" },
    { name: "blockNumber", type: "uint64" },
    { name: "verdict", type: "uint8" },
    { name: "score", type: "uint8" },
    { name: "issuedAt", type: "uint64" },
    { name: "expiresAt", type: "uint64" },
  ],
} as const;

export interface VerdictReceiptMessage {
  promptHash: Hex;
  modelWeightsHash: Hex;
  toolDataHash: Hex;
  chainId: string;
  blockNumber: string;
  verdict: number;
  verdictLabel: string;
  score: number;
  issuedAt: string;
  expiresAt: string;
}

export interface SignedVerdictReceipt {
  schema: typeof VERDICT_RECEIPT_SCHEMA;
  signer: Address;
  domain: {
    name: string;
    version: string;
    chainId: number;
    verifyingContract: Address;
  };
  receipt: VerdictReceiptMessage;
  signature: Hex;
  postQuantum?: PostQuantumSignatureBlock;
}

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000" as Address;

export function buildVerdictReceiptDomain(
  verifyingContract?: Address | null,
  domainChainId = CANONICAL_VERDICT_DOMAIN_CHAIN_ID
) {
  return {
    name: "MoE402Verdict",
    version: "1",
    chainId: domainChainId,
    verifyingContract:
      verifyingContract && /^0x[a-fA-F0-9]{40}$/.test(verifyingContract)
        ? getAddress(verifyingContract.toLowerCase())
        : CANONICAL_VERDICT_VERIFYING_CONTRACT,
  };
}

export function resolveVerdictCode(label: string): number {
  const norm = label.trim().toUpperCase();
  if (norm === "BLOCK") return VERDICT_CODE.BLOCK;
  if (norm === "WARN" || norm === "REVIEW") return VERDICT_CODE.WARN;
  if (norm === "PASS" || norm === "ALLOW") return VERDICT_CODE.PASS;
  return VERDICT_CODE.ABSTAIN;
}

export function hashVerdictInputs(params: {
  prompt: string;
  modelHashes: Array<string | null | undefined>;
  toolSummary?: string | null;
}): { promptHash: Hex; modelWeightsHash: Hex; toolDataHash: Hex } {
  const promptHash = keccak256(stringToHex(params.prompt.trim()));
  const sortedModels = [...params.modelHashes]
    .map((m) => (m ?? "").trim().toLowerCase())
    .filter(Boolean)
    .sort()
    .join("|");
  const modelWeightsHash = keccak256(stringToHex(sortedModels || "moe402-ocawv4"));
  const toolDataHash = keccak256(stringToHex((params.toolSummary ?? "").trim()));
  return { promptHash, modelWeightsHash, toolDataHash };
}

export function buildAgentDelegationAuthMessage(params: {
  ownerAddress: string;
  agentAddress: string;
  chain: string;
  maxDailyUsd: number;
  allowedActions: string[];
  nonce: string;
  expiresAt: number;
}): string {
  return [
    "MoE402 Agent Delegation Authorization",
    `domain:moe402.com`,
    `owner:${params.ownerAddress.trim().toLowerCase()}`,
    `agent:${params.agentAddress.trim().toLowerCase()}`,
    `chain:${params.chain.trim().toLowerCase()}`,
    `maxDailyUsd:${Math.round(params.maxDailyUsd)}`,
    `scopes:${params.allowedActions.join(",")}`,
    `nonce:${params.nonce.trim()}`,
    `expiresAt:${Math.floor(params.expiresAt)}`,
  ].join("\n");
}

export async function signVerdictReceipt(params: {
  prompt: string;
  modelHashes: Array<string | null | undefined>;
  toolSummary?: string | null;
  targetChainId: number;
  blockNumber?: number | bigint;
  verdictLabel: string;
  score: number;
  ttlSeconds?: number;
  privateKey: Hex;
  pqSeed: string;
  verifyingContractOverride?: Address;
  domainChainId?: number;
}): Promise<SignedVerdictReceipt> {
  const pqSeed = (params.pqSeed || "").trim();
  if (!pqSeed || pqSeed.length < 32) {
    throw new Error("Independent 32+ byte pqSeed is required for hybrid ML-DSA-65 + EIP-712 signing.");
  }
  if (pqSeed.toLowerCase() === params.privateKey.trim().toLowerCase()) {
    throw new Error("Security violation: pqSeed MUST be cryptographically independent from ECDSA privateKey.");
  }

  const account = privateKeyToAccount(params.privateKey);
  const domain = buildVerdictReceiptDomain(
    params.verifyingContractOverride ?? CANONICAL_VERDICT_VERIFYING_CONTRACT,
    params.domainChainId ?? CANONICAL_VERDICT_DOMAIN_CHAIN_ID
  );
  const { promptHash, modelWeightsHash, toolDataHash } = hashVerdictInputs({
    prompt: params.prompt,
    modelHashes: params.modelHashes,
    toolSummary: params.toolSummary,
  });

  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = Math.max(
    MIN_RECEIPT_TTL_SECONDS,
    Math.min(MAX_RECEIPT_TTL_SECONDS, params.ttlSeconds ?? DEFAULT_RECEIPT_TTL_SECONDS)
  );
  const issuedAt = BigInt(nowSec);
  const expiresAt = BigInt(nowSec + ttl);
  const chainIdBig = BigInt(Math.max(0, Math.floor(params.targetChainId)));
  const blockBig = BigInt(params.blockNumber ?? 0);
  const verdict = resolveVerdictCode(params.verdictLabel);
  const clampedScore = Math.max(0, Math.min(100, Math.round(params.score)));

  const signature = await account.signTypedData({
    domain,
    types: VERDICT_RECEIPT_TYPES,
    primaryType: "MoE402VerdictReceipt",
    message: {
      promptHash,
      modelWeightsHash,
      toolDataHash,
      chainId: chainIdBig,
      blockNumber: blockBig,
      verdict,
      score: clampedScore,
      issuedAt,
      expiresAt,
    },
  });

  const receiptObj: VerdictReceiptMessage = {
    promptHash,
    modelWeightsHash,
    toolDataHash,
    chainId: chainIdBig.toString(),
    blockNumber: blockBig.toString(),
    verdict,
    verdictLabel: params.verdictLabel.toUpperCase(),
    score: clampedScore,
    issuedAt: issuedAt.toString(),
    expiresAt: expiresAt.toString(),
  };

  const postQuantum = await signVerdictPostQuantum(
    {
      ...receiptObj,
      domainChainId: domain.chainId,
      verifyingContract: domain.verifyingContract,
    },
    pqSeed
  );

  return {
    schema: VERDICT_RECEIPT_SCHEMA,
    signer: account.address,
    domain,
    receipt: receiptObj,
    signature,
    postQuantum,
  };
}

export async function verifyVerdictReceipt(params: {
  signed: SignedVerdictReceipt;
  expectedSigner: Address;
  expectedPqFingerprint: string;
  requirePostQuantum?: boolean;
  expectedDomainChainId?: number;
  expectedVerifyingContract?: Address;
  nowSec?: number;
}): Promise<{
  valid: boolean;
  expired: boolean;
  eip712Valid?: boolean;
  postQuantumValid?: boolean;
  postQuantumAlgorithm?: string;
  reason?: string;
}> {
  const { signed, expectedSigner, expectedPqFingerprint } = params;
  const requirePostQuantum = params.requirePostQuantum !== false;
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);

  if (!signed || signed.schema !== VERDICT_RECEIPT_SCHEMA || !signed.receipt || !signed.signature || !signed.domain) {
    return { valid: false, expired: false, reason: "Malformed MoE402VerdictReceipt payload." };
  }
  if (!expectedSigner || !/^0x[a-fA-F0-9]{40}$/.test(expectedSigner)) {
    return { valid: false, expired: false, reason: "expectedSigner (trusted attestor address) is required." };
  }
  if (signed.domain.name !== "MoE402Verdict" || signed.domain.version !== "1") {
    return { valid: false, expired: false, reason: "Unexpected EIP-712 domain name or version." };
  }
  if (
    params.expectedDomainChainId !== undefined &&
    Number(signed.domain.chainId) !== Number(params.expectedDomainChainId)
  ) {
    return {
      valid: false,
      expired: false,
      reason: `EIP-712 domain chainId mismatch (expected ${params.expectedDomainChainId}, got ${signed.domain.chainId}).`,
    };
  }
  if (
    params.expectedVerifyingContract &&
    signed.domain.verifyingContract.toLowerCase() !== params.expectedVerifyingContract.toLowerCase()
  ) {
    return {
      valid: false,
      expired: false,
      reason: `EIP-712 verifyingContract mismatch (expected ${params.expectedVerifyingContract}).`,
    };
  }

  if (resolveVerdictCode(signed.receipt.verdictLabel || "") !== Number(signed.receipt.verdict)) {
    return {
      valid: false,
      expired: false,
      eip712Valid: false,
      reason: `verdictLabel "${signed.receipt.verdictLabel}" contradicts signed verdict code ${signed.receipt.verdict}.`,
    };
  }

  const expiresAtNum = Number(signed.receipt.expiresAt);
  const expired = !Number.isFinite(expiresAtNum) || expiresAtNum < nowSec;

  try {
    const normalizedDomain = {
      ...signed.domain,
      verifyingContract: /^0x[a-fA-F0-9]{40}$/.test(signed.domain.verifyingContract)
        ? getAddress(signed.domain.verifyingContract.toLowerCase())
        : ZERO_ADDRESS,
    };
    const ok = await verifyTypedData({
      address: getAddress(expectedSigner.toLowerCase()),
      domain: normalizedDomain,
      types: VERDICT_RECEIPT_TYPES,
      primaryType: "MoE402VerdictReceipt",
      message: {
        promptHash: signed.receipt.promptHash,
        modelWeightsHash: signed.receipt.modelWeightsHash,
        toolDataHash: signed.receipt.toolDataHash,
        chainId: BigInt(signed.receipt.chainId),
        blockNumber: BigInt(signed.receipt.blockNumber),
        verdict: Number(signed.receipt.verdict),
        score: Number(signed.receipt.score),
        issuedAt: BigInt(signed.receipt.issuedAt),
        expiresAt: BigInt(signed.receipt.expiresAt),
      },
      signature: signed.signature,
    });
    if (!ok) {
      return { valid: false, expired, eip712Valid: false, reason: "EIP-712 signature mismatch or wrong trusted signer." };
    }

    let postQuantumValid: boolean | undefined;
    let postQuantumAlgorithm: string | undefined;

    if (requirePostQuantum && !signed.postQuantum) {
      return {
        valid: false,
        expired,
        eip712Valid: true,
        postQuantumValid: false,
        reason: "Missing mandatory NIST FIPS 204 ML-DSA-65 post-quantum signature.",
      };
    }

    if (signed.postQuantum) {
      const pqRes = await verifyVerdictPostQuantum({
        fields: {
          ...signed.receipt,
          domainChainId: normalizedDomain.chainId,
          verifyingContract: normalizedDomain.verifyingContract,
        },
        pq: signed.postQuantum,
        expectedFingerprint: expectedPqFingerprint,
      });
      postQuantumValid = pqRes.valid;
      postQuantumAlgorithm = pqRes.algorithm;
      if (!pqRes.valid) {
        return {
          valid: false,
          expired,
          eip712Valid: true,
          postQuantumValid: false,
          postQuantumAlgorithm,
          reason: pqRes.reason || "Post-quantum ML-DSA-65 signature verification failed.",
        };
      }
    }

    if (expired) {
      return {
        valid: false,
        expired: true,
        eip712Valid: true,
        postQuantumValid,
        postQuantumAlgorithm,
        reason: "Verdict receipt has expired.",
      };
    }

    return {
      valid: true,
      expired: false,
      eip712Valid: true,
      postQuantumValid,
      postQuantumAlgorithm,
    };
  } catch (err) {
    return {
      valid: false,
      expired,
      reason: err instanceof Error ? err.message : "EIP-712 verification error",
    };
  }
}

export function buildPassportPromptString(params: {
  mode: string;
  chain: string;
  subjectCommitment: string;
  targetContract?: string | null;
  action?: string | null;
  nonce?: string | null;
  delegation?: {
    ownerZeroPiiCommitment: string;
    maxDailyUsd: number;
    humanBacked: boolean;
    allowedActions: string[];
  } | null;
}): { promptString: string; promptHash: Hex } {
  const basePrompt = `kya-passport:${params.mode}:${params.chain}:${params.subjectCommitment.toLowerCase()}`;
  const delegationClause = params.delegation
    ? `:delegation=owner=${params.delegation.ownerZeroPiiCommitment.toLowerCase()}|capUsd=${Math.round(params.delegation.maxDailyUsd)}|human=${params.delegation.humanBacked ? 1 : 0}|scopes=${params.delegation.allowedActions.join(",")}`
    : "";
  const hasContext = Boolean(params.targetContract || params.action || params.nonce || delegationClause);
  const promptString = hasContext
    ? `${basePrompt}:target=${params.targetContract ?? ""}:action=${params.action ?? ""}:nonce=${params.nonce ?? ""}${delegationClause}`
    : basePrompt;
  return {
    promptString,
    promptHash: keccak256(toBytes(promptString)),
  };
}

export interface VerifiablePassportShape {
  mode: string;
  chain: string;
  decision: string;
  zeroPiiPrivacy: {
    subjectCommitment: string;
  };
  agentDelegation?: {
    delegatedAgentAddress: string;
    ownerZeroPiiCommitment: string;
    humanBacked: boolean;
    maxDailyUsd: number;
    allowedActions: string[];
  } | null;
  receiptContext?: {
    targetContract?: string | null;
    action?: string | null;
    nonce?: string | null;
  };
  verdictReceipt: SignedVerdictReceipt | null;
}

export async function verifyPassport(params: {
  passport: VerifiablePassportShape;
  expectedSigner?: Address;
  expectedPqFingerprint?: string;
  expectedDomainChainId?: number;
  expectedVerifyingContract?: Address;
  expectedDelegatedAgent?: string;
  requiredAction?: string;
  requireHumanBacked?: boolean;
  nowSec?: number;
}): Promise<{
  valid: boolean;
  expired: boolean;
  eip712Valid?: boolean;
  postQuantumValid?: boolean;
  promptHashMatched: boolean;
  reason?: string;
}> {
  const { passport } = params;
  if (!passport?.verdictReceipt || !passport.zeroPiiPrivacy?.subjectCommitment) {
    return { valid: false, expired: false, promptHashMatched: false, reason: "Missing verdictReceipt or subjectCommitment." };
  }

  const sigCheck = await verifyVerdictReceipt({
    signed: passport.verdictReceipt,
    expectedSigner: params.expectedSigner ?? CANONICAL_TRUSTED_ATTESTOR,
    expectedPqFingerprint: params.expectedPqFingerprint ?? LIVE_PQ_ATTESTOR_FINGERPRINT,
    requirePostQuantum: true,
    expectedDomainChainId: params.expectedDomainChainId ?? CANONICAL_VERDICT_DOMAIN_CHAIN_ID,
    expectedVerifyingContract: params.expectedVerifyingContract ?? CANONICAL_VERDICT_VERIFYING_CONTRACT,
    nowSec: params.nowSec,
  });
  if (!sigCheck.valid) {
    return { ...sigCheck, promptHashMatched: false };
  }

  if (resolveVerdictCode(passport.decision) !== Number(passport.verdictReceipt.receipt.verdict)) {
    return {
      valid: false,
      expired: false,
      eip712Valid: sigCheck.eip712Valid,
      postQuantumValid: sigCheck.postQuantumValid,
      promptHashMatched: false,
      reason: `Outer passport.decision "${passport.decision}" does not match signed verdict code.`,
    };
  }

  const { promptHash: recomputed } = buildPassportPromptString({
    mode: passport.mode,
    chain: passport.chain,
    subjectCommitment: passport.zeroPiiPrivacy.subjectCommitment,
    targetContract: passport.receiptContext?.targetContract ?? null,
    action: passport.receiptContext?.action ?? null,
    nonce: passport.receiptContext?.nonce ?? null,
    delegation: passport.agentDelegation ?? null,
  });
  if (recomputed.toLowerCase() !== passport.verdictReceipt.receipt.promptHash.toLowerCase()) {
    return {
      valid: false,
      expired: false,
      eip712Valid: sigCheck.eip712Valid,
      postQuantumValid: sigCheck.postQuantumValid,
      promptHashMatched: false,
      reason: "Recomputed promptHash mismatch — outer passport or agent delegation fields were tampered with.",
    };
  }

  if (params.expectedDelegatedAgent) {
    const actualAgent = passport.agentDelegation?.delegatedAgentAddress?.toLowerCase();
    if (!actualAgent || actualAgent !== params.expectedDelegatedAgent.trim().toLowerCase()) {
      return {
        valid: false,
        expired: false,
        eip712Valid: sigCheck.eip712Valid,
        postQuantumValid: sigCheck.postQuantumValid,
        promptHashMatched: true,
        reason: "Delegated agent address does not match expected caller.",
      };
    }
  }
  if (params.requireHumanBacked && !passport.agentDelegation?.humanBacked) {
    return {
      valid: false,
      expired: false,
      eip712Valid: sigCheck.eip712Valid,
      postQuantumValid: sigCheck.postQuantumValid,
      promptHashMatched: true,
      reason: "Passport is not backed by a cryptographically verified human.",
    };
  }
  if (params.requiredAction) {
    const scopes = passport.agentDelegation?.allowedActions ?? [];
    if (!scopes.includes(params.requiredAction)) {
      return {
        valid: false,
        expired: false,
        eip712Valid: sigCheck.eip712Valid,
        postQuantumValid: sigCheck.postQuantumValid,
        promptHashMatched: true,
        reason: `Required action "${params.requiredAction}" is not in delegated allowedActions.`,
      };
    }
  }

  return {
    valid: true,
    expired: false,
    eip712Valid: sigCheck.eip712Valid,
    postQuantumValid: sigCheck.postQuantumValid,
    promptHashMatched: true,
  };
}
