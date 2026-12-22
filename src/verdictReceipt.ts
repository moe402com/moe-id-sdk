/**
 * Standalone Hybrid EIP-712 + NIST FIPS 204 ML-DSA-65 Receipt Signer & Verifier (`verdictReceipt.ts`).
 */

import {
  getAddress,
  keccak256,
  stringToHex,
  verifyTypedData,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  signVerdictPostQuantum,
  verifyVerdictPostQuantum,
  type PostQuantumSignatureBlock,
} from "./postQuantumIdentity.js";

export const VERDICT_RECEIPT_SCHEMA = "moe402-verdict-receipt/v1" as const;
export const DEFAULT_RECEIPT_TTL_SECONDS = 300;
export const BASE_PAYMENT_ROUTER_DEFAULT = "0x7259d5e48d2d945f2c48c6f33357a99923d46d05" as Address;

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
  domainChainId = 8453
) {
  return {
    name: "MoE402Verdict",
    version: "1",
    chainId: domainChainId,
    verifyingContract:
      verifyingContract && /^0x[a-fA-F0-9]{40}$/.test(verifyingContract)
        ? getAddress(verifyingContract.toLowerCase())
        : ZERO_ADDRESS,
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
  verifyingContractOverride?: Address;
  domainChainId?: number;
}): Promise<SignedVerdictReceipt> {
  const account = privateKeyToAccount(params.privateKey);
  const domain = buildVerdictReceiptDomain(
    params.verifyingContractOverride ?? BASE_PAYMENT_ROUTER_DEFAULT,
    params.domainChainId ?? 8453
  );
  const { promptHash, modelWeightsHash, toolDataHash } = hashVerdictInputs({
    prompt: params.prompt,
    modelHashes: params.modelHashes,
    toolSummary: params.toolSummary,
  });

  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = Math.max(30, Math.min(3600, params.ttlSeconds ?? DEFAULT_RECEIPT_TTL_SECONDS));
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

  const postQuantum =
    (await signVerdictPostQuantum(receiptObj, params.privateKey).catch(() => null)) ?? undefined;

  return {
    schema: VERDICT_RECEIPT_SCHEMA,
    signer: account.address,
    domain,
    receipt: receiptObj,
    signature,
    ...(postQuantum ? { postQuantum } : {}),
  };
}

export async function verifyVerdictReceipt(params: {
  signed: SignedVerdictReceipt;
  expectedSigner?: Address;
  expectedPqFingerprint?: string;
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
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);

  if (!signed || signed.schema !== VERDICT_RECEIPT_SCHEMA || !signed.receipt || !signed.signature) {
    return { valid: false, expired: false, reason: "Malformed MoE402VerdictReceipt payload." };
  }

  const signerToVerify = (expectedSigner ?? signed.signer) as Address;
  if (!/^0x[a-fA-F0-9]{40}$/.test(signerToVerify)) {
    return { valid: false, expired: false, reason: "Invalid signer address." };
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
      address: getAddress(signerToVerify.toLowerCase()),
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
      return { valid: false, expired, eip712Valid: false, reason: "EIP-712 signature mismatch or tampered receipt." };
    }

    let postQuantumValid: boolean | undefined;
    let postQuantumAlgorithm: string | undefined;
    if (signed.postQuantum) {
      const pqRes = await verifyVerdictPostQuantum({
        fields: signed.receipt,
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
