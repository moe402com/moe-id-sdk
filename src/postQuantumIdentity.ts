/**
 * MoE402 Post-Quantum Hybrid Digital Identity & Receipt Cryptography (`postQuantumIdentity.ts`)
 *
 * Implements REAL NIST FIPS 204 ML-DSA-65 (Dilithium3, NIST Security Level 3) signatures
 * alongside 256-bit SHA-256 Zero-PII salted identity commitments.
 *
 * 100% WebCrypto + pure TypeScript (`@noble/post-quantum/ml-dsa.js`) — runs identically in
 * Node.js, Vercel Serverless, and the user's local browser RAM with zero server dependency.
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const PQ_ALGORITHM = "ML-DSA-65" as const;
export const PQ_STANDARD = "NIST FIPS 204" as const;
export const PQ_SECURITY_LEVEL = "NIST Level 3 (192-bit Post-Quantum)" as const;
const PQ_DOMAIN_PREFIX = "moe402-pq-mldsa65-v1:";

export interface PostQuantumSignatureBlock {
  algorithm: typeof PQ_ALGORITHM;
  standard: typeof PQ_STANDARD;
  securityLevel: typeof PQ_SECURITY_LEVEL;
  publicKeyHex: `0x${string}`;
  publicKeyFingerprint: `0x${string}`;
  messageSha256: `0x${string}`;
  signatureHex: `0x${string}`;
  publicKeyBytes: number;
  signatureBytes: number;
  signedAt: string;
}

export interface PostQuantumReceiptFields {
  promptHash: string;
  modelWeightsHash: string;
  toolDataHash: string;
  chainId: string;
  blockNumber: string;
  verdict: number;
  score: number;
  issuedAt: string;
  expiresAt: string;
}

export interface ZeroPiiLocalCommitment {
  commitmentHex: `0x${string}`;
  saltHex: `0x${string}`;
  claimSha256: `0x${string}`;
  walletBound: string;
  bytesUploaded: 0;
  algorithm: "SHA-256 (128-bit Grover Post-Quantum Safe)";
}

export function bytesToHex(bytes: Uint8Array): `0x${string}` {
  let out = "0x";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out as `0x${string}`;
}

export function hexToBytesStrict(hex: string): Uint8Array | null {
  const clean = hex.trim().replace(/^0x/i, "");
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function sha256Bytes(input: Uint8Array | string): Promise<Uint8Array> {
  const raw = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const copy = new Uint8Array(raw.byteLength);
  copy.set(raw);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy.buffer);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: Uint8Array | string): Promise<`0x${string}`> {
  return bytesToHex(await sha256Bytes(input));
}

export function canonicalizeVerdictForPq(fields: PostQuantumReceiptFields): string {
  return [
    PQ_DOMAIN_PREFIX,
    `promptHash=${fields.promptHash.toLowerCase()}`,
    `modelWeightsHash=${fields.modelWeightsHash.toLowerCase()}`,
    `toolDataHash=${fields.toolDataHash.toLowerCase()}`,
    `chainId=${String(fields.chainId)}`,
    `blockNumber=${String(fields.blockNumber)}`,
    `verdict=${Number(fields.verdict)}`,
    `score=${Number(fields.score)}`,
    `issuedAt=${String(fields.issuedAt)}`,
    `expiresAt=${String(fields.expiresAt)}`,
  ].join("|");
}

const keypairCache = new Map<
  string,
  { publicKey: Uint8Array; secretKey: Uint8Array; publicKeyHex: `0x${string}`; fingerprint: `0x${string}` }
>();

function getDefaultPqSeedMaterial(): string | null {
  if (typeof process === "undefined" || !process.env) return null;
  const raw = (
    process.env.MOE402_PQ_ATTESTOR_SEED ??
    process.env.MOE402_ATTESTOR_PRIVATE_KEY ??
    process.env.ARENA_RELAYER_PRIVATE_KEY ??
    process.env.X402_RELAYER_PRIVATE_KEY ??
    ""
  ).trim();
  return raw || null;
}

export async function derivePqAttestorKeypair(seedSecretOverride?: string) {
  const secret = (seedSecretOverride ?? getDefaultPqSeedMaterial() ?? "").trim();
  if (!secret) return null;

  // Domain-separated 32-byte seed derivation (SHA-256)
  const seed = await sha256Bytes(`moe402-pq-mldsa65-attestor-seed-v1:${secret}`);
  const cacheKey = bytesToHex(seed);
  const cached = keypairCache.get(cacheKey);
  if (cached) return cached;

  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const publicKeyHex = bytesToHex(publicKey);
  const fingerprint = await sha256Hex(publicKey);
  const entry = { publicKey, secretKey, publicKeyHex, fingerprint };
  keypairCache.set(cacheKey, entry);
  return entry;
}

export async function getPublicPqAttestorInfo(seedSecretOverride?: string): Promise<{
  configured: boolean;
  algorithm: typeof PQ_ALGORITHM;
  standard: typeof PQ_STANDARD;
  securityLevel: typeof PQ_SECURITY_LEVEL;
  publicKeyFingerprint: `0x${string}` | null;
  publicKeyBytes: number;
  signatureBytes: number;
}> {
  const kp = await derivePqAttestorKeypair(seedSecretOverride);
  return {
    configured: Boolean(kp),
    algorithm: PQ_ALGORITHM,
    standard: PQ_STANDARD,
    securityLevel: PQ_SECURITY_LEVEL,
    publicKeyFingerprint: kp?.fingerprint ?? null,
    publicKeyBytes: kp?.publicKey.length ?? 1952,
    signatureBytes: 3309,
  };
}

/**
 * Signs canonical MoE402 verdict receipt fields with NIST FIPS 204 ML-DSA-65.
 */
export async function signVerdictPostQuantum(
  fields: PostQuantumReceiptFields,
  seedSecretOverride?: string
): Promise<PostQuantumSignatureBlock | null> {
  const kp = await derivePqAttestorKeypair(seedSecretOverride);
  if (!kp) return null;

  const canonical = canonicalizeVerdictForPq(fields);
  const messageBytes = new TextEncoder().encode(canonical);
  const messageSha256 = await sha256Hex(messageBytes);
  const signature = ml_dsa65.sign(messageBytes, kp.secretKey);

  return {
    algorithm: PQ_ALGORITHM,
    standard: PQ_STANDARD,
    securityLevel: PQ_SECURITY_LEVEL,
    publicKeyHex: kp.publicKeyHex,
    publicKeyFingerprint: kp.fingerprint,
    messageSha256,
    signatureHex: bytesToHex(signature),
    publicKeyBytes: kp.publicKey.length,
    signatureBytes: signature.length,
    signedAt: new Date().toISOString(),
  };
}

/**
 * Cryptographically verifies a NIST FIPS 204 ML-DSA-65 signature over MoE402 receipt fields.
 * Runs cleanly in both Node.js and the user's browser (~1-2 ms).
 */
export async function verifyVerdictPostQuantum(params: {
  fields: PostQuantumReceiptFields;
  pq: PostQuantumSignatureBlock;
  expectedFingerprint?: string;
}): Promise<{
  valid: boolean;
  algorithm: string;
  standard: string;
  verifyMs: number;
  publicKeyFingerprint?: string;
  reason?: string;
}> {
  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const { fields, pq, expectedFingerprint } = params;

  if (!pq || pq.algorithm !== PQ_ALGORITHM || !pq.publicKeyHex || !pq.signatureHex) {
    return {
      valid: false,
      algorithm: pq?.algorithm || "unknown",
      standard: pq?.standard || "unknown",
      verifyMs: 0,
      reason: "Malformed ML-DSA-65 post-quantum signature block.",
    };
  }

  const pkBytes = hexToBytesStrict(pq.publicKeyHex);
  const sigBytes = hexToBytesStrict(pq.signatureHex);
  if (!pkBytes || pkBytes.length !== 1952) {
    return {
      valid: false,
      algorithm: PQ_ALGORITHM,
      standard: PQ_STANDARD,
      verifyMs: 0,
      reason: `Invalid ML-DSA-65 public key length (expected 1952 bytes, got ${pkBytes?.length ?? 0}).`,
    };
  }
  if (!sigBytes || sigBytes.length !== 3309) {
    return {
      valid: false,
      algorithm: PQ_ALGORITHM,
      standard: PQ_STANDARD,
      verifyMs: 0,
      reason: `Invalid ML-DSA-65 signature length (expected 3309 bytes, got ${sigBytes?.length ?? 0}).`,
    };
  }

  const computedFingerprint = await sha256Hex(pkBytes);
  if (computedFingerprint.toLowerCase() !== pq.publicKeyFingerprint.toLowerCase()) {
    return {
      valid: false,
      algorithm: PQ_ALGORITHM,
      standard: PQ_STANDARD,
      verifyMs: 0,
      reason: "ML-DSA-65 public key fingerprint mismatch.",
    };
  }
  if (expectedFingerprint && computedFingerprint.toLowerCase() !== expectedFingerprint.toLowerCase()) {
    return {
      valid: false,
      algorithm: PQ_ALGORITHM,
      standard: PQ_STANDARD,
      verifyMs: 0,
      reason: "ML-DSA-65 public key does not match trusted MoE402 attestor fingerprint.",
    };
  }

  const canonical = canonicalizeVerdictForPq(fields);
  const messageBytes = new TextEncoder().encode(canonical);
  const expectedMsgSha = await sha256Hex(messageBytes);
  if (expectedMsgSha.toLowerCase() !== pq.messageSha256.toLowerCase()) {
    return {
      valid: false,
      algorithm: PQ_ALGORITHM,
      standard: PQ_STANDARD,
      verifyMs: 0,
      reason: "Receipt fields were tampered with (SHA-256 digest mismatch).",
    };
  }

  try {
    const ok = ml_dsa65.verify(sigBytes, messageBytes, pkBytes);
    const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
    return {
      valid: ok,
      algorithm: PQ_ALGORITHM,
      standard: PQ_STANDARD,
      verifyMs: Math.max(0.1, Number((t1 - t0).toFixed(2))),
      publicKeyFingerprint: computedFingerprint,
      reason: ok ? undefined : "ML-DSA-65 cryptographic signature verification failed.",
    };
  } catch (err) {
    return {
      valid: false,
      algorithm: PQ_ALGORITHM,
      standard: PQ_STANDARD,
      verifyMs: 0,
      reason: err instanceof Error ? err.message : "ML-DSA-65 verification error",
    };
  }
}

/**
 * Generates a salted 256-bit Zero-PII identity commitment locally in browser RAM.
 * 0 bytes of private credentials/PII ever leave the device (immune to Harvest-Now-Decrypt-Later).
 */
export async function createLocalZeroPiiCommitment(params: {
  walletAddress: string;
  privateClaimText: string;
  customSaltHex?: string;
}): Promise<ZeroPiiLocalCommitment> {
  const walletBound = params.walletAddress.trim().toLowerCase();
  let saltBytes: Uint8Array;
  if (params.customSaltHex) {
    const parsed = hexToBytesStrict(params.customSaltHex);
    saltBytes = parsed && parsed.length === 32 ? parsed : globalThis.crypto.getRandomValues(new Uint8Array(32));
  } else {
    saltBytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
  }
  const saltHex = bytesToHex(saltBytes);
  const claimSha256 = await sha256Hex(params.privateClaimText.trim());
  const commitmentHex = await sha256Hex(`moe402-pq-id-v1:${walletBound}:${saltHex}:${claimSha256}`);
  return {
    commitmentHex,
    saltHex,
    claimSha256,
    walletBound,
    bytesUploaded: 0,
    algorithm: "SHA-256 (128-bit Grover Post-Quantum Safe)",
  };
}
