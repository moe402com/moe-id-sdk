import test from "node:test";
import assert from "node:assert/strict";
import {
  createLocalZeroPiiCommitment,
  decryptVaultPayload,
  deriveAes256KeyFromPassphrase,
  deriveAes256KeyFromRawSecret,
  encryptVaultPayload,
  PQ_ALGORITHM,
  PQ_STANDARD,
  signVerdictPostQuantum,
  signVerdictReceipt,
  verifyVerdictPostQuantum,
  verifyVerdictReceipt,
} from "../dist/index.js";

const TEST_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as const;

test("NIST FIPS 204 ML-DSA-65 signs, verifies, and rejects 1-bit tamper", async () => {
  const fields = {
    promptHash: "0x" + "11".repeat(32),
    modelWeightsHash: "0x" + "22".repeat(32),
    toolDataHash: "0x" + "33".repeat(32),
    chainId: "8453",
    blockNumber: "24000000",
    verdict: 1,
    score: 94,
    issuedAt: String(Math.floor(Date.now() / 1000)),
    expiresAt: String(Math.floor(Date.now() / 1000) + 300),
  };

  const pq = await signVerdictPostQuantum(fields, TEST_PK);
  assert.ok(pq);
  assert.equal(pq.algorithm, PQ_ALGORITHM);
  assert.equal(pq.standard, PQ_STANDARD);
  assert.equal(pq.publicKeyBytes, 1952);
  assert.equal(pq.signatureBytes, 3309);

  const ok = await verifyVerdictPostQuantum({ fields, pq });
  assert.equal(ok.valid, true);

  const tampered = await verifyVerdictPostQuantum({ fields: { ...fields, score: 95 }, pq });
  assert.equal(tampered.valid, false);
});

test("Hybrid EIP-712 + ML-DSA-65 receipt verifies and rejects tampered PQ signature", async () => {
  const signed = await signVerdictReceipt({
    prompt: "kya-passport:agent_delegation:base:0xabc",
    modelHashes: ["wallet-risk-v1:sha256:abc", "rwa-compliance-v1:sha256:def"],
    toolSummary: "decision=ALLOW trust=94/100 ofac=false",
    targetChainId: 8453,
    blockNumber: 24000000n,
    verdictLabel: "ALLOW",
    score: 94,
    ttlSeconds: 300,
    privateKey: TEST_PK,
  });

  const verified = await verifyVerdictReceipt({ signed });
  assert.equal(verified.valid, true);
  assert.equal(verified.eip712Valid, true);
  assert.equal(verified.postQuantumValid, true);
  assert.equal(verified.postQuantumAlgorithm, "ML-DSA-65");

  const flipped =
    signed.postQuantum!.signatureHex.slice(0, -2) +
    (signed.postQuantum!.signatureHex.endsWith("00") ? "ff" : "00");
  const bad = await verifyVerdictReceipt({
    signed: {
      ...signed,
      postQuantum: { ...signed.postQuantum!, signatureHex: flipped as `0x${string}` },
    },
  });
  assert.equal(bad.valid, false);
  assert.equal(bad.postQuantumValid, false);
});

test("Zero-PII commitment and AES-256-GCM vault keep plaintext private and reject wrong key", async () => {
  const commit = await createLocalZeroPiiCommitment({
    walletAddress: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
    privateClaimText: "Patient Jane Doe · SSN 123-45-6789",
  });
  assert.equal(commit.bytesUploaded, 0);
  assert.ok(!commit.commitmentHex.includes("Jane"));

  const salt = new Uint8Array(16).fill(7);
  const hwKey = await deriveAes256KeyFromRawSecret(new Uint8Array(32).fill(5), salt);
  const wrongKey = await deriveAes256KeyFromPassphrase("wrong-pass", salt);

  const encrypted = await encryptVaultPayload(hwKey, {
    version: 1,
    updatedAt: new Date().toISOString(),
    cards: [],
  });
  const decrypted = await decryptVaultPayload(hwKey, encrypted.ivHex, encrypted.ciphertextHex);
  assert.equal(decrypted.version, 1);
  await assert.rejects(() => decryptVaultPayload(wrongKey, encrypted.ivHex, encrypted.ciphertextHex));
});
