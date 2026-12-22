import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import {
  buildAgentDelegationAuthMessage,
  buildPassportPromptString,
  CANONICAL_VERDICT_DOMAIN_CHAIN_ID,
  CANONICAL_VERDICT_VERIFYING_CONTRACT,
  checkCoinbaseVerificationsOnBase,
  createLocalZeroPiiCommitment,
  createPassphraseVault,
  decryptVaultPayload,
  DEFAULT_PBKDF2_ITERATIONS,
  deriveAes256KeyFromPassphrase,
  deriveAes256KeyFromRawSecret,
  encryptVaultPayload,
  exportEncryptedVaultJson,
  getPublicPqAttestorInfo,
  importEncryptedVaultJson,
  MIN_RECEIPT_TTL_SECONDS,
  MIN_VAULT_PASSPHRASE_LENGTH,
  PQ_ALGORITHM,
  PQ_STANDARD,
  signVerdictPostQuantum,
  signVerdictReceipt,
  unlockPassphraseVault,
  verifyPassport,
  verifyVerdictPostQuantum,
  verifyVerdictReceipt,
  wipeLocalVault,
} from "../dist/index.js";

// Anvil public dev keys (NEVER used in production)
const TEST_ECDSA_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as const;
const ATTACKER_ECDSA_PK = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" as const;
// Independent 256-bit PQ test seeds (completely separate from ECDSA keys)
const TEST_PQ_SEED = "0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001";
const ATTACKER_PQ_SEED = "0xaaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990002";

const TEST_SIGNER = privateKeyToAccount(TEST_ECDSA_PK).address;

test("Finding #1: ML-DSA-65 rejects reusing ECDSA private key as PQ seed and enforces independent keypair", async () => {
  await assert.rejects(
    () =>
      signVerdictReceipt({
        prompt: "kya-passport:kya:base:0xabc",
        modelHashes: ["wallet-risk-v1:sha256:abc"],
        targetChainId: 8453,
        verdictLabel: "ALLOW",
        score: 94,
        privateKey: TEST_ECDSA_PK,
        pqSeed: TEST_ECDSA_PK,
      }),
    /independent/i
  );

  await assert.rejects(
    () =>
      signVerdictReceipt({
        prompt: "kya-passport:kya:base:0xabc",
        modelHashes: ["wallet-risk-v1:sha256:abc"],
        targetChainId: 8453,
        verdictLabel: "ALLOW",
        score: 94,
        privateKey: TEST_ECDSA_PK,
        pqSeed: "too-short",
      }),
    /pqSeed/i
  );

  const info1 = await getPublicPqAttestorInfo(TEST_PQ_SEED);
  const info2 = await getPublicPqAttestorInfo(ATTACKER_PQ_SEED);
  assert.ok(info1 && info2);
  assert.notEqual(info1.publicKeyFingerprint, info2.publicKeyFingerprint);
});

test("Finding #2 & #6: Fail-closed verification requires trusted signer, trusted PQ fingerprint, PQ block, and pinned domain", async () => {
  const pqInfo = await getPublicPqAttestorInfo(TEST_PQ_SEED);
  assert.ok(pqInfo);

  const signed = await signVerdictReceipt({
    prompt: "kya-passport:privacy_pool:base:0xabc",
    modelHashes: ["wallet-risk-v1:sha256:abc", "rwa-compliance-v1:sha256:def"],
    toolSummary: "decision=ALLOW trust=94/100 ofac=false",
    targetChainId: 8453,
    blockNumber: 24000000n,
    verdictLabel: "ALLOW",
    score: 94,
    ttlSeconds: 300,
    privateKey: TEST_ECDSA_PK,
    pqSeed: TEST_PQ_SEED,
  });

  // Default domain MUST match live Base MoEPaymentRouter used by Ethereum L1 MoE402ReceiptVerifier
  assert.equal(signed.domain.chainId, CANONICAL_VERDICT_DOMAIN_CHAIN_ID);
  assert.equal(signed.domain.verifyingContract.toLowerCase(), CANONICAL_VERDICT_VERIFYING_CONTRACT.toLowerCase());
  assert.equal(signed.postQuantum?.algorithm, PQ_ALGORITHM);
  assert.equal(signed.postQuantum?.standard, PQ_STANDARD);
  assert.equal(signed.postQuantum?.publicKeyBytes, 1952);
  assert.equal(signed.postQuantum?.signatureBytes, 3309);

  // Valid receipt passes with exact trusted signer + PQ fingerprint + domain
  const ok = await verifyVerdictReceipt({
    signed,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
    expectedDomainChainId: CANONICAL_VERDICT_DOMAIN_CHAIN_ID,
    expectedVerifyingContract: CANONICAL_VERDICT_VERIFYING_CONTRACT,
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.eip712Valid, true);
  assert.equal(ok.postQuantumValid, true);

  // Attacker self-signed receipt MUST fail when verified against trusted signer
  const attackerSigned = await signVerdictReceipt({
    prompt: "kya-passport:privacy_pool:base:0xabc",
    modelHashes: ["wallet-risk-v1:sha256:abc"],
    targetChainId: 8453,
    verdictLabel: "ALLOW",
    score: 99,
    privateKey: ATTACKER_ECDSA_PK,
    pqSeed: ATTACKER_PQ_SEED,
  });
  const wrongSignerRes = await verifyVerdictReceipt({
    signed: attackerSigned,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
  });
  assert.equal(wrongSignerRes.valid, false);

  // Stripping postQuantum block MUST fail closed
  const stripped = { ...signed, postQuantum: undefined };
  const strippedRes = await verifyVerdictReceipt({
    signed: stripped,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
  });
  assert.equal(strippedRes.valid, false);
  assert.equal(strippedRes.postQuantumValid, false);

  // Wrong PQ fingerprint MUST fail even when EIP-712 signer matches
  const wrongPqRes = await verifyVerdictReceipt({
    signed,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: "0x" + "ff".repeat(32),
  });
  assert.equal(wrongPqRes.valid, false);
  assert.equal(wrongPqRes.postQuantumValid, false);

  // 1-bit tamper in ML-DSA-65 signature MUST fail
  const flipped =
    signed.postQuantum!.signatureHex.slice(0, -2) +
    (signed.postQuantum!.signatureHex.endsWith("00") ? "ff" : "00");
  const badSig = await verifyVerdictReceipt({
    signed: {
      ...signed,
      postQuantum: { ...signed.postQuantum!, signatureHex: flipped as `0x${string}` },
    },
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
  });
  assert.equal(badSig.valid, false);
  assert.equal(badSig.postQuantumValid, false);

  // Wrong domain chainId or verifyingContract MUST fail
  const badDomain = await verifyVerdictReceipt({
    signed,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
    expectedDomainChainId: 1,
  });
  assert.equal(badDomain.valid, false);

  // Expired receipt MUST fail
  const futureSec = Number(signed.receipt.expiresAt) + 10;
  const expiredRes = await verifyVerdictReceipt({
    signed,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
    nowSec: futureSec,
  });
  assert.equal(expiredRes.valid, false);
  assert.equal(expiredRes.expired, true);

  // TTL floor must be >= 60s (matches README)
  const minTtlSigned = await signVerdictReceipt({
    prompt: "ttl-test",
    modelHashes: ["wallet-risk-v1"],
    targetChainId: 8453,
    verdictLabel: "ALLOW",
    score: 90,
    ttlSeconds: 10,
    privateKey: TEST_ECDSA_PK,
    pqSeed: TEST_PQ_SEED,
  });
  assert.equal(
    Number(minTtlSigned.receipt.expiresAt) - Number(minTtlSigned.receipt.issuedAt),
    MIN_RECEIPT_TTL_SECONDS
  );
});

test("Finding #3: Mutating verdictLabel (BLOCK -> ALLOW) or outer agentDelegation fields (maxDailyUsd) is rejected", async () => {
  const pqInfo = await getPublicPqAttestorInfo(TEST_PQ_SEED);
  assert.ok(pqInfo);

  // 1. Mutating BLOCK -> ALLOW on verdictLabel MUST fail
  const blocked = await signVerdictReceipt({
    prompt: "kya-passport:kya:base:0xbad",
    modelHashes: ["wallet-risk-v1"],
    targetChainId: 8453,
    verdictLabel: "BLOCK",
    score: 12,
    privateKey: TEST_ECDSA_PK,
    pqSeed: TEST_PQ_SEED,
  });
  const mutatedLabel = {
    ...blocked,
    receipt: { ...blocked.receipt, verdictLabel: "ALLOW" },
  };
  const labelRes = await verifyVerdictReceipt({
    signed: mutatedLabel,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
  });
  assert.equal(labelRes.valid, false);
  assert.match(labelRes.reason ?? "", /contradicts/i);

  // 2. Full passport verification via verifyPassport() recomputes promptHash
  const subjectCommitment = "0x" + "ab".repeat(32);
  const ownerZeroPiiCommitment = "0x" + "cd".repeat(32);
  const agentAddr = "0x1111111111111111111111111111111111111111";
  const delegation = {
    delegatedAgentAddress: agentAddr,
    ownerZeroPiiCommitment,
    humanBacked: true,
    maxDailyUsd: 25,
    allowedActions: ["oracle", "pay_x402"],
  };
  const { promptString } = buildPassportPromptString({
    mode: "agent_delegation",
    chain: "base",
    subjectCommitment,
    nonce: "nonce-123",
    delegation,
  });
  const signedPassportReceipt = await signVerdictReceipt({
    prompt: promptString,
    modelHashes: ["wallet-risk-v1"],
    targetChainId: 8453,
    verdictLabel: "ALLOW",
    score: 92,
    privateKey: TEST_ECDSA_PK,
    pqSeed: TEST_PQ_SEED,
  });

  const passport = {
    mode: "agent_delegation",
    chain: "base",
    decision: "ALLOW",
    zeroPiiPrivacy: { subjectCommitment },
    agentDelegation: delegation,
    receiptContext: { nonce: "nonce-123" },
    verdictReceipt: signedPassportReceipt,
  };

  // Untampered passport passes with exact agent + action + humanBacked check
  const validPassport = await verifyPassport({
    passport,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
    expectedDelegatedAgent: agentAddr,
    requiredAction: "pay_x402",
    requireHumanBacked: true,
  });
  assert.equal(validPassport.valid, true);
  assert.equal(validPassport.promptHashMatched, true);

  // Raising maxDailyUsd from 25 -> 100000 MUST fail promptHash recomputation
  const inflatedCap = {
    ...passport,
    agentDelegation: { ...delegation, maxDailyUsd: 100000 },
  };
  const capRes = await verifyPassport({
    passport: inflatedCap,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
  });
  assert.equal(capRes.valid, false);
  assert.equal(capRes.promptHashMatched, false);

  // Injecting an unauthorized action ("swap") MUST fail promptHash recomputation
  const injectedAction = {
    ...passport,
    agentDelegation: { ...delegation, allowedActions: ["oracle", "pay_x402", "swap"] },
  };
  const actionRes = await verifyPassport({
    passport: injectedAction,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
    requiredAction: "swap",
  });
  assert.equal(actionRes.valid, false);
  assert.equal(actionRes.promptHashMatched, false);

  // Wrong caller agent MUST fail
  const wrongCaller = await verifyPassport({
    passport,
    expectedSigner: TEST_SIGNER,
    expectedPqFingerprint: pqInfo.publicKeyFingerprint,
    expectedDelegatedAgent: "0x2222222222222222222222222222222222222222",
  });
  assert.equal(wrongCaller.valid, false);
});

test("Finding #5: Canonical owner delegation auth message is deterministic", () => {
  const msg = buildAgentDelegationAuthMessage({
    ownerAddress: "0x849151d7D0bF1F34b70d5caD5149D28CC2308bf1",
    agentAddress: "0x1111111111111111111111111111111111111111",
    chain: "base",
    maxDailyUsd: 25,
    allowedActions: ["oracle", "pay_x402"],
    nonce: "abc123",
    expiresAt: 1800000000,
  });
  assert.match(msg, /MoE402 Agent Delegation Authorization/);
  assert.match(msg, /owner:0x849151d7d0bf1f34b70d5cad5149d28cc2308bf1/);
  assert.match(msg, /maxDailyUsd:25/);
  assert.match(msg, /scopes:oracle,pay_x402/);
});

test("Finding #7: Base EAS bridge fails closed on invalid address and works without process global", async () => {
  const invalid = await checkCoinbaseVerificationsOnBase("not-an-address", { skipLiveRpc: true });
  assert.equal(invalid.verifiedHuman, false);
  assert.equal(invalid.checkedOnBase, false);

  const skipped = await checkCoinbaseVerificationsOnBase("0x849151d7D0bF1F34b70d5caD5149D28CC2308bf1", {
    skipLiveRpc: true,
  });
  assert.equal(skipped.verifiedHuman, false);
  assert.equal(skipped.attesterContract, "0x357458739F90461b99789350868CD7CF330Dd7EE");
});

test("Finding #8 & #9: Commitment throws on malformed salt, omits unsalted claimSha256, and vault prevents silent overwrite + supports backup", async () => {
  const validSalt = "0x" + "55".repeat(32);
  const c1 = await createLocalZeroPiiCommitment({
    walletAddress: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
    privateClaimText: "Patient Jane Doe · SSN 123-45-6789",
    customSaltHex: validSalt,
  });
  const c2 = await createLocalZeroPiiCommitment({
    walletAddress: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
    privateClaimText: "Patient Jane Doe · SSN 123-45-6789",
    customSaltHex: validSalt,
  });
  assert.equal(c1.commitmentHex, c2.commitmentHex);
  assert.equal("claimSha256" in c1, false);
  assert.equal("bytesUploaded" in c1, false);

  // Malformed customSaltHex MUST throw instead of silently swapping to random salt
  await assert.rejects(
    () =>
      createLocalZeroPiiCommitment({
        walletAddress: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
        privateClaimText: "test",
        customSaltHex: "0x1234",
      }),
    /Invalid customSaltHex/i
  );

  // AES-256-GCM encryption + wrong-key rejection
  const salt = new Uint8Array(16).fill(7);
  const hwKey = await deriveAes256KeyFromRawSecret(new Uint8Array(32).fill(5), salt);
  const wrongKey = await deriveAes256KeyFromPassphrase("wrong-passphrase-123", salt, 10_000);
  const encrypted = await encryptVaultPayload(hwKey, {
    version: 1,
    updatedAt: new Date().toISOString(),
    cards: [],
  });
  const decrypted = await decryptVaultPayload(hwKey, encrypted.ivHex, encrypted.ciphertextHex);
  assert.equal(decrypted.version, 1);
  await assert.rejects(() => decryptVaultPayload(wrongKey, encrypted.ivHex, encrypted.ciphertextHex));

  // Mock browser localStorage to verify overwrite guard, >=10-char passphrase & export/import backup
  const mem = new Map<string, string>();
  const origWindow = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = {
    localStorage: {
      getItem: (k: string) => mem.get(k) ?? null,
      setItem: (k: string, v: string) => mem.set(k, v),
      removeItem: (k: string) => mem.delete(k),
    },
  };
  try {
    assert.equal(MIN_VAULT_PASSPHRASE_LENGTH, 10);
    assert.equal(DEFAULT_PBKDF2_ITERATIONS, 600_000);

    // Reject weak <10-char passphrase
    await assert.rejects(() => createPassphraseVault("123456"), /at least 10/i);

    // Create strong vault, verify overwrite block, export backup, wipe, import, unlock
    await createPassphraseVault("correct-horse-battery-staple");
    await assert.rejects(() => createPassphraseVault("another-strong-passphrase"), /already exists/i);

    const backup = exportEncryptedVaultJson();
    assert.ok(backup && backup.includes('"kdfIterations":600000'));
    wipeLocalVault();
    assert.equal(exportEncryptedVaultJson(), null);

    importEncryptedVaultJson(backup!);
    const unlocked = await unlockPassphraseVault("correct-horse-battery-staple");
    assert.equal(unlocked.payload.version, 1);
    await assert.rejects(() => unlockPassphraseVault("wrong-horse-battery-staple"), /rejected/i);
  } finally {
    if (origWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      (globalThis as { window?: unknown }).window = origWindow;
    }
  }
});

test("ML-DSA-65 direct sign/verify binds domainChainId, verifyingContract, and verdictLabel", async () => {
  const fields = {
    domainChainId: 8453,
    verifyingContract: CANONICAL_VERDICT_VERIFYING_CONTRACT,
    promptHash: "0x" + "11".repeat(32),
    modelWeightsHash: "0x" + "22".repeat(32),
    toolDataHash: "0x" + "33".repeat(32),
    chainId: "8453",
    blockNumber: "24000000",
    verdict: 1,
    verdictLabel: "ALLOW",
    score: 94,
    issuedAt: String(Math.floor(Date.now() / 1000)),
    expiresAt: String(Math.floor(Date.now() / 1000) + 300),
  };
  const pq = await signVerdictPostQuantum(fields, TEST_PQ_SEED);
  assert.ok(pq);
  const ok = await verifyVerdictPostQuantum({ fields, pq, expectedFingerprint: pq.publicKeyFingerprint });
  assert.equal(ok.valid, true);

  // Tampering domainChainId MUST fail PQ signature
  const wrongDomain = await verifyVerdictPostQuantum({
    fields: { ...fields, domainChainId: 1 },
    pq,
    expectedFingerprint: pq.publicKeyFingerprint,
  });
  assert.equal(wrongDomain.valid, false);
});
