/**
 * MoE-ID Local Biometric Vault (`biometricVault.ts`)
 *
 * Stores Zero-PII Identity Cards, Local-RAM Secret Salts, and Delegated Agent Passports
 * strictly encrypted on the user's own device (0 bytes sent to any server).
 *
 * Security Hardening:
 *   - WebAuthn PRF (Face ID / Touch ID / Android StrongBox) -> HKDF-SHA256 -> AES-256-GCM
 *   - Passphrase fallback: enforces >= 10 chars + PBKDF2-SHA256 (600,000 iterations, OWASP 2024+)
 *   - Refuses to overwrite an existing local vault unless `{ overwrite: true }` is passed
 *   - Encrypted JSON export/import helpers defend against Safari 7-day ITP storage eviction
 */

import { bytesToHex, hexToBytesStrict } from "./postQuantumIdentity.js";

export type VaultUnlockMethod = "secure_enclave_passkey" | "device_passphrase";

export interface SavedIdentityCard {
  id: string;
  kind: "human_passport" | "agent_delegation" | "local_commitment";
  label: string;
  chain: string;
  mode: string;
  decision: string;
  trustScore: number;
  verifiedHuman: boolean;
  subjectCommitment: string;
  localSecretSalt?: string;
  pqVerified: boolean;
  pqFingerprint?: string;
  delegatedAgent?: string;
  maxDailyUsd?: number;
  allowedActions?: string[];
  issuedAt: string;
  expiresAt: string;
  rawPassportJson: string;
}

export interface VaultStatePayload {
  version: 1;
  updatedAt: string;
  cards: SavedIdentityCard[];
}

interface StoredEncryptedVault {
  version: 1;
  method: VaultUnlockMethod;
  credentialIdB64?: string;
  kdfSaltHex: string;
  kdfIterations?: number;
  ivHex: string;
  ciphertextHex: string;
  updatedAt: string;
}

const VAULT_STORAGE_KEY = "moe402:moe-id-vault:v1";
const PRF_EVAL_INPUT = new TextEncoder().encode("moe402-id-secure-enclave-aes256-vault-v1");
export const MIN_VAULT_PASSPHRASE_LENGTH = 10;
export const DEFAULT_PBKDF2_ITERATIONS = 600_000;

function toBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(b64: string): Uint8Array {
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  const std = b64.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(std);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function deriveAes256KeyFromRawSecret(rawBytes: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(rawBytes),
    { name: "HKDF" },
    false,
    ["deriveKey"]
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(PRF_EVAL_INPUT),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function deriveAes256KeyFromPassphrase(
  passphrase: string,
  salt: Uint8Array,
  iterations = DEFAULT_PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(new TextEncoder().encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      iterations,
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptVaultPayload(
  key: CryptoKey,
  payload: VaultStatePayload
): Promise<{ ivHex: string; ciphertextHex: string }> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify(payload));
  const encrypted = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(plain)
  );
  return {
    ivHex: bytesToHex(iv),
    ciphertextHex: bytesToHex(new Uint8Array(encrypted)),
  };
}

export async function decryptVaultPayload(
  key: CryptoKey,
  ivHex: string,
  ciphertextHex: string
): Promise<VaultStatePayload> {
  const iv = hexToBytesStrict(ivHex);
  const cipher = hexToBytesStrict(ciphertextHex);
  if (!iv || !cipher) throw new Error("Corrupted local vault ciphertext.");
  const plainBuf = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(cipher)
  );
  const parsed = JSON.parse(new TextDecoder().decode(plainBuf)) as VaultStatePayload;
  if (!parsed || !Array.isArray(parsed.cards)) {
    throw new Error("Invalid decrypted vault structure.");
  }
  return parsed;
}

export function getStoredVaultMetadata(): {
  exists: boolean;
  method: VaultUnlockMethod | null;
  updatedAt: string | null;
} {
  if (typeof window === "undefined") return { exists: false, method: null, updatedAt: null };
  try {
    const raw = window.localStorage.getItem(VAULT_STORAGE_KEY);
    if (!raw) return { exists: false, method: null, updatedAt: null };
    const parsed = JSON.parse(raw) as StoredEncryptedVault;
    return {
      exists: Boolean(parsed?.ciphertextHex),
      method: parsed?.method ?? null,
      updatedAt: parsed?.updatedAt ?? null,
    };
  } catch {
    return { exists: false, method: null, updatedAt: null };
  }
}

export function exportEncryptedVaultJson(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(VAULT_STORAGE_KEY);
}

export function importEncryptedVaultJson(rawJson: string, options?: { overwrite?: boolean }): void {
  if (typeof window === "undefined") throw new Error("Browser storage required.");
  if (!options?.overwrite && getStoredVaultMetadata().exists) {
    throw new Error("A local vault already exists on this device. Wipe or pass { overwrite: true } first.");
  }
  const parsed = JSON.parse(rawJson) as StoredEncryptedVault;
  if (!parsed || parsed.version !== 1 || !parsed.ciphertextHex || !parsed.ivHex || !parsed.kdfSaltHex) {
    throw new Error("Invalid encrypted MoE-ID vault backup JSON.");
  }
  window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(parsed));
}

export async function isPlatformPasskeyAvailable(): Promise<boolean> {
  if (typeof window === "undefined" || !window.PublicKeyCredential) return false;
  try {
    return await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

interface PrfExtensionResult {
  prf?: {
    enabled?: boolean;
    results?: { first?: ArrayBuffer };
  };
}

export async function createSecureEnclaveVault(options?: { overwrite?: boolean }): Promise<
  | { ok: true; key: CryptoKey; method: "secure_enclave_passkey"; payload: VaultStatePayload }
  | { ok: false; reason: string; fallbackRecommended: boolean }
> {
  if (typeof window === "undefined" || !navigator.credentials) {
    return { ok: false, reason: "WebAuthn is unavailable in this browser.", fallbackRecommended: true };
  }
  if (!options?.overwrite && getStoredVaultMetadata().exists) {
    return {
      ok: false,
      reason: "A local vault already exists on this device. Unlock or export & wipe it first before creating a new one.",
      fallbackRecommended: false,
    };
  }

  try {
    const challenge = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const userId = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const rpId = window.location.hostname;

    const cred = (await navigator.credentials.create({
      publicKey: {
        challenge: toArrayBuffer(challenge),
        rp: { name: "MoE-ID Private Vault", id: rpId },
        user: {
          id: toArrayBuffer(userId),
          name: "moe-id-local-vault",
          displayName: "MoE-ID Local Device Vault",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: "platform",
          residentKey: "preferred",
          userVerification: "required",
        },
        timeout: 60_000,
        extensions: {
          prf: { eval: { first: toArrayBuffer(PRF_EVAL_INPUT) } },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;

    if (!cred) {
      return { ok: false, reason: "Biometric enrollment was canceled.", fallbackRecommended: false };
    }

    const ext = cred.getClientExtensionResults() as PrfExtensionResult;
    let prfBytes: Uint8Array | null = ext?.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : null;

    if (!prfBytes && ext?.prf?.enabled) {
      const assertCred = (await navigator.credentials.get({
        publicKey: {
          challenge: toArrayBuffer(globalThis.crypto.getRandomValues(new Uint8Array(32))),
          rpId,
          allowCredentials: [{ type: "public-key", id: cred.rawId }],
          userVerification: "required",
          timeout: 60_000,
          extensions: {
            prf: { eval: { first: toArrayBuffer(PRF_EVAL_INPUT) } },
          } as AuthenticationExtensionsClientInputs,
        },
      })) as PublicKeyCredential | null;
      const assertExt = assertCred?.getClientExtensionResults() as PrfExtensionResult | undefined;
      if (assertExt?.prf?.results?.first) {
        prfBytes = new Uint8Array(assertExt.prf.results.first);
      }
    }

    if (!prfBytes || prfBytes.length < 16) {
      return {
        ok: false,
        reason: "This browser/device did not return WebAuthn PRF entropy. Use a Local AES-256 Passphrase instead.",
        fallbackRecommended: true,
      };
    }

    const kdfSalt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveAes256KeyFromRawSecret(prfBytes, kdfSalt);
    const initial: VaultStatePayload = { version: 1, updatedAt: new Date().toISOString(), cards: [] };
    const { ivHex, ciphertextHex } = await encryptVaultPayload(key, initial);

    const stored: StoredEncryptedVault = {
      version: 1,
      method: "secure_enclave_passkey",
      credentialIdB64: toBase64Url(cred.rawId),
      kdfSaltHex: bytesToHex(kdfSalt),
      ivHex,
      ciphertextHex,
      updatedAt: initial.updatedAt,
    };
    window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(stored));
    return { ok: true, key, method: "secure_enclave_passkey", payload: initial };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : "Secure Enclave setup failed.",
      fallbackRecommended: true,
    };
  }
}

export async function unlockSecureEnclaveVault(): Promise<
  | { ok: true; key: CryptoKey; payload: VaultStatePayload }
  | { ok: false; reason: string }
> {
  if (typeof window === "undefined") return { ok: false, reason: "Browser required." };
  const raw = window.localStorage.getItem(VAULT_STORAGE_KEY);
  if (!raw) return { ok: false, reason: "No local vault found." };
  const stored = JSON.parse(raw) as StoredEncryptedVault;
  if (stored.method !== "secure_enclave_passkey" || !stored.credentialIdB64) {
    return { ok: false, reason: "Vault is locked with a device passphrase, not a passkey." };
  }

  try {
    const credId = fromBase64Url(stored.credentialIdB64);
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: toArrayBuffer(globalThis.crypto.getRandomValues(new Uint8Array(32))),
        rpId: window.location.hostname,
        allowCredentials: [{ type: "public-key", id: toArrayBuffer(credId) }],
        userVerification: "required",
        timeout: 60_000,
        extensions: {
          prf: { eval: { first: toArrayBuffer(PRF_EVAL_INPUT) } },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;

    const ext = assertion?.getClientExtensionResults() as PrfExtensionResult | undefined;
    const prfFirst = ext?.prf?.results?.first;
    if (!prfFirst) {
      return { ok: false, reason: "Biometric authenticator did not return PRF unlock entropy." };
    }
    const salt = hexToBytesStrict(stored.kdfSaltHex);
    if (!salt) return { ok: false, reason: "Corrupted vault salt." };

    const key = await deriveAes256KeyFromRawSecret(new Uint8Array(prfFirst), salt);
    const payload = await decryptVaultPayload(key, stored.ivHex, stored.ciphertextHex);
    return { ok: true, key, payload };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : "Biometric unlock failed." };
  }
}

export async function createPassphraseVault(
  passphrase: string,
  options?: { overwrite?: boolean }
): Promise<{
  key: CryptoKey;
  method: "device_passphrase";
  payload: VaultStatePayload;
}> {
  if (!options?.overwrite && getStoredVaultMetadata().exists) {
    throw new Error(
      "A local vault already exists on this device. Unlock or export & wipe it first before creating a new one."
    );
  }
  if (passphrase.trim().length < MIN_VAULT_PASSPHRASE_LENGTH) {
    throw new Error(`Choose a strong device passphrase of at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.`);
  }
  const kdfSalt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveAes256KeyFromPassphrase(passphrase, kdfSalt, DEFAULT_PBKDF2_ITERATIONS);
  const initial: VaultStatePayload = { version: 1, updatedAt: new Date().toISOString(), cards: [] };
  const { ivHex, ciphertextHex } = await encryptVaultPayload(key, initial);
  const stored: StoredEncryptedVault = {
    version: 1,
    method: "device_passphrase",
    kdfSaltHex: bytesToHex(kdfSalt),
    kdfIterations: DEFAULT_PBKDF2_ITERATIONS,
    ivHex,
    ciphertextHex,
    updatedAt: initial.updatedAt,
  };
  window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(stored));
  return { key, method: "device_passphrase", payload: initial };
}

export async function unlockPassphraseVault(passphrase: string): Promise<{
  key: CryptoKey;
  payload: VaultStatePayload;
}> {
  const raw = window.localStorage.getItem(VAULT_STORAGE_KEY);
  if (!raw) throw new Error("No local vault found.");
  const stored = JSON.parse(raw) as StoredEncryptedVault;
  const salt = hexToBytesStrict(stored.kdfSaltHex);
  if (!salt) throw new Error("Corrupted vault salt.");
  const iterations = stored.kdfIterations ?? 250_000; // Backward compatible with v1 vaults
  const key = await deriveAes256KeyFromPassphrase(passphrase, salt, iterations);
  try {
    const payload = await decryptVaultPayload(key, stored.ivHex, stored.ciphertextHex);
    return { key, payload };
  } catch {
    throw new Error("Incorrect passphrase — AES-256-GCM decryption rejected.");
  }
}

export async function saveUnlockedVaultPayload(key: CryptoKey, payload: VaultStatePayload): Promise<void> {
  if (typeof window === "undefined") return;
  const raw = window.localStorage.getItem(VAULT_STORAGE_KEY);
  if (!raw) return;
  const stored = JSON.parse(raw) as StoredEncryptedVault;
  const nextPayload: VaultStatePayload = {
    ...payload,
    updatedAt: new Date().toISOString(),
  };
  const { ivHex, ciphertextHex } = await encryptVaultPayload(key, nextPayload);
  const updated: StoredEncryptedVault = {
    ...stored,
    ivHex,
    ciphertextHex,
    updatedAt: nextPayload.updatedAt,
  };
  window.localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(updated));
}

export function wipeLocalVault(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(VAULT_STORAGE_KEY);
}
