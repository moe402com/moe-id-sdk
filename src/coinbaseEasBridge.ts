/**
 * Real On-Chain Coinbase Verifications (Base EAS) Bridge (`coinbaseEasBridge.ts`).
 *
 * Reads live non-revoked Ethereum Attestation Service (EAS) records from Base Mainnet
 * so any human who verified ONCE with Coinbase Verifications can mint an unlinkable,
 * Zero-PII, Post-Quantum (`ML-DSA-65` + `EIP-712`) MoE-ID Passport usable across all 7 chains.
 *
 * Zero external API keys — pure public Base Mainnet `eth_call` with multi-RPC failover.
 */

import { createPublicClient, fallback, http, isAddress, parseAbi, type Address, type Hex } from "viem";
import { base } from "viem/chains";

export const COINBASE_EAS_INDEXER_BASE = "0x2c7eE1E5f416dfF40054c27A62f7B357C4E8619C" as Address;
export const BASE_EAS_CONTRACT = "0x4200000000000000000000000000000000000021" as Address;

export const COINBASE_VERIFIED_ACCOUNT_SCHEMA =
  "0xf8b05c79f090979bf4a80270aba232dff11a10d9ca55c4f88de95317970f0de9" as Hex;
export const COINBASE_VERIFIED_COUNTRY_SCHEMA =
  "0x1801901fabd0e6189356b4fb52bb0ab855276d84f7ec140839fbd1f6801ca065" as Hex;

const ZERO_BYTES32 = "0x0000000000000000000000000000000000000000000000000000000000000000";

const INDEXER_ABI = parseAbi([
  "function getAttestationUid(address recipient, bytes32 schemaUid) view returns (bytes32)",
]);

const EAS_ABI = parseAbi([
  "function getAttestation(bytes32 uid) view returns ((bytes32 uid, bytes32 schema, uint64 time, uint64 expirationTime, uint64 revocationTime, bytes32 refUID, address recipient, address attester, bool revocable, bytes data))",
]);

export interface CoinbaseEasVerificationResult {
  checkedOnBase: boolean;
  verifiedHuman: boolean;
  verifiedAccount: boolean;
  verifiedCountry: boolean;
  attestationUid: Hex | null;
  countryAttestationUid: Hex | null;
  provider: "Coinbase Verifications (Base EAS)";
  indexerContract: Address;
  portableCrossChain: true;
}

function createBaseEasClient() {
  const customRpc = process.env.BASE_MAINNET_RPC_URL?.trim();
  const transports = [
    ...(customRpc ? [http(customRpc, { timeout: 4000, retryCount: 0 })] : []),
    http("https://base-rpc.publicnode.com", { timeout: 4000, retryCount: 0 }),
    http("https://base.drpc.org", { timeout: 4000, retryCount: 0 }),
    http("https://mainnet.base.org", { timeout: 4000, retryCount: 0 }),
  ];
  return createPublicClient({ chain: base, transport: fallback(transports) });
}

async function isActiveEasAttestation(
  client: ReturnType<typeof createBaseEasClient>,
  uid: Hex
): Promise<boolean> {
  if (!uid || uid.toLowerCase() === ZERO_BYTES32) return false;
  try {
    const att = await client.readContract({
      address: BASE_EAS_CONTRACT,
      abi: EAS_ABI,
      functionName: "getAttestation",
      args: [uid],
    });
    const nowSec = BigInt(Math.floor(Date.now() / 1000));
    const notRevoked = att.revocationTime === 0n;
    const notExpired = att.expirationTime === 0n || att.expirationTime > nowSec;
    return att.uid.toLowerCase() === uid.toLowerCase() && notRevoked && notExpired;
  } catch {
    return false;
  }
}

export async function checkCoinbaseVerificationsOnBase(
  walletAddress: string,
  options?: { skipLiveRpc?: boolean }
): Promise<CoinbaseEasVerificationResult> {
  const empty: CoinbaseEasVerificationResult = {
    checkedOnBase: false,
    verifiedHuman: false,
    verifiedAccount: false,
    verifiedCountry: false,
    attestationUid: null,
    countryAttestationUid: null,
    provider: "Coinbase Verifications (Base EAS)",
    indexerContract: COINBASE_EAS_INDEXER_BASE,
    portableCrossChain: true,
  };

  if (options?.skipLiveRpc || !isAddress(walletAddress)) {
    return empty;
  }

  try {
    const client = createBaseEasClient();
    const addr = walletAddress as Address;
    const [acctUid, countryUid] = await Promise.all([
      client.readContract({
        address: COINBASE_EAS_INDEXER_BASE,
        abi: INDEXER_ABI,
        functionName: "getAttestationUid",
        args: [addr, COINBASE_VERIFIED_ACCOUNT_SCHEMA],
      }),
      client
        .readContract({
          address: COINBASE_EAS_INDEXER_BASE,
          abi: INDEXER_ABI,
          functionName: "getAttestationUid",
          args: [addr, COINBASE_VERIFIED_COUNTRY_SCHEMA],
        })
        .catch(() => ZERO_BYTES32 as Hex),
    ]);

    const [acctActive, countryActive] = await Promise.all([
      isActiveEasAttestation(client, acctUid),
      isActiveEasAttestation(client, countryUid),
    ]);

    return {
      checkedOnBase: true,
      verifiedHuman: acctActive || countryActive,
      verifiedAccount: acctActive,
      verifiedCountry: countryActive,
      attestationUid: acctActive ? acctUid : null,
      countryAttestationUid: countryActive ? countryUid : null,
      provider: "Coinbase Verifications (Base EAS)",
      indexerContract: COINBASE_EAS_INDEXER_BASE,
      portableCrossChain: true,
    };
  } catch {
    return empty;
  }
}
