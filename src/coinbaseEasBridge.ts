/**
 * Real On-Chain Coinbase Verifications (Base EAS) Bridge (`coinbaseEasBridge.ts`).
 *
 * Reads live non-revoked Ethereum Attestation Service (EAS) records from Base Mainnet
 * and strictly verifies: attester == Coinbase canonical attester, schema == expected schema,
 * recipient == queried wallet, revocationTime == 0, and non-expired.
 *
 * Browser-safe (guards `process.env`) with zero external API keys.
 */

import { createPublicClient, fallback, http, isAddress, parseAbi, type Address, type Hex } from "viem";
import { base } from "viem/chains";

export const COINBASE_EAS_INDEXER_BASE = "0x2c7eE1E5f416dfF40054c27A62f7B357C4E8619C" as Address;
export const BASE_EAS_CONTRACT = "0x4200000000000000000000000000000000000021" as Address;
export const COINBASE_EAS_ATTESTER_BASE = "0x357458739F90461b99789350868CD7CF330Dd7EE" as Address;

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
  attesterContract: Address;
  portableCrossChain: true;
}

function createBaseEasClient(rpcUrlOverride?: string) {
  const envRpc =
    typeof process !== "undefined" && process.env ? process.env.BASE_MAINNET_RPC_URL?.trim() : undefined;
  const customRpc = rpcUrlOverride?.trim() || envRpc;
  const transports = [
    ...(customRpc ? [http(customRpc, { timeout: 4000, retryCount: 0 })] : []),
    http("https://base-rpc.publicnode.com", { timeout: 4000, retryCount: 0 }),
    http("https://base.drpc.org", { timeout: 4000, retryCount: 0 }),
    http("https://mainnet.base.org", { timeout: 4000, retryCount: 0 }),
  ];
  return createPublicClient({ chain: base, transport: fallback(transports) });
}

async function isActiveCoinbaseAttestation(
  client: ReturnType<typeof createBaseEasClient>,
  uid: Hex,
  expectedRecipient: Address,
  expectedSchema: Hex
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
    const uidMatches = att.uid.toLowerCase() === uid.toLowerCase();
    const attesterMatches = att.attester.toLowerCase() === COINBASE_EAS_ATTESTER_BASE.toLowerCase();
    const schemaMatches = att.schema.toLowerCase() === expectedSchema.toLowerCase();
    const recipientMatches = att.recipient.toLowerCase() === expectedRecipient.toLowerCase();
    const notRevoked = att.revocationTime === 0n;
    const notExpired = att.expirationTime === 0n || att.expirationTime > nowSec;
    return uidMatches && attesterMatches && schemaMatches && recipientMatches && notRevoked && notExpired;
  } catch {
    return false;
  }
}

export async function checkCoinbaseVerificationsOnBase(
  walletAddress: string,
  options?: { skipLiveRpc?: boolean; rpcUrl?: string }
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
    attesterContract: COINBASE_EAS_ATTESTER_BASE,
    portableCrossChain: true,
  };

  if (options?.skipLiveRpc || !isAddress(walletAddress)) {
    return empty;
  }

  try {
    const client = createBaseEasClient(options?.rpcUrl);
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
      isActiveCoinbaseAttestation(client, acctUid, addr, COINBASE_VERIFIED_ACCOUNT_SCHEMA),
      isActiveCoinbaseAttestation(client, countryUid, addr, COINBASE_VERIFIED_COUNTRY_SCHEMA),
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
      attesterContract: COINBASE_EAS_ATTESTER_BASE,
      portableCrossChain: true,
    };
  } catch {
    return empty;
  }
}
