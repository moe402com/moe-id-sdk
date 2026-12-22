export * from "./postQuantumIdentity.js";
export * from "./verdictReceipt.js";
export * from "./biometricVault.js";
export * from "./coinbaseEasBridge.js";

export const MOE402_LIVE_CONSTANTS = {
  moeIdPwaUrl: "https://moe402.com/id",
  passportApiUrl: "https://moe402.com/api/x402/passport",
  mcpEndpointUrl: "https://moe402.com/api/mcp",
  ethereumReceiptVerifier: "0xcdcc464fdd1ee0f51f937a1b26200b553d7e9e62" as const,
  verdictDomainChainId: 8453 as const,
  baseMoEPaymentRouter: "0xE290263A4aeD9c5E9f840BfC3B45300d79302476" as const,
  trustedEip712Attestor: "0x19dbDea29a4d5Da621a5612Ba82D13489b636B73" as const,
  pqAttestorAlgorithm: "ML-DSA-65 (NIST FIPS 204)" as const,
  pqAttestorFingerprint:
    "0x559f2ae19a58e16554cdc1a0e0810313e4572d3a42233bc90f62916cfba3fee3" as const,
  baseCoinbaseEasIndexer: "0x2c7eE1E5f416dfF40054c27A62f7B357C4E8619C" as const,
  baseCoinbaseEasAttester: "0x357458739F90461b99789350868CD7CF330Dd7EE" as const,
} as const;
