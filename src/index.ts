export * from "./postQuantumIdentity.js";
export * from "./verdictReceipt.js";
export * from "./biometricVault.js";
export * from "./coinbaseEasBridge.js";

export const MOE402_LIVE_CONSTANTS = {
  moeIdPwaUrl: "https://moe402.com/id",
  passportApiUrl: "https://moe402.com/api/x402/passport",
  mcpEndpointUrl: "https://moe402.com/api/mcp",
  ethereumReceiptVerifier: "0xcdcc464fdd1ee0f51f937a1b26200b553d7e9e62" as const,
  trustedEip712Attestor: "0x19dbDea29a4d5Da621a5612Ba82D13489b636B73" as const,
  pqAttestorAlgorithm: "ML-DSA-65 (NIST FIPS 204)" as const,
  pqAttestorFingerprint:
    "0x062011d6e6cb81fe96af6386316efabb9dfb0ec1fe73275af54a0e85837c5f41" as const,
  baseCoinbaseEasIndexer: "0x2c7eE1E5f416dfF40054c27A62f7B357C4E8619C" as const,
} as const;
