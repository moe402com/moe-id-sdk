// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title MoE402ReceiptVerifier
/// @notice Drop-in EIP-712 on-chain verifier for MoE402VerdictReceipt attestations.
/// @dev Allows any Base vault, Uniswap v4 Hook, Circle Arc RWA contract, or HyperEVM strategy
///      to cryptographically require a fresh (<5m) AI/compliance verdict bound to exact immutable
///      OCAWv4 on-chain weight SHA-256 hashes before executing a state transition.
contract MoE402ReceiptVerifier {
    uint8 public constant VERDICT_ABSTAIN = 0;
    uint8 public constant VERDICT_PASS = 1;
    uint8 public constant VERDICT_WARN = 2;
    uint8 public constant VERDICT_BLOCK = 3;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 public constant VERDICT_RECEIPT_TYPEHASH = keccak256(
        "MoE402VerdictReceipt(bytes32 promptHash,bytes32 modelWeightsHash,bytes32 toolDataHash,uint64 chainId,uint64 blockNumber,uint8 verdict,uint8 score,uint64 issuedAt,uint64 expiresAt)"
    );

    bytes32 public immutable DOMAIN_SEPARATOR;
    address public immutable trustedAttestor;

    struct VerdictReceipt {
        bytes32 promptHash;
        bytes32 modelWeightsHash;
        bytes32 toolDataHash;
        uint64 chainId;
        uint64 blockNumber;
        uint8 verdict;
        uint8 score;
        uint64 issuedAt;
        uint64 expiresAt;
    }

    error InvalidAttestor();
    error InvalidSignatureLength();
    error InvalidReceiptSignature();
    error ReceiptExpired(uint64 expiresAt, uint256 currentTimestamp);
    error VerdictNotPass(uint8 verdict);
    error ScoreBelowMinimum(uint8 score, uint8 minScore);
    error ModelWeightsMismatch(bytes32 actual, bytes32 expected);

    constructor(address attestor_, address verifyingContract_, uint256 domainChainId_) {
        if (attestor_ == address(0)) revert InvalidAttestor();
        trustedAttestor = attestor_;
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("MoE402Verdict")),
                keccak256(bytes("1")),
                domainChainId_ == 0 ? block.chainid : domainChainId_,
                verifyingContract_ == address(0) ? address(this) : verifyingContract_
            )
        );
    }

    function hashReceipt(VerdictReceipt calldata r) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                VERDICT_RECEIPT_TYPEHASH,
                r.promptHash,
                r.modelWeightsHash,
                r.toolDataHash,
                r.chainId,
                r.blockNumber,
                r.verdict,
                r.score,
                r.issuedAt,
                r.expiresAt
            )
        );
    }

    function recoverSigner(VerdictReceipt calldata r, bytes calldata sig) public view returns (address) {
        if (sig.length != 65) revert InvalidSignatureLength();
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, hashReceipt(r)));

        bytes32 sigR;
        bytes32 sigS;
        uint8 sigV;
        assembly {
            sigR := calldataload(sig.offset)
            sigS := calldataload(add(sig.offset, 32))
            sigV := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (sigV < 27) sigV += 27;
        // Reject malleable high-s signatures (EIP-2)
        if (uint256(sigS) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return address(0);
        }
        return ecrecover(digest, sigV, sigR, sigS);
    }

    function verifyReceipt(VerdictReceipt calldata r, bytes calldata sig) public view returns (bool) {
        if (block.timestamp > r.expiresAt) return false;
        return recoverSigner(r, sig) == trustedAttestor;
    }

    /// @notice Reverts unless the receipt is validly signed, unexpired, PASS/ALLOW, meets `minScore`,
    ///         and (if non-zero) matches `expectedModelWeightsHash`.
    function requireFreshPass(
        VerdictReceipt calldata r,
        bytes calldata sig,
        uint8 minScore,
        bytes32 expectedModelWeightsHash
    ) external view {
        if (block.timestamp > r.expiresAt) revert ReceiptExpired(r.expiresAt, block.timestamp);
        if (recoverSigner(r, sig) != trustedAttestor) revert InvalidReceiptSignature();
        if (r.verdict != VERDICT_PASS) revert VerdictNotPass(r.verdict);
        if (r.score < minScore) revert ScoreBelowMinimum(r.score, minScore);
        if (expectedModelWeightsHash != bytes32(0) && r.modelWeightsHash != expectedModelWeightsHash) {
            revert ModelWeightsMismatch(r.modelWeightsHash, expectedModelWeightsHash);
        }
    }
}
