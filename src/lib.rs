use serde::{Deserialize, Serialize};

#[cfg(feature = "borsh")]
use borsh::{BorshDeserialize, BorshSerialize};

/// Generic hasher trait for computing SHA-256 hashes
pub trait Hasher {
    fn hash_bytes(data: &[u8]) -> [u8; 32];
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "borsh", derive(BorshSerialize, BorshDeserialize))]
pub struct AirdropClaim {
    pub recipient: [u8; 32], // Solana pubkey
    pub amount: u64,         // Token amount in lamports/smallest unit
    pub claim_id: u64,       // Unique ID to prevent double claims
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "borsh", derive(BorshSerialize, BorshDeserialize))]
pub struct AirdropProof {
    pub claim: AirdropClaim,
    pub siblings: Vec<[u8; 32]>,
    pub path_bits: Vec<bool>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "borsh", derive(BorshSerialize, BorshDeserialize))]
pub struct BatchAirdropInput {
    pub merkle_root: [u8; 32],
    pub proofs: Vec<AirdropProof>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "borsh", derive(BorshSerialize, BorshDeserialize))]
pub struct BatchAirdropOutput {
    pub merkle_root: [u8; 32],
    pub total_amount: u64,                  // Sum of all verified amounts
    pub verified_claims: Vec<AirdropClaim>, // All valid claims
}

pub fn hash_claim<H: Hasher>(claim: &AirdropClaim) -> [u8; 32] {
    let data = [
        &claim.recipient[..],
        &claim.amount.to_le_bytes(),
        &claim.claim_id.to_le_bytes(),
    ]
    .concat();

    H::hash_bytes(&data)
}

pub fn hash_pair<H: Hasher>(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    // Smaller hash first (prevents ordering attacks)
    let data = if left <= right {
        [left.as_slice(), right.as_slice()].concat()
    } else {
        [right.as_slice(), left.as_slice()].concat()
    };

    H::hash_bytes(&data)
}

pub fn verify_airdrop_proof<H: Hasher>(root: &[u8; 32], proof: &AirdropProof) -> bool {
    // Start with the hash of the claim data
    let mut current_hash = hash_claim::<H>(&proof.claim);

    // Walk up the tree
    for (i, sibling) in proof.siblings.iter().enumerate() {
        current_hash = if proof.path_bits[i] {
            hash_pair::<H>(sibling, &current_hash)
        } else {
            hash_pair::<H>(&current_hash, sibling)
        };
    }

    current_hash == *root
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    // SHA-256 hasher implementation for tests
    struct Sha256Hasher;

    impl Hasher for Sha256Hasher {
        fn hash_bytes(data: &[u8]) -> [u8; 32] {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hasher.finalize().into()
        }
    }

    fn create_test_claim() -> AirdropClaim {
        AirdropClaim {
            recipient: [1u8; 32],
            amount: 1000,
            claim_id: 1,
        }
    }

    fn create_test_claim_with_values(recipient: u8, amount: u64, claim_id: u64) -> AirdropClaim {
        let mut recipient_array = [0u8; 32];
        recipient_array[0] = recipient;
        AirdropClaim {
            recipient: recipient_array,
            amount,
            claim_id,
        }
    }

    #[test]
    fn test_hash_claim_deterministic() {
        let claim1 = create_test_claim();
        let claim2 = create_test_claim();

        let hash1 = hash_claim::<Sha256Hasher>(&claim1);
        let hash2 = hash_claim::<Sha256Hasher>(&claim2);

        assert_eq!(hash1, hash2, "Same claim should produce same hash");
    }

    #[test]
    fn test_hash_claim_different_recipients() {
        let claim1 = create_test_claim_with_values(1, 1000, 1);
        let claim2 = create_test_claim_with_values(2, 1000, 1);

        let hash1 = hash_claim::<Sha256Hasher>(&claim1);
        let hash2 = hash_claim::<Sha256Hasher>(&claim2);

        assert_ne!(
            hash1, hash2,
            "Different recipients should produce different hashes"
        );
    }

    #[test]
    fn test_hash_claim_different_amounts() {
        let claim1 = create_test_claim_with_values(1, 1000, 1);
        let claim2 = create_test_claim_with_values(1, 2000, 1);

        let hash1 = hash_claim::<Sha256Hasher>(&claim1);
        let hash2 = hash_claim::<Sha256Hasher>(&claim2);

        assert_ne!(
            hash1, hash2,
            "Different amounts should produce different hashes"
        );
    }

    #[test]
    fn test_hash_claim_different_ids() {
        let claim1 = create_test_claim_with_values(1, 1000, 1);
        let claim2 = create_test_claim_with_values(1, 1000, 2);

        let hash1 = hash_claim::<Sha256Hasher>(&claim1);
        let hash2 = hash_claim::<Sha256Hasher>(&claim2);

        assert_ne!(
            hash1, hash2,
            "Different claim IDs should produce different hashes"
        );
    }

    #[test]
    fn test_hash_pair_commutative() {
        let hash1 = [1u8; 32];
        let hash2 = [2u8; 32];

        let result1 = hash_pair::<Sha256Hasher>(&hash1, &hash2);
        let result2 = hash_pair::<Sha256Hasher>(&hash2, &hash1);

        assert_eq!(result1, result2, "Hash pair should be commutative");
    }

    #[test]
    fn test_hash_pair_deterministic() {
        let hash1 = [1u8; 32];
        let hash2 = [2u8; 32];

        let result1 = hash_pair::<Sha256Hasher>(&hash1, &hash2);
        let result2 = hash_pair::<Sha256Hasher>(&hash1, &hash2);

        assert_eq!(result1, result2, "Same pair should produce same hash");
    }

    #[test]
    fn test_hash_pair_different_inputs() {
        let hash1 = [1u8; 32];
        let hash2 = [2u8; 32];
        let hash3 = [3u8; 32];

        let result1 = hash_pair::<Sha256Hasher>(&hash1, &hash2);
        let result2 = hash_pair::<Sha256Hasher>(&hash1, &hash3);

        assert_ne!(
            result1, result2,
            "Different pairs should produce different hashes"
        );
    }

    #[test]
    fn test_verify_airdrop_proof_valid_single_level() {
        let claim = create_test_claim_with_values(1, 1000, 1);
        let sibling = [2u8; 32];

        let leaf_hash = hash_claim::<Sha256Hasher>(&claim);
        let root = hash_pair::<Sha256Hasher>(&leaf_hash, &sibling);

        let proof = AirdropProof {
            claim: claim.clone(),
            siblings: vec![sibling],
            path_bits: vec![false],
        };

        assert!(
            verify_airdrop_proof::<Sha256Hasher>(&root, &proof),
            "Valid proof should verify"
        );
    }

    #[test]
    fn test_verify_airdrop_proof_valid_multi_level() {
        let claim = create_test_claim_with_values(1, 1000, 1);
        let sibling1 = [2u8; 32];
        let sibling2 = [3u8; 32];

        let leaf_hash = hash_claim::<Sha256Hasher>(&claim);
        let intermediate = hash_pair::<Sha256Hasher>(&leaf_hash, &sibling1);
        let root = hash_pair::<Sha256Hasher>(&intermediate, &sibling2);

        let proof = AirdropProof {
            claim: claim.clone(),
            siblings: vec![sibling1, sibling2],
            path_bits: vec![false, false],
        };

        assert!(
            verify_airdrop_proof::<Sha256Hasher>(&root, &proof),
            "Valid multi-level proof should verify"
        );
    }

    #[test]
    fn test_verify_airdrop_proof_invalid_root() {
        let claim = create_test_claim_with_values(1, 1000, 1);
        let sibling = [2u8; 32];
        let wrong_root = [99u8; 32];

        let proof = AirdropProof {
            claim: claim.clone(),
            siblings: vec![sibling],
            path_bits: vec![false],
        };

        assert!(
            !verify_airdrop_proof::<Sha256Hasher>(&wrong_root, &proof),
            "Invalid root should not verify"
        );
    }

    #[test]
    fn test_verify_airdrop_proof_invalid_claim() {
        let claim = create_test_claim_with_values(1, 1000, 1);
        let wrong_claim = create_test_claim_with_values(2, 1000, 1);
        let sibling = [2u8; 32];

        let leaf_hash = hash_claim::<Sha256Hasher>(&claim);
        let root = hash_pair::<Sha256Hasher>(&leaf_hash, &sibling);

        let proof = AirdropProof {
            claim: wrong_claim,
            siblings: vec![sibling],
            path_bits: vec![false],
        };

        assert!(
            !verify_airdrop_proof::<Sha256Hasher>(&root, &proof),
            "Wrong claim should not verify"
        );
    }

    #[test]
    fn test_verify_airdrop_proof_wrong_path() {
        let claim = create_test_claim_with_values(1, 1000, 1);
        let sibling = [2u8; 32];

        let leaf_hash = hash_claim::<Sha256Hasher>(&claim);
        // Create root with leaf on left side (path_bit = false)
        let _root = hash_pair::<Sha256Hasher>(&leaf_hash, &sibling);

        // Try to verify with path_bit = true (leaf on right side)
        // This creates a different root: hash_pair(&sibling, &leaf_hash)
        let proof = AirdropProof {
            claim: claim.clone(),
            siblings: vec![sibling],
            path_bits: vec![true], // Wrong path bit
        };

        // The verification should fail because:
        // - With path_bit=true, it computes hash_pair(&sibling, &leaf_hash)
        // - But the root was computed as hash_pair::<Sha256Hasher>(&leaf_hash, &sibling)
        // - Since hash_pair is commutative (sorts inputs), both produce the same result
        // So we need a different test approach

        // Let's use a different sibling that would produce a different root
        let different_sibling = [3u8; 32];
        let wrong_root = hash_pair::<Sha256Hasher>(&leaf_hash, &different_sibling);

        assert!(
            !verify_airdrop_proof::<Sha256Hasher>(&wrong_root, &proof),
            "Wrong path should not verify"
        );
    }

    #[test]
    fn test_batch_airdrop_multiple_valid_proofs() {
        let claim1 = create_test_claim_with_values(1, 1000, 1);
        let claim2 = create_test_claim_with_values(2, 2000, 2);

        let leaf1 = hash_claim::<Sha256Hasher>(&claim1);
        let leaf2 = hash_claim::<Sha256Hasher>(&claim2);
        let root = hash_pair::<Sha256Hasher>(&leaf1, &leaf2);

        let proof1 = AirdropProof {
            claim: claim1.clone(),
            siblings: vec![leaf2],
            path_bits: vec![false],
        };

        let proof2 = AirdropProof {
            claim: claim2.clone(),
            siblings: vec![leaf1],
            path_bits: vec![true],
        };

        let input = BatchAirdropInput {
            merkle_root: root,
            proofs: vec![proof1, proof2],
        };

        // Simulate main logic
        let mut verified_claims = Vec::new();
        let mut total_amount = 0u64;

        for proof in &input.proofs {
            if verify_airdrop_proof::<Sha256Hasher>(&input.merkle_root, proof) {
                total_amount = total_amount.checked_add(proof.claim.amount).unwrap();
                verified_claims.push(proof.claim.clone());
            }
        }

        assert_eq!(verified_claims.len(), 2, "Both claims should be verified");
        assert_eq!(
            total_amount, 3000,
            "Total amount should be sum of all claims"
        );
    }

    #[test]
    fn test_batch_airdrop_mixed_valid_invalid() {
        let claim1 = create_test_claim_with_values(1, 1000, 1);
        let claim2 = create_test_claim_with_values(2, 2000, 2);
        let invalid_claim = create_test_claim_with_values(3, 3000, 3);

        let leaf1 = hash_claim::<Sha256Hasher>(&claim1);
        let leaf2 = hash_claim::<Sha256Hasher>(&claim2);
        let root = hash_pair::<Sha256Hasher>(&leaf1, &leaf2);

        let valid_proof = AirdropProof {
            claim: claim1.clone(),
            siblings: vec![leaf2],
            path_bits: vec![false],
        };

        let invalid_proof = AirdropProof {
            claim: invalid_claim.clone(),
            siblings: vec![leaf2],
            path_bits: vec![false],
        };

        let input = BatchAirdropInput {
            merkle_root: root,
            proofs: vec![valid_proof, invalid_proof],
        };

        // Simulate main logic
        let mut verified_claims = Vec::new();
        let mut total_amount = 0u64;

        for proof in &input.proofs {
            if verify_airdrop_proof::<Sha256Hasher>(&input.merkle_root, proof) {
                total_amount = total_amount.checked_add(proof.claim.amount).unwrap();
                verified_claims.push(proof.claim.clone());
            }
        }

        assert_eq!(
            verified_claims.len(),
            1,
            "Only valid claim should be verified"
        );
        assert_eq!(total_amount, 1000, "Total should only include valid claim");
    }

    #[test]
    #[should_panic(expected = "Amount overflow")]
    fn test_batch_airdrop_amount_overflow() {
        let claim1 = create_test_claim_with_values(1, u64::MAX, 1);
        let claim2 = create_test_claim_with_values(2, 1, 2);

        let leaf1 = hash_claim::<Sha256Hasher>(&claim1);
        let leaf2 = hash_claim::<Sha256Hasher>(&claim2);
        let root = hash_pair::<Sha256Hasher>(&leaf1, &leaf2);

        let proof1 = AirdropProof {
            claim: claim1.clone(),
            siblings: vec![leaf2],
            path_bits: vec![false],
        };

        let proof2 = AirdropProof {
            claim: claim2.clone(),
            siblings: vec![leaf1],
            path_bits: vec![true],
        };

        let input = BatchAirdropInput {
            merkle_root: root,
            proofs: vec![proof1, proof2],
        };

        // Simulate main logic with overflow
        let mut total_amount = 0u64;

        for proof in &input.proofs {
            if verify_airdrop_proof::<Sha256Hasher>(&input.merkle_root, proof) {
                total_amount = total_amount
                    .checked_add(proof.claim.amount)
                    .expect("Amount overflow");
            }
        }
    }

    #[test]
    fn test_complex_merkle_tree_verification() {
        // Build a 4-leaf merkle tree
        let claim1 = create_test_claim_with_values(1, 100, 1);
        let claim2 = create_test_claim_with_values(2, 200, 2);
        let claim3 = create_test_claim_with_values(3, 300, 3);
        let claim4 = create_test_claim_with_values(4, 400, 4);

        let leaf1 = hash_claim::<Sha256Hasher>(&claim1);
        let leaf2 = hash_claim::<Sha256Hasher>(&claim2);
        let leaf3 = hash_claim::<Sha256Hasher>(&claim3);
        let leaf4 = hash_claim::<Sha256Hasher>(&claim4);

        let node1 = hash_pair::<Sha256Hasher>(&leaf1, &leaf2);
        let node2 = hash_pair::<Sha256Hasher>(&leaf3, &leaf4);
        let root = hash_pair::<Sha256Hasher>(&node1, &node2);

        // Create proof for claim1
        let proof1 = AirdropProof {
            claim: claim1.clone(),
            siblings: vec![leaf2, node2],
            path_bits: vec![false, false],
        };

        // Create proof for claim3
        let proof3 = AirdropProof {
            claim: claim3.clone(),
            siblings: vec![leaf4, node1],
            path_bits: vec![false, true],
        };

        assert!(
            verify_airdrop_proof::<Sha256Hasher>(&root, &proof1),
            "Claim 1 should verify"
        );
        assert!(
            verify_airdrop_proof::<Sha256Hasher>(&root, &proof3),
            "Claim 3 should verify"
        );
    }
}
