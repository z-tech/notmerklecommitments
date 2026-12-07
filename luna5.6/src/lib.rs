//! Merkle commitments over byte strings.
//!
//! The tree uses SHA-256 with domain separation:
//!
//! - leaves are `SHA256(0x00 || value)`;
//! - internal nodes are `SHA256(0x01 || left || right)`.
//!
//! If a level has an odd number of nodes, the final node is promoted to the
//! next level unchanged. This makes proofs compact and avoids making a leaf
//! depend on a duplicated copy of itself.

use sha2::{Digest, Sha256};

/// A SHA-256 digest used as a leaf, node, or Merkle root.
pub type Hash = [u8; 32];

const LEAF_DOMAIN: u8 = 0x00;
const NODE_DOMAIN: u8 = 0x01;

/// Errors returned by Merkle tree construction and proof verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerkleError {
    /// A tree cannot be built without at least one leaf.
    EmptyTree,
    /// The requested leaf index is outside the tree.
    LeafIndexOutOfBounds,
    /// The proof contains an invalid direction or an unexpected number of steps.
    InvalidProof,
}

/// A sibling hash and its position relative to the node being proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofStep {
    pub sibling: Hash,
    pub sibling_is_left: bool,
}

/// A Merkle inclusion proof for one committed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub steps: Vec<ProofStep>,
}

/// One hash on the frontier of a compressed multiproof.
///
/// `level` is zero for the leaf level, and `node_index` is the node's index at
/// that level. A sibling is included only when it is not already covered by
/// another requested leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiProofSibling {
    pub level: usize,
    pub node_index: usize,
    pub hash: Hash,
}

/// A compressed inclusion proof for several leaves.
///
/// The leaf indices are sorted and deduplicated during construction. Shared
/// branches therefore contribute no duplicate hashes to the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleMultiProof {
    pub leaf_count: usize,
    pub leaf_indices: Vec<usize>,
    pub siblings: Vec<MultiProofSibling>,
}

/// An immutable Merkle commitment containing the root and its leaf hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleCommitment {
    root: Hash,
    leaves: Vec<Hash>,
}

impl MerkleCommitment {
    /// Builds a commitment from already-hashed leaves.
    pub fn from_leaf_hashes<I>(leaf_hashes: I) -> Result<Self, MerkleError>
    where
        I: IntoIterator<Item = Hash>,
    {
        let leaves: Vec<Hash> = leaf_hashes.into_iter().collect();
        let root = tree_root(&leaves)?;
        Ok(Self { root, leaves })
    }

    /// Returns the commitment root.
    pub fn root(&self) -> Hash {
        self.root
    }

    /// Returns the number of committed values.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Creates an inclusion proof for the leaf at `leaf_index`.
    pub fn proof(&self, leaf_index: usize) -> Result<MerkleProof, MerkleError> {
        if leaf_index >= self.leaves.len() {
            return Err(MerkleError::LeafIndexOutOfBounds);
        }

        let mut index = leaf_index;
        let mut level = self.leaves.clone();
        let mut steps = Vec::new();

        while level.len() > 1 {
            if index % 2 == 1 {
                steps.push(ProofStep {
                    sibling: level[index - 1],
                    sibling_is_left: true,
                });
            } else if index + 1 < level.len() {
                steps.push(ProofStep {
                    sibling: level[index + 1],
                    sibling_is_left: false,
                });
            }

            let mut next = Vec::with_capacity((level.len() + 1) / 2);
            for pair in level.chunks(2) {
                next.push(if pair.len() == 2 {
                    hash_node(&pair[0], &pair[1])
                } else {
                    pair[0]
                });
            }
            index /= 2;
            level = next;
        }

        Ok(MerkleProof { leaf_index, steps })
    }

    /// Creates a compressed proof for all leaves at `leaf_indices`.
    pub fn multiproof<I>(&self, leaf_indices: I) -> Result<MerkleMultiProof, MerkleError>
    where
        I: IntoIterator<Item = usize>,
    {
        let mut indices: Vec<usize> = leaf_indices.into_iter().collect();
        if indices.is_empty() {
            return Err(MerkleError::EmptyTree);
        }
        if indices.iter().any(|&index| index >= self.leaves.len()) {
            return Err(MerkleError::LeafIndexOutOfBounds);
        }
        indices.sort_unstable();
        indices.dedup();

        let mut level_len = self.leaves.len();
        let mut active = indices.clone();
        let mut siblings = Vec::new();
        let mut level = self.leaves.clone();
        let mut level_number = 0;

        while level_len > 1 {
            let mut next_active = Vec::with_capacity((active.len() + 1) / 2);
            for &index in &active {
                let sibling = index ^ 1;
                if sibling >= level_len || active.binary_search(&sibling).is_ok() {
                    continue;
                }
                siblings.push(MultiProofSibling {
                    level: level_number,
                    node_index: sibling,
                    hash: level[sibling],
                });
            }
            for &index in &active {
                let parent = index / 2;
                if next_active.last() != Some(&parent) {
                    next_active.push(parent);
                }
            }

            let mut next_level = Vec::with_capacity((level_len + 1) / 2);
            for pair in level.chunks(2) {
                next_level.push(if pair.len() == 2 {
                    hash_node(&pair[0], &pair[1])
                } else {
                    pair[0]
                });
            }
            active = next_active;
            level = next_level;
            level_len = level.len();
            level_number += 1;
        }

        Ok(MerkleMultiProof {
            leaf_count: self.leaves.len(),
            leaf_indices: indices,
            siblings,
        })
    }
}

/// Commits to multiple byte strings in one Merkle root.
pub fn multicommit<I, B>(values: I) -> Result<MerkleCommitment, MerkleError>
where
    I: IntoIterator<Item = B>,
    B: AsRef<[u8]>,
{
    MerkleCommitment::from_leaf_hashes(values.into_iter().map(|value| hash_leaf(value.as_ref())))
}

/// Computes a leaf commitment using the library's domain separation rule.
pub fn commit(value: &[u8]) -> Hash {
    hash_leaf(value)
}

/// Verifies a value against a root and an inclusion proof.
pub fn verify_proof(value: &[u8], proof: &MerkleProof, expected_root: &Hash) -> bool {
    let mut current = hash_leaf(value);
    for step in &proof.steps {
        current = if step.sibling_is_left {
            hash_node(&step.sibling, &current)
        } else {
            hash_node(&current, &step.sibling)
        };
    }
    &current == expected_root
}

/// Verifies a compressed multiproof.
pub fn verify_multiproof<B: AsRef<[u8]>>(
    values: &[B],
    proof: &MerkleMultiProof,
    expected_root: &Hash,
) -> bool {
    if values.len() != proof.leaf_indices.len() || values.is_empty() {
        return false;
    }
    if proof.leaf_count == 0
        || proof
            .leaf_indices
            .iter()
            .any(|&index| index >= proof.leaf_count)
    {
        return false;
    }
    if proof.leaf_indices.windows(2).any(|pair| pair[0] >= pair[1]) {
        return false;
    }

    let mut active = proof
        .leaf_indices
        .iter()
        .copied()
        .zip(values.iter().map(|value| hash_leaf(value.as_ref())))
        .collect::<Vec<_>>();
    let mut siblings = proof.siblings.iter().copied().peekable();
    let mut level_len = proof.leaf_count;
    let mut level = 0;

    while active.len() > 1 || level_len > 1 {
        active.sort_unstable_by_key(|(index, _)| *index);
        let mut next = Vec::with_capacity((active.len() + 1) / 2);
        let mut cursor = 0;
        while cursor < active.len() {
            let (index, hash) = active[cursor];
            let sibling_index = index ^ 1;
            let sibling = active
                .get(cursor + 1)
                .filter(|(other_index, _)| *other_index == sibling_index)
                .map(|(_, sibling_hash)| *sibling_hash);
            let combined = if let Some(sibling_hash) = sibling {
                cursor += 2;
                if index % 2 == 0 {
                    hash_node(&hash, &sibling_hash)
                } else {
                    hash_node(&sibling_hash, &hash)
                }
            } else if sibling_index < level_len {
                let Some(step) = siblings.next() else {
                    return false;
                };
                if step.level != level || step.node_index != sibling_index {
                    return false;
                }
                cursor += 1;
                if index % 2 == 0 {
                    hash_node(&hash, &step.hash)
                } else {
                    hash_node(&step.hash, &hash)
                }
            } else {
                cursor += 1;
                hash
            };
            next.push((index / 2, combined));
        }
        active = next;
        level_len = (level_len + 1) / 2;
        level += 1;
    }

    active.len() == 1 && active[0].1 == *expected_root && siblings.next().is_none()
}

fn hash_leaf(value: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_DOMAIN]);
    hasher.update(value);
    hasher.finalize().into()
}

fn hash_node(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([NODE_DOMAIN]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn tree_root(leaves: &[Hash]) -> Result<Hash, MerkleError> {
    if leaves.is_empty() {
        return Err(MerkleError::EmptyTree);
    }

    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        for pair in level.chunks(2) {
            next.push(if pair.len() == 2 {
                hash_node(&pair[0], &pair[1])
            } else {
                pair[0]
            });
        }
        level = next;
    }
    Ok(level[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multicommit_and_proofs_work_for_odd_leaf_count() {
        let commitment = multicommit([b"one".as_slice(), b"two", b"three"]).unwrap();
        assert_eq!(commitment.len(), 3);

        for (index, value) in [b"one".as_slice(), b"two", b"three"]
            .into_iter()
            .enumerate()
        {
            let proof = commitment.proof(index).unwrap();
            assert!(verify_proof(value, &proof, &commitment.root()));
        }
    }

    #[test]
    fn wrong_value_and_wrong_index_do_not_verify() {
        let commitment = multicommit([b"alpha".as_slice(), b"beta"]).unwrap();
        let proof = commitment.proof(0).unwrap();
        assert!(!verify_proof(b"not-alpha", &proof, &commitment.root()));
        assert_eq!(commitment.proof(2), Err(MerkleError::LeafIndexOutOfBounds));
    }

    #[test]
    fn empty_input_is_rejected() {
        assert_eq!(
            multicommit(std::iter::empty::<&[u8]>()),
            Err(MerkleError::EmptyTree)
        );
    }

    #[test]
    fn single_leaf_root_is_the_leaf_commitment() {
        let commitment = multicommit([b"only"]).unwrap();
        assert_eq!(commitment.root(), commit(b"only"));
        assert!(commitment.proof(0).unwrap().steps.is_empty());
    }

    #[test]
    fn multiproof_deduplicates_shared_branches() {
        let values = [b"zero".as_slice(), b"one", b"two", b"three", b"four"];
        let commitment = multicommit(values).unwrap();
        let proof = commitment.multiproof([0, 1, 3, 3]).unwrap();

        assert_eq!(proof.leaf_indices, vec![0, 1, 3]);
        assert_eq!(proof.leaf_count, values.len());
        assert_eq!(proof.siblings.len(), 2);
        assert!(verify_multiproof(
            &[values[0], values[1], values[3]],
            &proof,
            &commitment.root()
        ));
        assert!(!verify_multiproof(
            &[values[0], values[1], b"wrong"],
            &proof,
            &commitment.root()
        ));
    }

    #[test]
    fn multiproof_handles_single_leaf_and_rejects_extra_hashes() {
        let commitment = multicommit([b"a".as_slice(), b"b", b"c"]).unwrap();
        let mut proof = commitment.multiproof([2]).unwrap();
        assert!(verify_multiproof(
            &[b"c".as_slice()],
            &proof,
            &commitment.root()
        ));
        proof.siblings.push(MultiProofSibling {
            level: 99,
            node_index: 0,
            hash: [0; 32],
        });
        assert!(!verify_multiproof(
            &[b"c".as_slice()],
            &proof,
            &commitment.root()
        ));
    }
}
