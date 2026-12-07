//! Merkle commitments over byte strings with compressed multiproofs.
//!
//! Domain separation:
//! - leaves:  `SHA256(0x00 || value)`
//! - nodes:   `SHA256(0x01 || left || right)`
//!
//! Odd-length levels promote the trailing node unchanged, keeping proofs
//! compact and avoiding second-preimage attacks via leaf/node separation.

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerkleError {
    EmptyTree,
    LeafIndexOutOfBounds,
    InvalidProof,
}

/// One step in a single-leaf inclusion proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofStep {
    pub sibling: Hash,
    /// `true` when the sibling is the left child; the proven node is right.
    pub sibling_is_left: bool,
}

/// Single-leaf inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub steps: Vec<ProofStep>,
}

/// One boundary sibling in a compressed multiproof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiProofNode {
    /// Tree level (0 = leaf level).
    pub level: usize,
    /// Index within that level.
    pub node_index: usize,
    pub hash: Hash,
}

/// Compressed inclusion proof for a set of leaves.
///
/// Only the nodes that are *not* computable from other requested leaves are
/// stored. Shared subtrees contribute no duplicate hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleMultiProof {
    pub leaf_count: usize,
    /// Sorted, deduplicated indices of the proven leaves.
    pub leaf_indices: Vec<usize>,
    /// Boundary siblings, in level-then-index order.
    pub siblings: Vec<MultiProofNode>,
}

/// Immutable Merkle commitment (root + leaf hashes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleCommitment {
    root: Hash,
    leaves: Vec<Hash>,
}

// ── Core hash helpers ────────────────────────────────────────────────────────

#[inline]
fn hash_leaf(value: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([LEAF_PREFIX]);
    h.update(value);
    h.finalize().into()
}

#[inline]
fn hash_node(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([NODE_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

// ── Tree construction ────────────────────────────────────────────────────────

fn build_root(leaves: &[Hash]) -> Result<Hash, MerkleError> {
    if leaves.is_empty() {
        return Err(MerkleError::EmptyTree);
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| {
                if pair.len() == 2 {
                    hash_node(&pair[0], &pair[1])
                } else {
                    pair[0]
                }
            })
            .collect();
    }
    Ok(level[0])
}

// ── Public API ───────────────────────────────────────────────────────────────

/// Hashes a single value using the library's leaf domain.
pub fn commit(value: &[u8]) -> Hash {
    hash_leaf(value)
}

/// Builds a [`MerkleCommitment`] over an arbitrary collection of byte strings.
pub fn multicommit<I, B>(values: I) -> Result<MerkleCommitment, MerkleError>
where
    I: IntoIterator<Item = B>,
    B: AsRef<[u8]>,
{
    MerkleCommitment::from_leaf_hashes(values.into_iter().map(|v| hash_leaf(v.as_ref())))
}

impl MerkleCommitment {
    /// Builds a commitment from pre-computed leaf hashes.
    pub fn from_leaf_hashes<I>(iter: I) -> Result<Self, MerkleError>
    where
        I: IntoIterator<Item = Hash>,
    {
        let leaves: Vec<Hash> = iter.into_iter().collect();
        let root = build_root(&leaves)?;
        Ok(Self { root, leaves })
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Generates a single-leaf inclusion proof.
    pub fn proof(&self, leaf_index: usize) -> Result<MerkleProof, MerkleError> {
        if leaf_index >= self.leaves.len() {
            return Err(MerkleError::LeafIndexOutOfBounds);
        }
        let mut steps = Vec::new();
        let mut idx = leaf_index;
        let mut level = self.leaves.clone();

        while level.len() > 1 {
            let sibling_idx = idx ^ 1;
            if sibling_idx < level.len() {
                steps.push(ProofStep {
                    sibling: level[sibling_idx],
                    sibling_is_left: sibling_idx < idx,
                });
            }
            level = level
                .chunks(2)
                .map(|p| if p.len() == 2 { hash_node(&p[0], &p[1]) } else { p[0] })
                .collect();
            idx /= 2;
        }
        Ok(MerkleProof { leaf_index, steps })
    }

    /// Generates a compressed multiproof for a set of leaf indices.
    ///
    /// Indices are sorted and deduplicated automatically. Only nodes that
    /// cannot be recomputed from the requested leaves are included.
    pub fn multiproof<I>(&self, leaf_indices: I) -> Result<MerkleMultiProof, MerkleError>
    where
        I: IntoIterator<Item = usize>,
    {
        let mut indices: Vec<usize> = leaf_indices.into_iter().collect();
        if indices.is_empty() {
            return Err(MerkleError::EmptyTree);
        }
        if indices.iter().any(|&i| i >= self.leaves.len()) {
            return Err(MerkleError::LeafIndexOutOfBounds);
        }
        indices.sort_unstable();
        indices.dedup();

        let mut siblings = Vec::new();
        let mut active = indices.clone();
        let mut level = self.leaves.clone();
        let mut level_num = 0;

        while level.len() > 1 {
            // Collect siblings: nodes adjacent to active nodes not themselves active.
            for &idx in &active {
                let sib = idx ^ 1;
                if sib < level.len() && active.binary_search(&sib).is_err() {
                    siblings.push(MultiProofNode {
                        level: level_num,
                        node_index: sib,
                        hash: level[sib],
                    });
                }
            }

            // Advance active set to parent level (deduplicated).
            let mut next_active: Vec<usize> = active.iter().map(|i| i / 2).collect();
            next_active.dedup();

            level = level
                .chunks(2)
                .map(|p| if p.len() == 2 { hash_node(&p[0], &p[1]) } else { p[0] })
                .collect();
            active = next_active;
            level_num += 1;
        }

        Ok(MerkleMultiProof {
            leaf_count: self.leaves.len(),
            leaf_indices: indices,
            siblings,
        })
    }
}

// ── Verification ─────────────────────────────────────────────────────────────

/// Verifies a single-leaf inclusion proof.
pub fn verify_proof(value: &[u8], proof: &MerkleProof, expected_root: &Hash) -> bool {
    let mut current = hash_leaf(value);
    for step in &proof.steps {
        current = if step.sibling_is_left {
            hash_node(&step.sibling, &current)
        } else {
            hash_node(&current, &step.sibling)
        };
    }
    current == *expected_root
}

/// Verifies a compressed multiproof.
///
/// `values` must correspond 1-to-1 with `proof.leaf_indices` (sorted order).
pub fn verify_multiproof<B: AsRef<[u8]>>(
    values: &[B],
    proof: &MerkleMultiProof,
    expected_root: &Hash,
) -> bool {
    // Basic sanity checks.
    if values.len() != proof.leaf_indices.len() || values.is_empty() {
        return false;
    }
    if proof.leaf_count == 0 {
        return false;
    }
    if proof
        .leaf_indices
        .iter()
        .any(|&i| i >= proof.leaf_count)
    {
        return false;
    }
    if proof.leaf_indices.windows(2).any(|w| w[0] >= w[1]) {
        return false;
    }

    // Build initial active set: (node_index, hash) pairs at the leaf level.
    let mut active: Vec<(usize, Hash)> = proof
        .leaf_indices
        .iter()
        .copied()
        .zip(values.iter().map(|v| hash_leaf(v.as_ref())))
        .collect();

    let mut sibling_iter = proof.siblings.iter().peekable();
    let mut level_len = proof.leaf_count;
    let mut level = 0usize;

    while level_len > 1 {
        let mut next: Vec<(usize, Hash)> = Vec::with_capacity((active.len() + 1) / 2);
        let mut i = 0;

        while i < active.len() {
            let (idx, hash) = active[i];
            let sib_idx = idx ^ 1;

            let combined = if i + 1 < active.len() && active[i + 1].0 == sib_idx {
                // Sibling is another active node.
                let sib_hash = active[i + 1].1;
                i += 2;
                if idx % 2 == 0 {
                    hash_node(&hash, &sib_hash)
                } else {
                    hash_node(&sib_hash, &hash)
                }
            } else if sib_idx < level_len {
                // Sibling must come from the proof.
                let Some(&node) = sibling_iter.peek() else {
                    return false;
                };
                if node.level != level || node.node_index != sib_idx {
                    return false;
                }
                sibling_iter.next();
                i += 1;
                if idx % 2 == 0 {
                    hash_node(&hash, &node.hash)
                } else {
                    hash_node(&node.hash, &hash)
                }
            } else {
                // Odd trailing node — promote unchanged.
                i += 1;
                hash
            };

            next.push((idx / 2, combined));
        }

        active = next;
        level_len = (level_len + 1) / 2;
        level += 1;
    }

    // Valid iff we converged to a single root that matches and consumed all siblings.
    active.len() == 1
        && active[0].1 == *expected_root
        && sibling_iter.next().is_none()
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn words() -> Vec<&'static [u8]> {
        vec![b"zero", b"one", b"two", b"three", b"four", b"five", b"six", b"seven"]
    }

    #[test]
    fn single_leaf_root_equals_commit() {
        let c = multicommit([b"only".as_slice()]).unwrap();
        assert_eq!(c.root(), commit(b"only"));
        assert!(c.proof(0).unwrap().steps.is_empty());
    }

    #[test]
    fn empty_input_rejected() {
        assert_eq!(
            multicommit(std::iter::empty::<&[u8]>()),
            Err(MerkleError::EmptyTree)
        );
    }

    #[test]
    fn single_proofs_roundtrip() {
        let values = words();
        let c = multicommit(values.iter().copied()).unwrap();
        for (i, v) in values.iter().enumerate() {
            let proof = c.proof(i).unwrap();
            assert!(verify_proof(v, &proof, &c.root()));
        }
    }

    #[test]
    fn wrong_value_fails_verification() {
        let c = multicommit([b"alpha".as_slice(), b"beta"]).unwrap();
        let proof = c.proof(0).unwrap();
        assert!(!verify_proof(b"wrong", &proof, &c.root()));
    }

    #[test]
    fn out_of_bounds_proof_errors() {
        let c = multicommit([b"a".as_slice()]).unwrap();
        assert_eq!(c.proof(1), Err(MerkleError::LeafIndexOutOfBounds));
    }

    #[test]
    fn odd_leaf_count_proofs() {
        let c = multicommit([b"one".as_slice(), b"two", b"three"]).unwrap();
        for (i, v) in [b"one".as_slice(), b"two", b"three"].iter().enumerate() {
            assert!(verify_proof(v, &c.proof(i).unwrap(), &c.root()));
        }
    }

    #[test]
    fn multiproof_deduplicates_indices() {
        let values = words();
        let c = multicommit(values.iter().copied()).unwrap();
        let proof = c.multiproof([2, 2, 3]).unwrap();
        assert_eq!(proof.leaf_indices, vec![2, 3]);
        assert!(verify_multiproof(&[values[2], values[3]], &proof, &c.root()));
    }

    #[test]
    fn multiproof_shared_subtree_compresses() {
        let values = words();
        let c = multicommit(values.iter().copied()).unwrap();
        // Leaves 0+1 share a parent; together they need only the sibling of that parent.
        let proof_pair = c.multiproof([0, 1]).unwrap();
        let proof_single0 = c.multiproof([0]).unwrap();
        assert!(proof_pair.siblings.len() < proof_single0.siblings.len() * 2);
        assert!(verify_multiproof(&[values[0], values[1]], &proof_pair, &c.root()));
    }

    #[test]
    fn multiproof_full_set_has_no_siblings() {
        let values = words(); // 8 leaves — perfect binary tree
        let c = multicommit(values.iter().copied()).unwrap();
        let all_indices: Vec<usize> = (0..values.len()).collect();
        let proof = c.multiproof(all_indices.iter().copied()).unwrap();
        assert!(proof.siblings.is_empty());
        assert!(verify_multiproof(&values, &proof, &c.root()));
    }

    #[test]
    fn multiproof_wrong_value_fails() {
        let values = words();
        let c = multicommit(values.iter().copied()).unwrap();
        let proof = c.multiproof([0, 3]).unwrap();
        assert!(!verify_multiproof(&[b"wrong".as_slice(), values[3]], &proof, &c.root()));
    }

    #[test]
    fn multiproof_extra_sibling_rejected() {
        let c = multicommit([b"a".as_slice(), b"b", b"c"]).unwrap();
        let mut proof = c.multiproof([2]).unwrap();
        assert!(verify_multiproof(&[b"c".as_slice()], &proof, &c.root()));
        proof.siblings.push(MultiProofNode { level: 99, node_index: 0, hash: [0; 32] });
        assert!(!verify_multiproof(&[b"c".as_slice()], &proof, &c.root()));
    }

    #[test]
    fn multiproof_odd_leaf_count() {
        let values: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d", b"e"];
        let c = multicommit(values.iter().copied()).unwrap();
        for i in 0..values.len() {
            let proof = c.multiproof([i]).unwrap();
            assert!(verify_multiproof(&[values[i]], &proof, &c.root()));
        }
        let proof = c.multiproof([1, 3, 4]).unwrap();
        assert!(verify_multiproof(&[values[1], values[3], values[4]], &proof, &c.root()));
    }
}
