//! Merkle commitments and compact proofs for several leaves at once.
//!
//! Leaves are hashed as `SHA256(0x00 || length_u64_be || data)`, internal nodes
//! as `SHA256(0x01 || left || right)`. The commitment root binds the tree size
//! as `SHA256(0x03 || leaf_count_u64_be || top_hash)`. The empty top hash is
//! `SHA256(0x02)`.
//!
//! At each level, an unpaired final node is hashed with itself. A multiproof
//! stores each required sibling only once, in ascending index order per level,
//! so proving `k` leaves costs `O(k log n)` hashes but never repeats a shared
//! sibling — the compression that makes multi-leaf proofs cheap.

mod sha256;

pub use sha256::{sha256, Sha256};

use std::collections::BTreeMap;

/// A 32-byte hash digest.
pub type Hash = [u8; 32];

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;
const EMPTY_PREFIX: u8 = 0x02;
const ROOT_PREFIX: u8 = 0x03;

/// Hashes a leaf: `SHA256(0x00 || len_u64_be || data)`.
#[inline]
pub fn hash_leaf(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(&[LEAF_PREFIX]);
    h.update(&(data.len() as u64).to_be_bytes());
    h.update(data);
    h.finalize()
}

/// Hashes an internal node: `SHA256(0x01 || left || right)`.
#[inline]
pub fn hash_node(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update(&[NODE_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize()
}

/// The top hash of an empty tree: `SHA256(0x02)`.
#[inline]
pub fn empty_top_hash() -> Hash {
    sha256(&[EMPTY_PREFIX])
}

/// Binds the tree size to the top hash: `SHA256(0x03 || count_u64_be || top)`.
#[inline]
pub fn hash_root(leaf_count: u64, top: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update(&[ROOT_PREFIX]);
    h.update(&leaf_count.to_be_bytes());
    h.update(top);
    h.finalize()
}

#[inline]
fn ceil_div(a: usize, b: usize) -> usize {
    (a + b - 1) / b
}

/// A commitment to a set of leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    /// The bound root hash.
    pub root: Hash,
    /// Number of leaves committed to.
    pub leaf_count: u64,
}

/// A compact proof that a set of leaves belongs to a commitment.
///
/// `siblings[level]` holds the sibling hashes required at that level, each
/// stored exactly once and in ascending index order. Levels run from the leaf
/// level (0) up to just below the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiProof {
    /// The proven leaf indices, ascending and deduplicated.
    pub indices: Vec<usize>,
    /// Required siblings per level, ascending by index, deduplicated.
    pub siblings: Vec<Vec<Hash>>,
}

impl MultiProof {
    /// Total number of sibling hashes in the proof.
    pub fn len(&self) -> usize {
        self.siblings.iter().map(|s| s.len()).sum()
    }

    /// Whether the proof carries no sibling hashes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Serializes the proof to a compact byte string.
    ///
    /// Layout: `u32 index_count || indices (u64 each) || u32 level_count ||
    /// per level: u32 sibling_count || siblings (32 bytes each)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.indices.len() * 8 + self.len() * 32);
        out.extend_from_slice(&(self.indices.len() as u32).to_be_bytes());
        for &i in &self.indices {
            out.extend_from_slice(&(i as u64).to_be_bytes());
        }
        out.extend_from_slice(&(self.siblings.len() as u32).to_be_bytes());
        for level in &self.siblings {
            out.extend_from_slice(&(level.len() as u32).to_be_bytes());
            for s in level {
                out.extend_from_slice(s);
            }
        }
        out
    }

    /// Parses a proof produced by [`MultiProof::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let read_u32 = |b: &[u8], p: &mut usize| -> Option<u32> {
            let v = u32::from_be_bytes(b.get(*p..*p + 4)?.try_into().ok()?);
            *p += 4;
            Some(v)
        };

        let index_count = read_u32(bytes, &mut pos)? as usize;
        let mut indices = Vec::with_capacity(index_count);
        for _ in 0..index_count {
            let v = u64::from_be_bytes(bytes.get(pos..pos + 8)?.try_into().ok()?);
            pos += 8;
            indices.push(v as usize);
        }

        let level_count = read_u32(bytes, &mut pos)? as usize;
        let mut siblings = Vec::with_capacity(level_count);
        for _ in 0..level_count {
            let n = read_u32(bytes, &mut pos)? as usize;
            let mut level = Vec::with_capacity(n);
            for _ in 0..n {
                let h: Hash = bytes.get(pos..pos + 32)?.try_into().ok()?;
                pos += 32;
                level.push(h);
            }
            siblings.push(level);
        }

        Some(MultiProof { indices, siblings })
    }
}

/// A built Merkle tree, retained so proofs can be produced cheaply.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    /// `levels[0]` are the leaf hashes; the last level holds the top hash.
    levels: Vec<Vec<Hash>>,
    leaf_count: u64,
}

impl MerkleTree {
    /// Builds a tree from raw leaves.
    pub fn new(leaves: &[Vec<u8>]) -> Self {
        let mut levels: Vec<Vec<Hash>> = Vec::new();
        let mut cur: Vec<Hash> = leaves.iter().map(|l| hash_leaf(l)).collect();
        levels.push(cur.clone());

        while cur.len() > 1 {
            let mut next = Vec::with_capacity(ceil_div(cur.len(), 2));
            let mut i = 0;
            while i < cur.len() {
                let left = cur[i];
                let right = if i + 1 < cur.len() { cur[i + 1] } else { cur[i] };
                next.push(hash_node(&left, &right));
                i += 2;
            }
            levels.push(next.clone());
            cur = next;
        }

        MerkleTree {
            levels,
            leaf_count: leaves.len() as u64,
        }
    }

    /// Number of leaves in the tree.
    #[inline]
    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// The top hash (before size binding).
    pub fn top_hash(&self) -> Hash {
        match self.levels.last() {
            Some(top) if top.len() == 1 => top[0],
            _ => empty_top_hash(),
        }
    }

    /// The commitment root.
    pub fn root(&self) -> Hash {
        hash_root(self.leaf_count, &self.top_hash())
    }

    /// The commitment for this tree.
    pub fn commitment(&self) -> Commitment {
        Commitment {
            root: self.root(),
            leaf_count: self.leaf_count,
        }
    }

    /// Produces a compact multiproof for the given leaf indices.
    ///
    /// Indices are deduplicated and sorted. Out-of-range indices are ignored.
    pub fn multicommit(&self, indices: &[usize]) -> MultiProof {
        let mut known: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&i| (i as u64) < self.leaf_count)
            .collect();
        known.sort_unstable();
        known.dedup();

        let mut siblings: Vec<Vec<Hash>> = Vec::new();
        let mut known_set: Vec<usize> = known.clone();

        // Walk every level except the top one.
        for level in 0..self.levels.len().saturating_sub(1) {
            let cur = &self.levels[level];
            let mut needed: Vec<Hash> = Vec::new();
            let mut next_known: Vec<usize> = Vec::with_capacity(known_set.len());

            for &idx in &known_set {
                let sib = idx ^ 1;
                // A sibling is required only when it exists and is not itself
                // already known (otherwise it would be redundant).
                if sib < cur.len() && !known_set.contains(&sib) {
                    needed.push(cur[sib]);
                }
                next_known.push(idx / 2);
            }

            next_known.sort_unstable();
            next_known.dedup();
            siblings.push(needed);
            known_set = next_known;
        }

        MultiProof {
            indices: known,
            siblings,
        }
    }
}

/// Commits to a set of leaves, returning the commitment and a compact
/// multiproof for `indices`.
pub fn multicommit(leaves: &[Vec<u8>], indices: &[usize]) -> (Commitment, MultiProof) {
    let tree = MerkleTree::new(leaves);
    (tree.commitment(), tree.multicommit(indices))
}

/// Verifies a multiproof against a commitment.
///
/// `leaves` must supply the raw data for every index in `proof.indices`, in the
/// same order as `proof.indices`.
pub fn verify(commitment: &Commitment, proof: &MultiProof, leaves: &[Vec<u8>]) -> bool {
    if proof.indices.len() != leaves.len() {
        return false;
    }
    if proof.indices.iter().any(|&i| (i as u64) >= commitment.leaf_count) {
        return false;
    }

    // An empty commitment has no leaves and no siblings.
    if commitment.leaf_count == 0 {
        return proof.indices.is_empty()
            && proof.siblings.iter().all(|s| s.is_empty())
            && commitment.root == hash_root(0, &empty_top_hash());
    }

    // Seed the known set at the leaf level.
    let mut known: BTreeMap<usize, Hash> = BTreeMap::new();
    for (&idx, leaf) in proof.indices.iter().zip(leaves) {
        known.insert(idx, hash_leaf(leaf));
    }

    let leaf_count = commitment.leaf_count as usize;

    for (level, sibs) in proof.siblings.iter().enumerate() {
        let cur_len = ceil_div(leaf_count, 1usize << level);
        let mut si = 0usize;
        let mut next: BTreeMap<usize, Hash> = BTreeMap::new();

        for (&idx, &h) in &known {
            let sib = idx ^ 1;
            if sib >= cur_len {
                // Unpaired final node: hash it with itself.
                next.insert(idx / 2, hash_node(&h, &h));
            } else if known.contains_key(&sib) {
                // The sibling is proven too, so pair the two known hashes.
                // Only the even side builds the parent, avoiding a double insert.
                if idx % 2 == 0 {
                    let sh = known[&sib];
                    next.insert(idx / 2, hash_node(&h, &sh));
                }
            } else {
                // The sibling must come from the proof, once.
                let sh = match sibs.get(si) {
                    Some(s) => *s,
                    None => return false,
                };
                si += 1;
                let (left, right) = if idx % 2 == 0 { (h, sh) } else { (sh, h) };
                next.insert(idx / 2, hash_node(&left, &right));
            }
        }

        // Every supplied sibling must have been consumed.
        if si != sibs.len() {
            return false;
        }
        known = next;
    }

    // The final known set must collapse to the single top node.
    if known.len() != 1 {
        return false;
    }
    let top = *known.values().next().unwrap();
    hash_root(commitment.leaf_count, &top) == commitment.root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
    }

    #[test]
    fn empty_tree() {
        let tree = MerkleTree::new(&[]);
        assert_eq!(tree.leaf_count(), 0);
        assert_eq!(tree.top_hash(), empty_top_hash());
        let c = tree.commitment();
        assert_eq!(c.root, hash_root(0, &empty_top_hash()));
        let proof = tree.multicommit(&[]);
        assert!(proof.is_empty());
        assert!(verify(&c, &proof, &[]));
    }

    #[test]
    fn single_leaf() {
        let l = leaves(1);
        let (c, proof) = multicommit(&l, &[0]);
        assert!(verify(&c, &proof, &l));
        assert!(proof.is_empty());
    }

    #[test]
    fn roundtrip_various_sizes() {
        for n in 1..=33usize {
            let l = leaves(n);
            let tree = MerkleTree::new(&l);
            let c = tree.commitment();
            for k in 0..n {
                let proof = tree.multicommit(&[k]);
                assert!(verify(&c, &proof, &[l[k].clone()]), "n={n} k={k}");
            }
        }
    }

    #[test]
    fn multicommit_roundtrip() {
        let l = leaves(20);
        let tree = MerkleTree::new(&l);
        let c = tree.commitment();
        let idx = [0usize, 3, 4, 7, 15, 19];
        let proof = tree.multicommit(&idx);
        let data: Vec<Vec<u8>> = idx.iter().map(|&i| l[i].clone()).collect();
        assert!(verify(&c, &proof, &data));
    }

    #[test]
    fn compression_shares_siblings() {
        // Proving adjacent leaves must not duplicate their shared parent's
        // sibling, so the proof is smaller than two independent proofs.
        let l = leaves(8);
        let tree = MerkleTree::new(&l);
        let pair = tree.multicommit(&[0, 1]);
        let single = tree.multicommit(&[0]);
        assert!(pair.len() < 2 * single.len());
        assert!(pair.len() < single.len());
    }

    #[test]
    fn rejects_tampered_leaf() {
        let l = leaves(8);
        let (c, proof) = multicommit(&l, &[2, 5]);
        let mut bad = vec![l[2].clone(), l[5].clone()];
        bad[0] = b"tampered".to_vec();
        assert!(!verify(&c, &proof, &bad));
    }

    #[test]
    fn rejects_wrong_index() {
        let l = leaves(8);
        let (c, proof) = multicommit(&l, &[2]);
        assert!(!verify(&c, &proof, &[l[3].clone()]));
    }

    #[test]
    fn proof_serialization_roundtrip() {
        let l = leaves(16);
        let tree = MerkleTree::new(&l);
        let proof = tree.multicommit(&[1, 2, 9, 14]);
        let bytes = proof.to_bytes();
        let parsed = MultiProof::from_bytes(&bytes).unwrap();
        assert_eq!(proof, parsed);
        let c = tree.commitment();
        let data: Vec<Vec<u8>> = proof.indices.iter().map(|&i| l[i].clone()).collect();
        assert!(verify(&c, &parsed, &data));
    }

    #[test]
    fn duplicate_and_out_of_range_indices() {
        let l = leaves(5);
        let tree = MerkleTree::new(&l);
        let proof = tree.multicommit(&[2, 2, 99, 0]);
        assert_eq!(proof.indices, vec![0, 2]);
        let c = tree.commitment();
        assert!(verify(&c, &proof, &[l[0].clone(), l[2].clone()]));
    }
}
