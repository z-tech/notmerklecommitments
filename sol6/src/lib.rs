//! Merkle commitments and compact proofs for several leaves at once.
//!
//! Leaves are hashed as `SHA256(0x00 || length_u64_be || data)`, internal nodes
//! as `SHA256(0x01 || left || right)`. The commitment root binds the tree size
//! as `SHA256(0x03 || leaf_count_u64_be || top_hash)`. The empty top hash is
//! `SHA256(0x02)`.
//! At each level, an unpaired final node is hashed with itself. A multiproof
//! stores each required sibling only once, in ascending index order per level.

use std::fmt;

mod sha256;
use sha256::Sha256;

pub type Hash = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MerkleError {
    EmptySelection,
    IndexOutOfBounds { index: usize, leaf_count: usize },
    DuplicateIndex(usize),
    InvalidProof,
}

impl fmt::Display for MerkleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySelection => write!(f, "at least one leaf must be selected"),
            Self::IndexOutOfBounds { index, leaf_count } => {
                write!(
                    f,
                    "leaf index {index} is out of bounds for {leaf_count} leaves"
                )
            }
            Self::DuplicateIndex(index) => write!(f, "duplicate leaf index {index}"),
            Self::InvalidProof => write!(f, "invalid or noncanonical multiproof"),
        }
    }
}

impl std::error::Error for MerkleError {}

fn hash_leaf(data: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0]);
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    hasher.finalize()
}

fn hash_pair(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([1]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize()
}

fn empty_root() -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([2]);
    hasher.finalize()
}

fn bind_root(leaf_count: usize, top_hash: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([3]);
    hasher.update((leaf_count as u64).to_be_bytes());
    hasher.update(top_hash);
    hasher.finalize()
}

/// A tree retains its levels so it can generate several proofs cheaply.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    pub fn new<T: AsRef<[u8]>>(leaves: &[T]) -> Self {
        if leaves.is_empty() {
            return Self { levels: Vec::new() };
        }

        let mut levels = vec![leaves
            .iter()
            .map(|leaf| hash_leaf(leaf.as_ref()))
            .collect::<Vec<_>>()];
        while levels.last().unwrap().len() > 1 {
            let current = levels.last().unwrap();
            let next = current
                .chunks(2)
                .map(|pair| hash_pair(&pair[0], pair.get(1).unwrap_or(&pair[0])))
                .collect();
            levels.push(next);
        }
        Self { levels }
    }

    pub fn leaf_count(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    pub fn root(&self) -> Hash {
        let top_hash = self.levels.last().map_or_else(empty_root, |level| level[0]);
        bind_root(self.leaf_count(), &top_hash)
    }

    /// Selects arbitrary leaf indices and returns a minimal hash multiproof.
    /// Indices may be unsorted, but must be distinct and in bounds.
    pub fn multicommit(&self, indices: &[usize]) -> Result<MultiProof, MerkleError> {
        let sorted = canonical_indices(indices, self.leaf_count())?;
        let mut active = sorted.clone();
        let mut siblings = Vec::new();

        for level in self.levels.iter().take(self.levels.len().saturating_sub(1)) {
            let mut next = Vec::with_capacity(active.len().div_ceil(2));
            let mut pos = 0;
            while pos < active.len() {
                let index = active[pos];
                let sibling = index ^ 1;
                let selected_pair =
                    index % 2 == 0 && pos + 1 < active.len() && active[pos + 1] == sibling;
                if sibling < level.len() && !selected_pair {
                    siblings.push(level[sibling]);
                }
                next.push(index / 2);
                pos += if selected_pair { 2 } else { 1 };
            }
            active = next;
        }

        Ok(MultiProof {
            leaf_count: self.leaf_count(),
            indices: sorted,
            siblings,
        })
    }
}

/// The commitment root and a compact proof for the selected leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiCommitment {
    pub root: Hash,
    pub proof: MultiProof,
}

/// Builds a commitment and a batch proof in one call.
pub fn multicommit<T: AsRef<[u8]>>(
    leaves: &[T],
    indices: &[usize],
) -> Result<MultiCommitment, MerkleError> {
    let tree = MerkleTree::new(leaves);
    Ok(MultiCommitment {
        root: tree.root(),
        proof: tree.multicommit(indices)?,
    })
}

/// A canonical multiproof. Supplied leaf values correspond to `indices` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiProof {
    pub leaf_count: usize,
    pub indices: Vec<usize>,
    pub siblings: Vec<Hash>,
}

impl MultiProof {
    /// Returns `Ok(false)` for a valid proof with an incorrect root or leaf.
    /// Malformed proofs return `Err`.
    pub fn verify<T: AsRef<[u8]>>(
        &self,
        root: &Hash,
        selected_leaves: &[T],
    ) -> Result<bool, MerkleError> {
        if self.indices.len() != selected_leaves.len()
            || self.indices.is_empty()
            || self.leaf_count == 0
            || self.indices.iter().any(|&i| i >= self.leaf_count)
            || self.indices.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(MerkleError::InvalidProof);
        }

        let mut active: Vec<(usize, Hash)> = self
            .indices
            .iter()
            .copied()
            .zip(selected_leaves.iter().map(|leaf| hash_leaf(leaf.as_ref())))
            .collect();
        let mut width = self.leaf_count;
        let mut proof_pos = 0;

        while width > 1 {
            let mut next = Vec::with_capacity(active.len().div_ceil(2));
            let mut pos = 0;
            while pos < active.len() {
                let (index, hash) = active[pos];
                let sibling_index = index ^ 1;
                let (sibling_hash, consumed_pair) = if index % 2 == 0
                    && pos + 1 < active.len()
                    && active[pos + 1].0 == sibling_index
                {
                    (active[pos + 1].1, true)
                } else if sibling_index >= width {
                    (hash, false)
                } else {
                    let sibling = *self
                        .siblings
                        .get(proof_pos)
                        .ok_or(MerkleError::InvalidProof)?;
                    proof_pos += 1;
                    (sibling, false)
                };
                let parent_hash = if index % 2 == 0 {
                    hash_pair(&hash, &sibling_hash)
                } else {
                    hash_pair(&sibling_hash, &hash)
                };
                next.push((index / 2, parent_hash));
                pos += if consumed_pair { 2 } else { 1 };
            }
            active = next;
            width = width / 2 + width % 2;
        }

        if proof_pos != self.siblings.len() || active.len() != 1 {
            return Err(MerkleError::InvalidProof);
        }
        Ok(&bind_root(self.leaf_count, &active[0].1) == root)
    }

    /// Compact wire format: version, varint counts and delta indices, then raw hashes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![1];
        put_varint(&mut out, self.leaf_count);
        put_varint(&mut out, self.indices.len());
        let mut previous = 0;
        for (position, &index) in self.indices.iter().enumerate() {
            put_varint(
                &mut out,
                if position == 0 {
                    index
                } else {
                    index.saturating_sub(previous)
                },
            );
            previous = index;
        }
        put_varint(&mut out, self.siblings.len());
        for hash in &self.siblings {
            out.extend_from_slice(hash);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MerkleError> {
        let Some((&1, rest)) = bytes.split_first() else {
            return Err(MerkleError::InvalidProof);
        };
        let mut cursor = rest;
        let leaf_count = get_varint(&mut cursor)?;
        let count = get_varint(&mut cursor)?;
        if count == 0 || count > leaf_count || count > cursor.len() {
            return Err(MerkleError::InvalidProof);
        }
        let mut indices = Vec::with_capacity(count);
        let mut previous = 0usize;
        for position in 0..count {
            let delta = get_varint(&mut cursor)?;
            let index = if position == 0 {
                delta
            } else {
                if delta == 0 {
                    return Err(MerkleError::InvalidProof);
                }
                previous
                    .checked_add(delta)
                    .ok_or(MerkleError::InvalidProof)?
            };
            if index >= leaf_count {
                return Err(MerkleError::InvalidProof);
            }
            indices.push(index);
            previous = index;
        }
        let sibling_count = get_varint(&mut cursor)?;
        if sibling_count > cursor.len() / 32 || sibling_count * 32 != cursor.len() {
            return Err(MerkleError::InvalidProof);
        }
        let siblings = cursor.as_chunks::<32>().0.to_vec();
        Ok(Self {
            leaf_count,
            indices,
            siblings,
        })
    }
}

fn canonical_indices(indices: &[usize], leaf_count: usize) -> Result<Vec<usize>, MerkleError> {
    if indices.is_empty() {
        return Err(MerkleError::EmptySelection);
    }
    let mut sorted = indices.to_vec();
    sorted.sort_unstable();
    for (position, &index) in sorted.iter().enumerate() {
        if index >= leaf_count {
            return Err(MerkleError::IndexOutOfBounds { index, leaf_count });
        }
        if position > 0 && sorted[position - 1] == index {
            return Err(MerkleError::DuplicateIndex(index));
        }
    }
    Ok(sorted)
}

fn put_varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 128 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn get_varint(input: &mut &[u8]) -> Result<usize, MerkleError> {
    let original_len = input.len();
    let mut value = 0usize;
    for shift in (0..usize::BITS).step_by(7) {
        let (&byte, rest) = input.split_first().ok_or(MerkleError::InvalidProof)?;
        *input = rest;
        let digit = (byte & 0x7f) as usize;
        value |= digit
            .checked_shl(shift)
            .filter(|_| digit <= (usize::MAX >> shift))
            .ok_or(MerkleError::InvalidProof)?;
        if byte & 0x80 == 0 {
            if original_len - input.len() > 1 && byte == 0 {
                return Err(MerkleError::InvalidProof);
            }
            return Ok(value);
        }
    }
    Err(MerkleError::InvalidProof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_many_shapes_and_selections() {
        for count in 1..18 {
            let leaves: Vec<Vec<u8>> = (0..count)
                .map(|i| format!("leaf {i}").into_bytes())
                .collect();
            let tree = MerkleTree::new(&leaves);
            for mask in 1..(1usize << count.min(9)) {
                let indices: Vec<usize> =
                    (0..count.min(9)).filter(|i| mask & (1 << i) != 0).collect();
                let proof = tree.multicommit(&indices).unwrap();
                let values: Vec<&[u8]> = proof
                    .indices
                    .iter()
                    .map(|&i| leaves[i].as_slice())
                    .collect();
                assert!(proof.verify(&tree.root(), &values).unwrap());
                let decoded = MultiProof::from_bytes(&proof.to_bytes()).unwrap();
                assert_eq!(proof, decoded);
            }
        }
    }

    #[test]
    fn shared_paths_and_tampering() {
        let leaves = [b"a".as_slice(), b"b", b"c", b"d"];
        let result = multicommit(&leaves, &[1, 0]).unwrap();
        assert_eq!(result.proof.indices, [0, 1]);
        assert_eq!(result.proof.siblings.len(), 1);
        assert!(result.proof.verify(&result.root, &[b"a", b"b"]).unwrap());
        assert!(!result.proof.verify(&result.root, &[b"a", b"x"]).unwrap());
        let mut malformed = result.proof.clone();
        malformed.siblings.push([0; 32]);
        assert_eq!(
            malformed.verify(&result.root, &[b"a", b"b"]),
            Err(MerkleError::InvalidProof)
        );
    }

    #[test]
    fn invalid_inputs() {
        let tree = MerkleTree::new(&[b"a", b"b"]);
        assert_eq!(tree.multicommit(&[]), Err(MerkleError::EmptySelection));
        assert_eq!(
            tree.multicommit(&[0, 0]),
            Err(MerkleError::DuplicateIndex(0))
        );
        assert!(matches!(
            tree.multicommit(&[2]),
            Err(MerkleError::IndexOutOfBounds { .. })
        ));
        assert_eq!(
            MerkleTree::new::<&[u8]>(&[]).root(),
            bind_root(0, &empty_root())
        );
        assert!(MultiProof::from_bytes(&[1, 0, 1, 0, 0]).is_err());
    }

    #[test]
    fn root_binds_leaf_count() {
        let three = MerkleTree::new(&[b"a", b"b", b"c"]);
        let four = MerkleTree::new(&[b"a", b"b", b"c", b"c"]);
        assert_ne!(three.root(), four.root());
    }
}
