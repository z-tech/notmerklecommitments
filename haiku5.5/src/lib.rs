//! Merkle commitments with a batched `multicommit` and compressed multi-openings.
//!
//! # Design
//!
//! * **Domain separation.** Leaves, internal nodes, the empty-leaf marker and the
//!   final root are hashed under distinct one-byte tags, so no digest can be
//!   reinterpreted as another kind of node (second-preimage hardening).
//! * **Length binding.** The commitment is `H(TAG_ROOT || n || tree_root)`, so a
//!   commitment to `n` messages can never be confused with one to `m != n`.
//! * **No padding blow-up.** Odd nodes are paired with a precomputed "empty
//!   subtree" digest instead of padding the tree to a power of two. Padding
//!   siblings are never stored or transmitted: the verifier recomputes them.
//! * **`multicommit`** commits to a whole batch of messages in one pass: every
//!   message is hashed to a fixed 32-byte leaf (so arbitrarily large messages
//!   compress to constant-size leaves), leaves are hashed in parallel for large
//!   batches, and each tree level is built in parallel.
//! * **Compressed multi-openings.** Opening `k` leaves at once shares every
//!   sibling that two opened paths have in common, and omits all padding
//!   siblings. [`MultiProof::to_bytes`] additionally delta-encodes the indices
//!   as LEB128 varints. Opening `k` leaves costs at most `k·log n` digests and
//!   usually far fewer.
//!
//! The hash function is an in-crate SHA-256, so the crate has no dependencies.

mod sha256;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use sha256::Sha256;

/// A 32-byte SHA-256 digest.
pub type Digest = [u8; 32];

const TAG_LEAF: u8 = 0x00;
const TAG_NODE: u8 = 0x01;
const TAG_EMPTY: u8 = 0x02;
const TAG_ROOT: u8 = 0x03;

/// Below this many items, work is done on the calling thread.
const PARALLEL_THRESHOLD: usize = 1 << 12;

/// Errors returned by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// An operation needed at least one message / index.
    Empty,
    /// An opened index is not a valid leaf position.
    IndexOutOfRange { index: usize, len: usize },
    /// Malformed serialized proof.
    Decode(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Empty => write!(f, "no messages / indices supplied"),
            Error::IndexOutOfRange { index, len } => {
                write!(f, "index {index} out of range for {len} messages")
            }
            Error::Decode(why) => write!(f, "malformed proof encoding: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// The public commitment: a root digest plus the number of committed messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Commitment {
    pub root: Digest,
    pub len: u64,
}

/// The prover-side state of a multicommitment: the full tree.
#[derive(Debug, Clone)]
pub struct MultiCommitment {
    commitment: Commitment,
    /// `levels[0]` are the leaf digests; the last level holds a single node.
    levels: Vec<Vec<Digest>>,
}

/// A compressed opening of several leaves at once.
///
/// `indices` is strictly increasing. `siblings` are the non-redundant digests
/// needed to recompute the root, in the canonical order the verifier consumes
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiProof {
    pub indices: Vec<usize>,
    pub siblings: Vec<Digest>,
}

// ---------------------------------------------------------------------------
// Hashing helpers
// ---------------------------------------------------------------------------

fn hash_leaf(data: &[u8]) -> Digest {
    Sha256::digest(&[&[TAG_LEAF], data])
}

fn hash_node(left: &Digest, right: &Digest) -> Digest {
    Sha256::digest(&[&[TAG_NODE], left, right])
}

fn hash_empty() -> Digest {
    Sha256::digest(&[&[TAG_EMPTY]])
}

fn commit_root(n: usize, top: &Digest) -> Digest {
    Sha256::digest(&[&[TAG_ROOT], &(n as u64).to_le_bytes(), top])
}

/// `empty[k]` is the digest of a fully-padded subtree of height `k`.
fn empty_table(depth: usize) -> Vec<Digest> {
    let mut table = Vec::with_capacity(depth + 1);
    table.push(hash_empty());
    for k in 0..depth {
        let prev = table[k];
        table.push(hash_node(&prev, &prev));
    }
    table
}

/// Height of the tree over `n >= 1` leaves: `ceil(log2 n)`.
fn tree_depth(n: usize) -> usize {
    n.next_power_of_two().trailing_zeros() as usize
}

/// Maps `f` over `0..n`, splitting the work across scoped threads.
fn parallel_map<F>(n: usize, f: F) -> Vec<Digest>
where
    F: Fn(usize) -> Digest + Sync,
{
    if n < PARALLEL_THRESHOLD {
        return (0..n).map(f).collect();
    }
    let threads = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(1)
        .min(n);
    let chunk = n.div_ceil(threads);
    let mut out = vec![[0u8; 32]; n];
    std::thread::scope(|s| {
        for (t, slice) in out.chunks_mut(chunk).enumerate() {
            let f = &f;
            s.spawn(move || {
                for (j, slot) in slice.iter_mut().enumerate() {
                    *slot = f(t * chunk + j);
                }
            });
        }
    });
    out
}

/// Builds the next level: pairs `(2i, 2i+1)`, pairing a trailing odd node with `pad`.
fn hash_level(cur: &[Digest], pad: &Digest) -> Vec<Digest> {
    let out_len = cur.len().div_ceil(2);
    parallel_map(out_len, |i| {
        let left = &cur[2 * i];
        let right = cur.get(2 * i + 1).unwrap_or(pad);
        hash_node(left, right)
    })
}

// ---------------------------------------------------------------------------
// multicommit
// ---------------------------------------------------------------------------

/// Commits to a batch of messages with a single Merkle root.
///
/// Each message may be any byte-like value (`Vec<u8>`, `&[u8]`, `String`, ...).
/// Returns [`Error::Empty`] for an empty batch.
pub fn multicommit<T>(messages: &[T]) -> Result<MultiCommitment, Error>
where
    T: AsRef<[u8]> + Sync,
{
    let n = messages.len();
    if n == 0 {
        return Err(Error::Empty);
    }

    let leaves = parallel_map(n, |i| hash_leaf(messages[i].as_ref()));

    let depth = tree_depth(n);
    let empties = empty_table(depth);
    let mut levels = Vec::with_capacity(depth + 1);
    levels.push(leaves);
    for pad in empties.iter().take(depth) {
        let next = hash_level(levels.last().unwrap(), pad);
        levels.push(next);
    }

    let top = levels.last().unwrap()[0];
    let commitment = Commitment {
        root: commit_root(n, &top),
        len: n as u64,
    };
    Ok(MultiCommitment { commitment, levels })
}

impl MultiCommitment {
    /// The public commitment to share with verifiers.
    pub fn commitment(&self) -> Commitment {
        self.commitment
    }

    pub fn root(&self) -> Digest {
        self.commitment.root
    }

    /// Number of committed messages.
    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// Opens a set of leaves (duplicates are ignored) with one compressed proof.
    pub fn open(&self, indices: &[usize]) -> Result<MultiProof, Error> {
        let n = self.len();
        let known_at_leaves: BTreeSet<usize> = indices.iter().copied().collect();
        if known_at_leaves.is_empty() {
            return Err(Error::Empty);
        }
        if let Some(&bad) = known_at_leaves.range(n..).next() {
            return Err(Error::IndexOutOfRange { index: bad, len: n });
        }

        let mut known = known_at_leaves.clone();
        let mut siblings = Vec::new();
        for nodes in self.levels.iter().take(self.levels.len() - 1) {
            let mut next = BTreeSet::new();
            for &i in &known {
                let s = i ^ 1;
                // Emit only siblings that are real nodes, not already known,
                // and not padding (padding is recomputed by the verifier).
                if s < nodes.len() && !known.contains(&s) {
                    siblings.push(nodes[s]);
                }
                next.insert(i >> 1);
            }
            known = next;
        }

        Ok(MultiProof {
            indices: known_at_leaves.into_iter().collect(),
            siblings,
        })
    }

    /// Convenience wrapper for a single-leaf opening.
    pub fn open_one(&self, index: usize) -> Result<MultiProof, Error> {
        self.open(&[index])
    }
}

/// Verifies that `openings` (strictly increasing indices with their messages)
/// are consistent with `commitment` under `proof`.
///
/// `proof.indices` must equal the indices of `openings`, in the same order.
pub fn verify(commitment: &Commitment, openings: &[(usize, &[u8])], proof: &MultiProof) -> bool {
    let Ok(n) = usize::try_from(commitment.len) else {
        return false;
    };
    if n == 0 || openings.is_empty() || openings.len() != proof.indices.len() {
        return false;
    }
    if !proof.indices.windows(2).all(|w| w[0] < w[1]) {
        return false;
    }

    let mut cur: BTreeMap<usize, Digest> = BTreeMap::new();
    for ((index, data), &claimed) in openings.iter().zip(&proof.indices) {
        if *index != claimed || *index >= n {
            return false;
        }
        cur.insert(*index, hash_leaf(data));
    }

    let depth = tree_depth(n);
    let empties = empty_table(depth);
    let mut sibs = proof.siblings.iter();
    let mut len = n;

    for pad in empties.iter().take(depth) {
        let mut next: BTreeMap<usize, Digest> = BTreeMap::new();
        let keys: Vec<usize> = cur.keys().copied().collect();
        for i in keys {
            let parent = i >> 1;
            if next.contains_key(&parent) {
                continue; // sibling already combined this pair
            }
            let me = cur[&i];
            let s = i ^ 1;
            let other = if let Some(&h) = cur.get(&s) {
                h
            } else if s >= len {
                *pad
            } else {
                match sibs.next() {
                    Some(h) => *h,
                    None => return false,
                }
            };
            let parent_hash = if i & 1 == 0 {
                hash_node(&me, &other)
            } else {
                hash_node(&other, &me)
            };
            next.insert(parent, parent_hash);
        }
        cur = next;
        len = len.div_ceil(2);
    }

    if sibs.next().is_some() || cur.len() != 1 {
        return false;
    }
    let top = cur[&0];
    commit_root(n, &top) == commitment.root
}

// ---------------------------------------------------------------------------
// Proof serialization
// ---------------------------------------------------------------------------

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn get_varint(buf: &[u8], pos: &mut usize) -> Result<u64, Error> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(*pos).ok_or(Error::Decode("truncated varint"))?;
        *pos += 1;
        if shift >= 64 {
            return Err(Error::Decode("varint overflow"));
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

impl MultiProof {
    /// Compact encoding: varint count, varint index deltas, varint sibling
    /// count, then the raw 32-byte siblings.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.indices.len() * 2 + self.siblings.len() * 32);
        put_varint(&mut out, self.indices.len() as u64);
        let mut prev = 0u64;
        for (k, &index) in self.indices.iter().enumerate() {
            let v = index as u64;
            let delta = if k == 0 { v } else { v - prev };
            put_varint(&mut out, delta);
            prev = v;
        }
        put_varint(&mut out, self.siblings.len() as u64);
        for s in &self.siblings {
            out.extend_from_slice(s);
        }
        out
    }

    /// Parses the encoding produced by [`MultiProof::to_bytes`].
    pub fn from_bytes(buf: &[u8]) -> Result<Self, Error> {
        let mut pos = 0usize;

        let count = get_varint(buf, &mut pos)?;
        if count > buf.len() as u64 {
            return Err(Error::Decode("index count exceeds input"));
        }
        let mut indices = Vec::with_capacity(count as usize);
        let mut prev = 0u64;
        for k in 0..count {
            let delta = get_varint(buf, &mut pos)?;
            if k > 0 && delta == 0 {
                return Err(Error::Decode("indices not strictly increasing"));
            }
            let v = prev
                .checked_add(delta)
                .ok_or(Error::Decode("index overflow"))?;
            indices.push(usize::try_from(v).map_err(|_| Error::Decode("index overflow"))?);
            prev = v;
        }

        let sib_count = get_varint(buf, &mut pos)?;
        let remaining = buf.len() - pos;
        if sib_count.checked_mul(32) != Some(remaining as u64) {
            return Err(Error::Decode("sibling section has wrong length"));
        }
        let siblings = buf[pos..]
            .chunks_exact(32)
            .map(|c| <[u8; 32]>::try_from(c).unwrap())
            .collect();

        Ok(MultiProof { indices, siblings })
    }

    /// Size of the serialized proof in bytes.
    pub fn encoded_len(&self) -> usize {
        self.to_bytes().len()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn msgs(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("message-{i}").into_bytes()).collect()
    }

    fn pairs<'a>(m: &'a [Vec<u8>], idx: &[usize]) -> Vec<(usize, &'a [u8])> {
        idx.iter().map(|&i| (i, m[i].as_slice())).collect()
    }

    #[test]
    fn roundtrip_all_small_sizes() {
        for n in 1..=40 {
            let m = msgs(n);
            let mc = multicommit(&m).unwrap();
            assert_eq!(mc.len(), n);
            for i in 0..n {
                let p = mc.open_one(i).unwrap();
                assert!(verify(&mc.commitment(), &pairs(&m, &[i]), &p), "n={n} i={i}");
            }
        }
    }

    #[test]
    fn multi_open_random_subsets() {
        // Simple deterministic PRNG (xorshift) to pick subsets.
        let mut s: u64 = 0x9e3779b97f4a7c15;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for n in [1usize, 2, 3, 5, 8, 13, 31, 64, 100, 257, 1000] {
            let m = msgs(n);
            let mc = multicommit(&m).unwrap();
            for _ in 0..20 {
                let k = 1 + (next() as usize) % n.min(20);
                let mut idx: Vec<usize> = (0..k).map(|_| (next() as usize) % n).collect();
                idx.sort_unstable();
                idx.dedup();
                let proof = mc.open(&idx).unwrap();
                assert_eq!(proof.indices, idx);
                assert!(verify(&mc.commitment(), &pairs(&m, &idx), &proof), "n={n} idx={idx:?}");
            }
        }
    }

    #[test]
    fn multiproof_is_smaller_than_individual_proofs() {
        let n = 1 << 12;
        let m = msgs(n);
        let mc = multicommit(&m).unwrap();
        let idx: Vec<usize> = (0..64).map(|i| i * 3).collect();
        let joint = mc.open(&idx).unwrap();
        let separate: usize = idx.iter().map(|&i| mc.open_one(i).unwrap().siblings.len()).sum();
        assert!(joint.siblings.len() < separate);
        assert!(verify(&mc.commitment(), &pairs(&m, &idx), &joint));
    }

    #[test]
    fn serialization_roundtrip_and_compactness() {
        let m = msgs(300);
        let mc = multicommit(&m).unwrap();
        let idx = vec![0, 1, 2, 17, 129, 299];
        let proof = mc.open(&idx).unwrap();
        let bytes = proof.to_bytes();
        let decoded = MultiProof::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, proof);
        assert!(verify(&mc.commitment(), &pairs(&m, &idx), &decoded));
        // Indices cost about one byte each (deltas), siblings 32 bytes each.
        assert!(bytes.len() <= 1 + idx.len() + 3 + proof.siblings.len() * 32);
    }

    #[test]
    fn rejects_truncated_or_malformed_encodings() {
        let m = msgs(50);
        let mc = multicommit(&m).unwrap();
        let bytes = mc.open(&[3, 4, 40]).unwrap().to_bytes();
        assert!(MultiProof::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        assert!(MultiProof::from_bytes(&[]).is_err());
        assert!(MultiProof::from_bytes(&[0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn rejects_wrong_message() {
        let m = msgs(33);
        let mc = multicommit(&m).unwrap();
        let idx = [2, 9, 32];
        let proof = mc.open(&idx).unwrap();
        let mut bad = pairs(&m, &idx);
        bad[1].1 = b"forged";
        assert!(!verify(&mc.commitment(), &bad, &proof));
    }

    #[test]
    fn rejects_tampered_sibling_and_extra_or_missing_siblings() {
        let m = msgs(64);
        let mc = multicommit(&m).unwrap();
        let idx = [5, 6, 40];
        let proof = mc.open(&idx).unwrap();
        let c = mc.commitment();

        let mut t = proof.clone();
        t.siblings[0][0] ^= 1;
        assert!(!verify(&c, &pairs(&m, &idx), &t));

        let mut short = proof.clone();
        short.siblings.pop();
        assert!(!verify(&c, &pairs(&m, &idx), &short));

        let mut long = proof.clone();
        long.siblings.push([0u8; 32]);
        assert!(!verify(&c, &pairs(&m, &idx), &long));
    }

    #[test]
    fn binds_to_length() {
        // Same leaves, different declared length: must not verify.
        let m = msgs(8);
        let mc = multicommit(&m).unwrap();
        let proof = mc.open_one(3).unwrap();
        let mut c = mc.commitment();
        c.len = 7;
        assert!(!verify(&c, &pairs(&m, &[3]), &proof));
    }

    #[test]
    fn rejects_out_of_range_and_empty() {
        let m = msgs(4);
        let mc = multicommit(&m).unwrap();
        assert_eq!(
            mc.open(&[4]),
            Err(Error::IndexOutOfRange { index: 4, len: 4 })
        );
        assert_eq!(mc.open(&[]), Err(Error::Empty));
        let empty: Vec<Vec<u8>> = vec![];
        assert_eq!(multicommit(&empty).unwrap_err(), Error::Empty);
    }

    #[test]
    fn rejects_unsorted_or_mismatched_openings() {
        let m = msgs(16);
        let mc = multicommit(&m).unwrap();
        let proof = mc.open(&[1, 9]).unwrap();
        // Wrong order of the openings relative to the proof.
        assert!(!verify(&mc.commitment(), &pairs(&m, &[9, 1]), &proof));
    }

    #[test]
    fn different_batches_have_different_roots() {
        let a = multicommit(&msgs(10)).unwrap().root();
        let b = multicommit(&msgs(11)).unwrap().root();
        assert_ne!(a, b);
    }

    #[test]
    fn large_batch_parallel_path() {
        let n = PARALLEL_THRESHOLD * 3 + 17;
        let m = msgs(n);
        let mc = multicommit(&m).unwrap();
        // Sequential reference: rebuild with the same leaves hashed serially.
        let leaves: Vec<Digest> = m.iter().map(|x| hash_leaf(x)).collect();
        let depth = tree_depth(n);
        let empties = empty_table(depth);
        let mut cur = leaves;
        for pad in empties.iter().take(depth) {
            let mut next = Vec::new();
            for i in 0..cur.len().div_ceil(2) {
                let r = cur.get(2 * i + 1).unwrap_or(pad);
                next.push(hash_node(&cur[2 * i], r));
            }
            cur = next;
        }
        assert_eq!(mc.root(), commit_root(n, &cur[0]));

        let idx = vec![0, 4095, PARALLEL_THRESHOLD * 2, n - 1];
        let proof = mc.open(&idx).unwrap();
        assert!(verify(&mc.commitment(), &pairs(&m, &idx), &proof));
    }
}
