# sol6

A dependency-free Rust Merkle commitment library with compact batch proofs.

```rust
use sol6::{multicommit, MultiProof};

let leaves = [b"alpha".as_slice(), b"beta", b"gamma", b"delta"];
let commitment = multicommit(&leaves, &[2, 0])?;

// Indices are sorted in the proof; supply values in that order.
assert_eq!(commitment.proof.indices, [0, 2]);
assert!(commitment.proof.verify(&commitment.root, &[b"alpha", b"gamma"])?);

let encoded = commitment.proof.to_bytes();
let decoded = MultiProof::from_bytes(&encoded)?;
assert!(decoded.verify(&commitment.root, &[b"alpha", b"gamma"])?);
# Ok::<(), sol6::MerkleError>(())
```

`MerkleTree` keeps the hashed levels and is useful when making many proofs for
the same leaves. `multicommit` is the one-call convenience function. The proof
contains each necessary sibling hash once. Selected sibling pairs and
duplicate-last padding require no transmitted hash. Its byte format uses
varints and delta-encoded indices, followed by raw 32-byte sibling hashes.

Leaves, internal nodes, and the final root use separate SHA-256 domain tags.
The final root also binds the leaf count. Empty trees have a root but cannot
produce a proof for a selected leaf.

Run `cargo test --offline` from this directory.
