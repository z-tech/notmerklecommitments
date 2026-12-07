# luna5.6

A small Rust Merkle commitment library using SHA-256.

```rust
use luna5_6::{multicommit, verify_proof};

let commitment = multicommit([b"first", b"second"]).unwrap();
let proof = commitment.proof(1).unwrap();

assert!(verify_proof(b"second", &proof, &commitment.root()));
```

For several values, use the compressed multiproof. Shared branches are
included only once, and repeated indices are removed:

```rust
use luna5_6::{multicommit, verify_multiproof};

let values = [b"a".as_slice(), b"b", b"c", b"d"];
let commitment = multicommit(values).unwrap();
let proof = commitment.multiproof([0, 1, 3]).unwrap();

assert!(verify_multiproof(
    &[values[0], values[1], values[3]],
    &proof,
    &commitment.root(),
));
```

`multicommit` rejects an empty collection. Odd tree levels promote their final
node unchanged. Multiproofs contain only the sibling hashes on the frontier of
the selected leaves. Leaves and internal nodes use separate hash-domain
prefixes.
