//! Small benchmark / smoke example for the multicommit library.
//!
//! Run with: `cargo run --release --example bench`

use deepseekflash4_1::{multicommit, verify, MerkleTree};
use std::time::Instant;

fn main() {
    let n = 1 << 16;
    let leaves: Vec<Vec<u8>> = (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect();

    let t = Instant::now();
    let tree = MerkleTree::new(&leaves);
    let build = t.elapsed();
    let commitment = tree.commitment();
    println!("built {n} leaves in {build:?}");
    println!("root = {}", hex(&commitment.root));

    // Prove a scattered set of leaves.
    let indices: Vec<usize> = (0..n).step_by(997).collect();
    let t = Instant::now();
    let proof = tree.multicommit(&indices);
    let prove = t.elapsed();
    println!(
        "proved {} leaves with {} sibling hashes in {prove:?}",
        indices.len(),
        proof.len()
    );

    let data: Vec<Vec<u8>> = indices.iter().map(|&i| leaves[i].clone()).collect();
    let t = Instant::now();
    let ok = verify(&commitment, &proof, &data);
    let verify_time = t.elapsed();
    println!("verified = {ok} in {verify_time:?}");

    // Compare against independent single-leaf proofs to show compression.
    let singles: usize = indices.iter().map(|&i| tree.multicommit(&[i]).len()).sum();
    println!(
        "compression: {} vs {} hashes ({:.1}% of naive)",
        proof.len(),
        singles,
        100.0 * proof.len() as f64 / singles as f64
    );

    // Also exercise the free function.
    let (c2, p2) = multicommit(&leaves, &[0, 1, 2]);
    assert_eq!(c2, commitment);
    assert!(verify(&c2, &p2, &leaves[0..3].to_vec()));
    println!("free-function multicommit OK");
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
