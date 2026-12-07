//! Quick timing / size report: `cargo run --release --example bench`
use merkle_multicommit::{multicommit, verify};
use std::time::Instant;

fn main() {
    for &n in &[1usize << 10, 1 << 16, 1 << 20] {
        let msgs: Vec<[u8; 100]> = (0..n).map(|i| {
            let mut m = [0u8; 100];
            m[..8].copy_from_slice(&(i as u64).to_le_bytes());
            m
        }).collect();

        let t = Instant::now();
        let mc = multicommit(&msgs).unwrap();
        let commit_ms = t.elapsed().as_secs_f64() * 1e3;

        let idx: Vec<usize> = (0..n).step_by(n / 64).collect();
        let t = Instant::now();
        let proof = mc.open(&idx).unwrap();
        let open_us = t.elapsed().as_secs_f64() * 1e6;

        let openings: Vec<(usize, &[u8])> = idx.iter().map(|&i| (i, &msgs[i][..])).collect();
        let t = Instant::now();
        let ok = verify(&mc.commitment(), &openings, &proof);
        let verify_us = t.elapsed().as_secs_f64() * 1e6;

        let bytes = proof.to_bytes();
        let naive = idx.len() * (n.next_power_of_two().trailing_zeros() as usize) * 32;
        println!(
            "n={n:>8}  commit={commit_ms:8.1} ms  open(64)={open_us:8.1} us  verify={verify_us:8.1} us  ok={ok}  proof={} B (naive {} B)",
            bytes.len(), naive
        );
    }
}
