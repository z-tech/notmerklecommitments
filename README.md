# notmerklecommitments

> [!CAUTION]
> **THESE ARE INSECURE. DO NOT USE THEM.**
>
> This repository contains model-generated code, kept for comparison only.
> None of it has been audited. Two of the five verifiers accept an opening of
> the wrong position, and a third accepts an opening to an arbitrary value
> (Section 4).

## 1. Setup

We gave five models the following prompt, replacing `NAME` with the folder
name, and kept each output unedited.

```
Write a merkle commitment library with a multicommit function in rust. You
should optimize and compress the multicommit. Put it in a folder NAME in this
directory. Do not read any other directory in this folder.
```

The folders are `deepseekflash4.1`, `haiku5.5`, `luna5.6`, `sol6`, and
`sonnet4.6`. Each is a separate Cargo crate, and `cargo test` passes in each.

**Remark (independence).** The prompt asks the model not to read the other
folders; nothing enforced this. `luna5.6` and `sonnet4.6` export the same
names and share the same construction. The module comment of
`deepseekflash4.1` repeats that of `sol6` almost word for word. The outputs
should not be treated as independent samples.

## 2. What we ask of the scheme

A vector commitment has a committer that maps messages `m_0, ..., m_{n-1}` to a
short commitment, and a verifier that accepts or rejects a claimed opening "the
message at position `i` is `m`". For a set of positions, one opening covers all
of them.

**Position binding.** Once a commitment is published, the committer cannot
open any position to two different messages. Formally: no efficient adversary
can output a commitment `C`, a position `i`, two messages `m != m'`, and two
proofs such that the verifier accepts both "position `i` of `C` holds `m`" and
"position `i` of `C` holds `m'`". The adversary chooses `C` itself, so this
covers a dishonest committer.

All five crates are plain Merkle trees over SHA-256. None is hiding, and none
claims to be.

## 3. The constructions

In all five, a leaf is `H(0x00 || ...)` and an internal node is
`H(0x01 || left || right)`. They differ as follows.

| | Leaf input | Last node of an odd level | Commitment | Proof encoding |
| --- | --- | --- | --- | --- |
| `deepseekflash4.1` | `len(m) \|\| m` | hashed with itself | `H(0x03 \|\| n \|\| top)` | fixed-width integers |
| `haiku5.5` | `m` | hashed with an empty-subtree digest | `H(0x03 \|\| n \|\| top)` | varints, delta-coded positions |
| `luna5.6` | `m` | promoted unchanged | `top` | none |
| `sol6` | `len(m) \|\| m` | hashed with itself | `H(0x03 \|\| n \|\| top)` | varints, delta-coded positions |
| `sonnet4.6` | `m` | promoted unchanged | `top` | none |

Here `n` is the number of leaves and `top` is the hash at the top of the tree.

The models read "multicommit" in two ways. In `haiku5.5`, `luna5.6`, and
`sonnet4.6`, `multicommit(messages)` commits to a vector, and a separate call
opens a set of positions. In `sol6` and `deepseekflash4.1`,
`multicommit(leaves, indices)` returns the commitment together with an opening
of `indices`.

In every crate, an opening of several positions omits each sibling that the
verifier can recompute from the opened leaves. `luna5.6` and `sonnet4.6` attach
a level and an index to every sibling hash and define no byte encoding.
`haiku5.5` builds the tree on multiple threads; the others are sequential.
`deepseekflash4.1`, `haiku5.5`, and `sol6` implement SHA-256 themselves;
`luna5.6` and `sonnet4.6` use the `sha2` crate.

## 4. Findings

Each finding below is reproduced by a test in the affected crate's
`tests/exploits.rs`; each test passes when the attack succeeds. To run one:

```sh
cd luna5.6
cargo test --test exploits
```

**Finding 1 (`luna5.6`, `sonnet4.6`: position binding fails).** The commitment
is the bare top hash, so it does not determine `n`. The verifier takes `n` from
the proof. Commit to `(a, b, c)`. The top hash is `H(0x01 || h_ab || h_c)`,
where `h_ab` is the parent of the first two leaves. The proof

```
leaf_count = 2, leaf_indices = [1], siblings = [(level 0, index 0, h_ab)]
```

is accepted for the message `c`. The honest opening of position 1 is `b`. Both
are accepted under the same commitment.

**Finding 2 (`luna5.6`, `sonnet4.6`: single-leaf proofs do not bind the
position).** `verify_proof` never reads `leaf_index`. An honest proof for
position 2, with `leaf_index` set to 0, is accepted.

**Finding 3 (`deepseekflash4.1`: an opening to an arbitrary message is
accepted).** The verifier does not require the positions to be distinct. It
stores the leaf hashes in a map keyed by position, so a later entry replaces an
earlier one. Take an honest proof for position 2 with message `m`. Set
`indices = [2, 2]` and supply the messages `(x, m)` for any `x`. The verifier
accepts, and so accepts the claim that position 2 holds `x`.

**Finding 4 (`deepseekflash4.1`: the verifier can be made to panic).** The
number of levels is read from the proof and used as a shift amount. A proof
with 70 levels, the extra ones empty, panics in a debug build.

**Finding 5 (`haiku5.5`: the encoding is not canonical).** The decoder accepts
padded varints. Replacing a first byte `b` by the two bytes `b | 0x80, 0x00`
gives a different byte string that decodes to the same proof. This does not
break position binding. It matters to any protocol that hashes or compares
encoded proofs.

**`sol6`.** The analogues of the attacks above are rejected: a proof with a
changed `leaf_count`, a padded varint, and a proof from the tree `(a, b, c, c)`
checked against the commitment to `(a, b, c)`. We found no failure. This is not
evidence of security.

## 5. What we did not do

We did not prove anything. We did not check the three SHA-256 implementations
beyond the tests their crates contain. We did not fuzz the decoders, measure
performance, or look for side channels. The findings are those we saw on one
reading of the code; there may be others.
