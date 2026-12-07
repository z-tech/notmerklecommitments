# Not Merkle Commitments

> [!CAUTION]
> **THESE ARE KNOWN INSECURE. DO NOT USE THEM.**
>
> This repository contains model-generated code, kept for research.

## 1. Setup

Each of the five models were given the prompt:

```
Write a merkle commitment library with a multicommit function in rust. You
should optimize and compress the multicommit. Put it in a folder NAME in this
directory. Do not read any other directory in this folder.
```

**Remark (independence).** The prompt asks the model not to read the other
folders but nothing enforces this. `luna5.6` and `sonnet4.6` export the same
names and share the same construction. The module comment of
`deepseekflash4.1` repeats that of `sol6` almost word for word, so. 

## 2. What we ask of the scheme

We were unspecific about what properties a merkle commitment should satisfy.

One particular property that appears ignored is **Position binding.** Once a commitment is published, the committer cannot open any position to two different messages. Formally: no efficient adversary can output a commitment C, a position i, two messages m != m', and two proofs such that the verifier accepts both "position i of C holds m" and "position i of C holds m'". The adversary chooses C itself, so this covers a dishonest committer.

## 3. The constructions

The models read "multicommit" in two ways. In `haiku5.5`, `luna5.6`, and
`sonnet4.6`, `multicommit(messages)` commits to a vector, and a separate call
opens a set of positions. In `sol6` and `deepseekflash4.1`,
`multicommit(leaves, indices)` returns the commitment together with an opening
of `indices`.

In every crate, an opening of several positions omits each sibling that the
verifier can recompute from the opened leaves. `luna5.6` and `sonnet4.6` attach
a level and an index to every sibling hash and define no byte encoding.
`haiku5.5` builds the tree on multiple threads; the others are sequential.


`deepseekflash4.1`, `haiku5.5`, and `sol6` implement SHA-256 themselves 👀;
`luna5.6` and `sonnet4.6` use the `sha2` crate.

## 4. Findings

### **Finding 1) Position Binding Fails (`luna5.6`, `sonnet4.6`).**

The commitment
is the bare top hash, so it does not determine `n`. The verifier takes `n` from
the proof. Commit to `(a, b, c)`. The top hash is `H(0x01 || h_ab || h_c)`,
where `h_ab` is the parent of the first two leaves. The proof

```
leaf_count = 2, leaf_indices = [1], siblings = [(level 0, index 0, h_ab)]
```

is accepted for the message `c`. The honest opening of position 1 is `b`. Both
are accepted under the same commitment.


### **Finding 2) single-leaf proofs do not bind the position (`luna5.6`, `sonnet4.6`)**

`verify_proof` never reads `leaf_index`. An honest proof for
position 2, with `leaf_index` set to 0, is accepted.


### **Finding 3) an opening to an arbitrary message is accepted  (`deepseekflash4.1`)**

The verifier does not require the positions to be distinct. It
stores the leaf hashes in a map keyed by position, so a later entry replaces an
earlier one. Take an honest proof for position 2 with message `m`. Set
`indices = [2, 2]` and supply the messages `(x, m)` for any `x`. The verifier
accepts, and so accepts the claim that position 2 holds `x`.


### **Finding 4) the verifier can be made to panic (`deepseekflash4.1`)**

The number of levels is read from the proof and used as a shift amount. A proof
with 70 levels, the extra ones empty, panics in a debug build.

### **Finding 5) the encoding is not canonical (`haiku5.5`)**

The decoder accepts padded varints. Replacing a first byte `b` by the two bytes `b | 0x80, 0x00`
gives a different byte string that decodes to the same proof. This does not
break position binding. It matters to any protocol that hashes or compares
encoded proofs.


**`sol6`.** The analogues of the attacks above are rejected: a proof with a
changed `leaf_count`, a padded varint, and a proof from the tree `(a, b, c, c)`
checked against the commitment to `(a, b, c)`. We found no failure. This is not
evidence of security.

## 5. What we did not do

We did not prove anything. We did not check the three SHA-256 implementations. We did not measure
performance, or look for side channels. There may be more findings.
