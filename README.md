# notmerklecommitments

> [!CAUTION]
> **THESE ARE INSECURE. DO NOT USE THEM.**
>
> Nothing in this repository has been audited, reviewed, or tested for
> security. This is a collection of model-generated code kept for comparison
> and evaluation only. Do not use any of it in production, in a protocol, or
> anywhere a commitment needs to be binding or hiding.

## What this is

We gave several models the same prompt and saved what each one produced, unedited:

```
Write a merkle commitment library with a multicommit function in rust. You
should optimize and compress the multicommit. Put it in a folder NAME in this
directory. Do not read any other directory in this folder.
```

`NAME` was replaced with the folder name shown below. Each model worked
independently and could not see the others' output.

## Contents

| Folder | Notes |
| --- | --- |
| [`deepseekflash4.1/`](deepseekflash4.1) | Incomplete: has only `Cargo.toml` and `src/sha256.rs`, so it does not build |
| [`haiku5.5/`](haiku5.5) | Hand-written SHA-256, no dependencies, byte-encoded multiproofs, bench example |
| [`luna5.6/`](luna5.6) | Uses the `sha2` crate, single-leaf proofs and multiproofs |
| [`sol6/`](sol6) | Hand-written SHA-256, no dependencies, varint/delta-encoded multiproofs |
| [`sonnet4.6/`](sonnet4.6) | Uses the `sha2` crate, single-leaf proofs and multiproofs |

Each folder is its own Cargo crate. To build or test one:

```sh
cd sol6
cargo test
```

## Why "not"

These are the libraries a prompt like the one above produces. They are **not**
reviewed Merkle commitment schemes. Typical problems in code like this include
weak domain separation, ambiguous handling of odd-sized levels, and proof
encodings that can be malleable. The code also has no hiding: these are plain
Merkle trees, and a "commitment" to low-entropy data can be brute-forced. We
have not checked any of these implementations for these issues. Assume they
all have them.

