# sha256_digest

[![check](https://github.com/partsfoundry/sha256_digest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/partsfoundry/sha256_digest/actions/workflows/ci.yml?query=branch%3Amain)
[![proofs](https://github.com/partsfoundry/sha256_digest/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/partsfoundry/sha256_digest/actions/workflows/proofs.yml?query=branch%3Amain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/partsfoundry/sha256_digest#license)
[![minimum Rust version](https://img.shields.io/badge/rust-1.88%2B-blue.svg)](https://github.com/partsfoundry/sha256_digest/blob/main/Cargo.toml)

A dependency-free SHA-256 implementation and the `sha256:<hex>` digest text form. The crate is
`no_std`, holds no `unsafe` and no dependency, allocates nothing, and offers a choice of the MIT or
the Apache-2.0 license.

## What it does

SHA-256 turns any byte string into a fixed 32-byte digest, and changing one input bit changes the
digest. This crate provides that hash in portable scalar Rust, with `Sha256` for a streamed input
and `sha256` for one contiguous slice, plus the text form a program writes: the label `sha256`, a
colon, and 64 lowercase hex characters. `digest_text` writes it and `parse_digest` reads it back.

The parser is strict on purpose. It refuses an empty field, bare hex with no label, a label other
than `sha256`, and a value that is not exactly 64 hex characters, each as its own
`DigestTextError`. It accepts hex in either case, because a person may paste a digest from a tool
that prints capitals. `hex` produces the bare 64 characters for a human comparing against
`sha256sum`; the parser does not accept that form. The design note `docs/digest-text.md` gives the
format and its refusals.

## EXAMPLES

```rust
use sha256_digest::{digest_text, parse_digest, sha256, Sha256};

let digest = sha256(b"abc");
assert_eq!(digest[..4], [0xba, 0x78, 0x16, 0xbf]);

let mut hasher = Sha256::new();
hasher.update(b"a");
hasher.update(b"bc");
assert_eq!(hasher.finalize(), digest);

let text = digest_text(&digest);
let text = core::str::from_utf8(&text).unwrap();
assert_eq!(parse_digest(text), Ok(digest));
assert!(parse_digest("sha256:abc").is_err());
```

## What is proven

Two Kani harnesses carry the text form:

- `every_digest_reads_back_as_itself` proves that `parse_digest_bytes(&digest_text(&digest))`
  returns `Ok(digest)` for every 32-byte digest. The formatter and the parser are the one
  definition of the text that a catalog, a recipe and a manifest share, so a digest that read back
  as a different value would make a recorded digest useless.
- `only_a_labeled_sha256_parses` proves that any byte string up to one byte past
  `DIGEST_TEXT_BYTES` that parses is exactly `sha256:` and 64 hex characters, and that no input
  panics. It refuses a missing label and a foreign one, and never reads either as a SHA-256.

Each harness carries one falsification patch under `falsifications/`, which turns that harness red.
The compression function has no proof. `matches_the_published_sha256_vectors` pins it to the
published Federal Information Processing Standards (FIPS) 180-4 vectors and the National Institute
of Standards and Technology (NIST) Cryptographic Algorithm Validation System (CAVS) vectors.
`streaming_in_any_chunking_equals_one_shot` pins the streaming state, and
`one_flipped_bit_changes_the_digest` pins the avalanche property. The text tests cover the round
trip, the refusals, uppercase hex, and each error message.

No fuzz target exists. The crate has no `unsafe`, its only parser has the two harnesses above, and
`parse_hex` checks the length before it indexes, so a fuzzer would reach no code the proofs do not
already cover.

## Building and testing

```sh
cargo test
rustup target add aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf x86_64-unknown-none
cargo build --lib --target aarch64-unknown-none-softfloat
cargo build --lib --target riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none
```

### Running the proofs

Install Kani 0.68.0, then set it up. The setup step downloads a model checker, so it needs network
access.

```sh
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
```

The two harnesses take about a minute together, with a peak of about 1.9 GiB of solver memory; the
two falsification replays took 22.9 seconds and 56.6 seconds. To run one harness, give
the full module path, because `--exact` refuses a bare name:

```sh
cargo kani --harness verification::every_digest_reads_back_as_itself --exact
```

A passing run prints a few lines that look alarming and mean nothing: `use of an unstable feature`,
`Found the following unsupported constructs`, `aborting path on assume(false)`, checks described as
unreachable code, and future-compatibility warnings from Kani's toolchain. The answer is the last
line, `Complete - N successfully verified harnesses, 0 failures, N total.`

### Running one falsification patch

Each harness carries a patch that turns it red. Replay one from the crate root:

```sh
patch -p1 --no-backup-if-mismatch < falsifications/verification.only_a_labeled_sha256_parses.patch
cargo kani --harness verification::only_a_labeled_sha256_parses --exact   # ends VERIFICATION:- FAILED
git checkout -- src
```

The failing run prints `VERIFICATION:- FAILED` and names the assertion that broke. Restore the
source with the last line, or the next run still holds the weakened code. A recorder writes the
patch rather than a hand edit: the shared crate workflows' `falsify.py --record
verification::only_a_labeled_sha256_parses` writes its hunk headers and `Region:` line from the
source.

## BUGS

- The hash is portable scalar code with no hardware acceleration, and no benchmark exists. A caller
  that needs throughput should weigh `sha2` 0.11.3.
- Nothing allocates: the formatter returns fixed arrays, so a caller that wants a `String` copies
  one more time.
- No fuzz target exists, for the reasons under "What is proven".
- The compression function is not proved. Its correctness rests on the published vectors and the
  bit-flip test, not on a harness.

## How it differs from sha2 and sha256

`sha2` 0.11.3 is RustCrypto's wider SHA-2 family with dispatch to hardware instructions on both
x86 and aarch64 targets; it is the faster choice where those instructions exist. The `sha256`
1.6.0 crate is an older hashing interface that holds the crates.io name this crate cannot take.
Neither offers
the paired `sha256:<hex>` formatter and strict parser, nor the two Kani proofs of that text form.
A caller that needs only speed should weigh `sha2` 0.11.3; this crate makes its case on the
labeled text codec, the small dependency-free hash and the proofs. The versions above and the date
of each reading are in [docs/compared-crates.toml](docs/compared-crates.toml).

## Minimum Rust version

Rust 1.88. Check it with the toolchain pinned to that release:

```sh
rustup toolchain install 1.88 --profile minimal
cargo +1.88 test
cargo +1.88 build --lib --target aarch64-unknown-none-softfloat
```

## License

Licensed under either of the MIT license (`LICENSE-MIT`) or the Apache License, Version 2.0
(`LICENSE-APACHE`), at your option.
