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

The parser is strict on purpose. It refuses an empty field, bare hex, a label other than `sha256`,
a value that is not 64 characters long, and a value with a character that is not hexadecimal, each
as its own `DigestTextError`. It accepts hex in either case, because a person may paste a digest
from a tool that prints capitals. `hex` produces the bare 64 characters for a human comparing
against `sha256sum`; the parser does not accept that form. The design note `docs/digest-text.md`
gives the format and its refusals.

## EXAMPLES

```rust
use sha256_digest::{digest_text, parse_digest, sha256, Sha256};

fn main() -> Result<(), Box<dyn core::error::Error>> {
    let digest = sha256(b"abc");
    assert_eq!(digest.as_ref()[..4], [0xba, 0x78, 0x16, 0xbf]);

    let mut hasher = Sha256::new();
    hasher.update(b"a");
    hasher.update(b"bc");
    assert_eq!(hasher.finalize(), digest);

    let text = digest_text(&digest);
    let text = core::str::from_utf8(&text)?;
    assert_eq!(parse_digest(text)?, digest);
    assert_eq!(
        parse_digest("sha256:abc"),
        Err(sha256_digest::DigestTextError::WrongLength)
    );
    Ok(())
}
```

## What is proven

Two Kani harnesses carry the text form:

- `every_digest_reads_back_as_itself` proves that `parse_digest_bytes(&digest_text(&digest))`
  returns `Ok(digest)` for every 32-byte digest. The formatter and the parser are the one
  definition of the text that a catalog, a recipe and a manifest share, so a digest that read back
  as a different value would make a recorded digest useless.
- `only_a_labeled_sha256_parses` proves that any byte string up to one byte past
  `DIGEST_TEXT_BYTES` that parses is exactly `sha256:` and 64 hex characters, and that no input in
  that range panics. It refuses a missing label and a foreign one, and never reads either as a
  SHA-256.

Each harness carries one falsification patch under `falsifications/`, which turns that harness red.
The compression function has no proof. `matches_the_published_sha256_vectors` pins it to five
expected digests: the empty message, `abc`, the 448-bit message, 55 repetitions of `a`, and a
million repetitions of `a`. The `abc` and 448-bit digests are the National Institute of Standards
and Technology (NIST) SHA-256 examples in `SHA_All.pdf`. The million-byte digest is the long-message
example in appendix B.3 of Federal Information Processing Standards (FIPS) publication 180-2. The
empty-message digest is in the NIST Cryptographic Algorithm Validation System (CAVS) byte-oriented
`SHA256ShortMsg.rsp` file. The 55-byte digest is the crate's own value for the padding boundary.
`streaming_in_any_chunking_equals_one_shot` pins the streaming state.
`one_flipped_bit_changes_the_digest` checks that flipping bit 0 in six bytes of a 200-byte message
changes the digest; it does not measure how many output bits change. The text tests cover the round
trip, the refusals, uppercase hex, and each error message.

No fuzz target exists. The crate has no `unsafe`, and its only parser has the two harnesses above;
`parse_digest_bytes` checks the length before `parse_hex` indexes, so a fuzzer of the parser would
reach no code the proofs do not already cover. The compression function and the streaming state have no proof, so a
fuzzer of the public interface would reach code the proofs do not cover.

## Building and testing

You need `git` and a Rust toolchain installed with [rustup](https://rustup.rs), at or above the
minimum version at the foot of this page. `cargo test` also needs a C linker, which rustup does not
install: on Debian or Ubuntu, `apt install build-essential`; on macOS, `xcode-select --install`.

The crate is not on crates.io. To use it from another project, add a git dependency pinned to a
release tag in `Cargo.toml`:

```toml
sha256_digest = { version = "0.1.0-pre.1", git = "https://github.com/partsfoundry/sha256_digest", tag = "v0.1.0-pre.1" }
```

This page describes `main`. At the tag `v0.1.0-pre.1`, `Digest` is a plain array and
`DigestTextError` has no `WrongLength`, so the examples above need `main`. To depend on `main`,
use `rev = "<full commit hash>"` in place of `tag`.

Run `cargo doc --no-deps --open` in a checkout to read the interface documentation.

```sh
cargo test
rustup target add aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf x86_64-unknown-none
cargo build --lib --target aarch64-unknown-none-softfloat
cargo build --lib --target riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none
```

### Running the proofs

Install Kani 0.68.0, then set it up. The setup step downloads a model checker and installs the
nightly Rust toolchain Kani builds with, so both need network access. It took about 31 seconds on
the host described below.

```sh
cargo install --locked kani-verifier --version 0.68.0
cargo kani setup
```

On a Linux x86_64 host with 80 logical processors, `cargo kani` verified both harnesses in about
3 minutes 11 seconds: about 127 seconds for `only_a_labeled_sha256_parses` and 56 seconds for
`every_digest_reads_back_as_itself`. Peak resident memory was about 1.5 GiB, and the timings vary
with the machine and its load. The two falsification replays took about 128 seconds for
`only_a_labeled_sha256_parses` and about 46 seconds for `every_digest_reads_back_as_itself`.

To run every harness, run `cargo kani` with no `--harness`; a full run prints about 5,000 lines. To
run one harness, give the full module path, because `--exact` refuses a bare name. This one took
about 57 seconds on the same host:

```sh
cargo kani --harness verification::every_digest_reads_back_as_itself --exact
```

A passing run prints lines that look alarming and mean nothing: `use of an unstable feature`,
`Found the following unsupported constructs`, `aborting path on assume(false)`, and checks described
as unreachable code. The answer is the last line, `Complete - N successfully verified harnesses, 0
failures, N total.`

### Running one falsification patch

Each harness carries a patch that turns it red. Replay one from the crate root:

```sh
patch -p1 --no-backup-if-mismatch < falsifications/verification.only_a_labeled_sha256_parses.patch
cargo kani --harness verification::only_a_labeled_sha256_parses --exact   # ends VERIFICATION:- FAILED
patch -R -p1 --no-backup-if-mismatch < falsifications/verification.only_a_labeled_sha256_parses.patch
```

The failing run prints `VERIFICATION:- FAILED` and the message of the check that failed. The head of
the patch file names the assertion expected to fail. The last line reverses this patch alone, so
uncommitted edits elsewhere in `src` stay. On a clean tree, `git checkout -- src` also restores the
source; the next run needs the source restored.

The shared crate workflows'
[helpers directory](https://github.com/partsfoundry/crate-workflows/tree/v36/helpers) in
`partsfoundry/crate-workflows` at v36 holds `falsify.py`, which writes a patch's hunk headers and
`Region:` line from the source. After a source change moves the patched code, run `falsify.py
--record verification::only_a_labeled_sha256_parses` from the crate root with that script. It needs
Python 3 and a Linux host, and it replays the harness before it stores the patch. To store a
different weakening, add `--weakening <file>`, where the file holds it as a unified diff.

## BUGS

- The hash is portable scalar code with no hardware acceleration, and no benchmark exists. A caller
  that needs throughput should weigh `sha2` 0.11.3.
- Nothing allocates: the formatter returns fixed arrays, so a caller that wants a `String` copies
  one more time.
- No fuzz target exists. The two harnesses cover the parser; nothing fuzzes the compression function
  or the streaming state, which have no proof.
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
rustup target add --toolchain 1.88 aarch64-unknown-none-softfloat
cargo +1.88 build --lib --target aarch64-unknown-none-softfloat
```

## License

Licensed under either of the MIT license (`LICENSE-MIT`) or the Apache License, Version 2.0
(`LICENSE-APACHE`), at your option.
