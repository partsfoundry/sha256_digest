# The digest text

A digest leaves this crate as text in one form: `sha256:` followed by 64 lowercase hex characters.
`digest_text` writes it into a fixed 71-byte array and `parse_digest` reads it back into the
32-byte value. Nothing allocates on either side.

## Why the label

A 32-byte digest alone says nothing about how to compute it. The label names the algorithm at the
point a reader meets the text, so a digest from a Merkle root or a later hash can stand beside a
SHA-256 digest without a reader treating either as the other. The parser refuses a text with no
label rather than assuming SHA-256, because a guess at the algorithm is the format change the label
exists to prevent.

## The refusals

`parse_digest` fails with a `DigestTextError`, and each variant names what it refused:

| variant | when |
|---|---|
| `Missing` | the field is empty |
| `Unlabeled` | there is no colon, so no label, as in bare hex |
| `UnknownLabel` | the text before the colon is not `sha256`, including `SHA256` in capitals |
| `WrongLength` | the text after the colon is not 64 characters; the length is counted in bytes, so a character outside ASCII counts more than once |
| `NotHex` | the text after the colon is 64 bytes, at least one not hexadecimal |

The hex half accepts either case. A person may paste a digest from a tool that prints capitals, and
`uppercase_hex_parses_to_the_same_digest` holds that the two cases parse to one value.

## Bare hex

`hex` returns the 64 characters with no label. That form is for a person comparing a digest against
`sha256sum`, or for a log; it is not the form to store, and `parse_digest` refuses it with
`Unlabeled`.

## What the proofs cover

`every_digest_reads_back_as_itself` proves the round trip for every 32-byte digest, and
`only_a_labeled_sha256_parses` proves that any byte string up to one byte past the text form that
parses is exactly `sha256:` and 64 hex characters, with no panic. Each harness has one
falsification patch in `falsifications/`.

The crate has no fuzz target. It holds no `unsafe`, the parser bounds every read and the two
harnesses cover it, and `parse_digest_bytes` checks the length before `parse_hex` indexes, so a
fuzzer of the parser would reach no code the proofs do not already cover. The compression function
and the streaming state have no proof, so a fuzzer of the public interface would reach code the
proofs do not cover.
