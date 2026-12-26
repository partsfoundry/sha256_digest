# Security policy

A security report here is about shipped code: a way to make the crate corrupt memory it confines,
spend unbounded resources, or verify a property that does not hold. Report through GitHub's
private vulnerability reporting, which this repository has enabled. What you get back is a real
person reading the report, not a triage queue.

Two facts about how this code is written are worth knowing before you read it. Most of it was
written by AI agents working in parallel, with one human reviewing the design and the outcomes.
Two Kani harnesses carry the text form, `every_digest_reads_back_as_itself` and
`only_a_labeled_sha256_parses`, each with a falsification patch that shows what turns it red; a
report that contradicts a harness is also a bug in the harness, and both halves are interesting.
The compression function, the streaming state and the bit-flip check rest on tests alone:
`matches_the_published_sha256_vectors`, `streaming_in_any_chunking_equals_one_shot` and
`one_flipped_bit_changes_the_digest`.

## Supported versions

The newest release tag. Use the crate as a git dependency pinned to that tag, and move the pin to
take a fix. Until the [tags page](https://github.com/partsfoundry/sha256_digest/tags) lists a tag,
pin a full commit hash. Run `cargo doc --no-deps --open` in a
checkout to read the interface documentation.
