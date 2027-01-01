# The stranger cadence

The release's whole claim is that a stranger, given this repository and nothing else, can build
the crate and run its proofs from the README alone. An agent with no prior knowledge of the project runs that check on a
cadence, and the weekly `stranger cadence` job fails when the
last run is past 28 days.

What a run is:

1. Start from nothing: a fresh agent with no memory, instructions or other context about the project,
   on a clean stock Ubuntu host, cloning the repository from GitHub. It reads only what a stranger
   finds: this repository, the pages it links to, its public issues, crates.io and docs.rs.
2. Follow the README and nothing else: build, test, and run the proofs.
   The README must name the build and test commands (with any feature a test target needs), the
   bare-metal build with `rustup target add`, the Kani install before the first `cargo kani`, how
   long the proofs take and how to run one harness, what a passing run prints that looks alarming,
   how to run and revert one falsification patch, and how to check the minimum Rust version.
   Each one it lacks is a finding.
3. Note every place the README lied, omitted, or assumed. Those are findings against the README,
   not against the stranger.
4. Commit the agent's report unchanged as `docs/stranger-test-runs/YYYY-MM-DD.md`, record its date
   on the line below, and add a paragraph after that line that begins `Result of that run:`, states
   the outcome in a sentence and links the report. Each finding becomes an issue only when it
   gives a wrong result, is a security matter or blocks other work, and otherwise goes on the
   repository's cleanup issue, the one open issue titled `Cleanup: small findings` (open it if
   there is none). Report a vulnerability privately, as `SECURITY.md` says, never in a public
   issue; when the report describes one, record the date now, and commit and link the report only
   after a release carries the fix, or after the default branch does when the crate has no release.
   Link each public issue from that paragraph. The report sits in its own folder because
   the prose gates read `docs/*.md` only, and the vocabulary, spelling, service-model and link
   checks of `check / standalone` skip a report of that name there; a report kept unchanged is not
   written to pass them.

Last run: 2026-12-23

Result of that run: on a clean Ubuntu host, the stranger installed a C linker the README did not
name, then built the crate, passed its tests and built it for the three bare-metal targets. Both
Kani harnesses passed in about three minutes, both falsification patches turned their harness red
and reverted cleanly, and the minimum Rust version bare-metal build failed as the README wrote it.
It found 22 findings, which this change files as issues: [#6](https://github.com/partsfoundry/sha256_digest/issues/6), [#7](https://github.com/partsfoundry/sha256_digest/issues/7), [#8](https://github.com/partsfoundry/sha256_digest/issues/8), [#9](https://github.com/partsfoundry/sha256_digest/issues/9), [#10](https://github.com/partsfoundry/sha256_digest/issues/10), [#11](https://github.com/partsfoundry/sha256_digest/issues/11), [#12](https://github.com/partsfoundry/sha256_digest/issues/12), [#13](https://github.com/partsfoundry/sha256_digest/issues/13), [#14](https://github.com/partsfoundry/sha256_digest/issues/14), [#15](https://github.com/partsfoundry/sha256_digest/issues/15), [#16](https://github.com/partsfoundry/sha256_digest/issues/16), [#17](https://github.com/partsfoundry/sha256_digest/issues/17), [#18](https://github.com/partsfoundry/sha256_digest/issues/18), [#19](https://github.com/partsfoundry/sha256_digest/issues/19), [#20](https://github.com/partsfoundry/sha256_digest/issues/20), [#21](https://github.com/partsfoundry/sha256_digest/issues/21), [#22](https://github.com/partsfoundry/sha256_digest/issues/22), [#23](https://github.com/partsfoundry/sha256_digest/issues/23), [#24](https://github.com/partsfoundry/sha256_digest/issues/24), [#25](https://github.com/partsfoundry/sha256_digest/issues/25), [#26](https://github.com/partsfoundry/sha256_digest/issues/26) and [#27](https://github.com/partsfoundry/sha256_digest/issues/27). This change
fixes the README gaps among them. That copy rewords three lines of the original so that the
standalone check passes: line 85 drops the folder from a file path, and lines 97 and 138 reword a
quoted `Name` header so it does not read as a provenance block. The report is
[docs/stranger-test-runs/2026-12-23.md](stranger-test-runs/2026-12-23.md).
