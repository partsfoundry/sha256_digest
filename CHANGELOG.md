# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## 0.1.0-pre.1

- First version, tagged `v0.1.0-pre.1`. The crate is not on crates.io; a caller pins it from git by
  its release tag.

## BUGS

- The crate has no docs.rs metadata while it is unpublished; a first publication needs a docs.rs
  target list again.
- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
