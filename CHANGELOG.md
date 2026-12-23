# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

- No version is released and no release tag exists. Use the crate as a git dependency pinned to a
  full commit hash.

## BUGS

- The crate has no docs.rs metadata while it is unpublished; a first publication needs a docs.rs
  target list again.
- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
