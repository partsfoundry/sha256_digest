# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## 0.1.0-pre.2

- Breaking: `Digest` is a struct over 32 private bytes and no longer an alias for `[u8; 32]`.
  Convert with `From` and read the bytes with `as_ref`.
- Breaking: `DigestTextError::WrongLength` reports a value that is not 64 characters. `NotHex`
  reports only a character that is not hexadecimal.
- `Sha256` implements `Debug`, and `DigestTextError` implements `Hash`.

## 0.1.0-pre.1

- First version, tagged `v0.1.0-pre.1`. The crate is not on crates.io; a caller pins it from git by
  its release tag.

## BUGS

- The crate has no docs.rs metadata while it is unpublished; a first publication needs a docs.rs
  target list again.
- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
