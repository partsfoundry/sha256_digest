//! SHA-256 and the labeled digest text a program writes.
//!
//! A digest is the fixed 32-byte result of hashing a byte string with SHA-256, the hash function
//! the Federal Information Processing Standards (FIPS) 180-4 specify. The crate offers a portable
//! scalar implementation with no dependency, no allocation and no `unsafe`, and one formatter and
//! one strict parser for the text form `sha256:<64 hex>`. The label keeps a digest from a later
//! algorithm apart from this one, and the parser refuses any text that does not carry it.
//!
//! The implementation favors a small trusted computing base over throughput: it has no hardware
//! acceleration, and a caller that needs speed should weigh a crate that does.
//!
//! A line that begins `Name:` in this documentation records the date the maintainers approved the
//! name beside it. It says nothing about what the item does.
//!
//! Name: ratified 2026-12-18 (UTC). `sha256_digest` names the algorithm and the value it produces,
//! and `Digest` is the type it returns.
//!
//! # Examples
//!
//! ```
//! use sha256_digest::{digest_text, parse_digest, sha256, Sha256};
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let digest = sha256(b"abc");
//! assert_eq!(digest.as_ref()[..4], [0xba, 0x78, 0x16, 0xbf]);
//!
//! let mut hasher = Sha256::new();
//! hasher.update(b"a");
//! hasher.update(b"bc");
//! assert_eq!(hasher.finalize(), digest);
//!
//! let text = digest_text(&digest);
//! let text = core::str::from_utf8(&text)?;
//! assert_eq!(parse_digest(text)?, digest);
//! # Ok(())
//! # }
//! ```

#![no_std]
#![forbid(unsafe_code)]

// The crate has no heap and runs without the standard library, so it is `no_std`. Its tests build
// tampered inputs with `Vec` and `String`, so the test build pulls `std` back in explicitly.
#[cfg(test)]
extern crate std;

/// Runs the README's examples as doc tests, so the README cannot drift from the code.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

/// A SHA-256 digest: 32 bytes.
pub const DIGEST_BYTES: usize = 32;

/// The measurement of a byte string: the SHA-256 of all of it.
///
/// The type is a newtype over 32 bytes, so a SHA-256 digest cannot be confused with any other
/// 32-byte array. It does not carry its algorithm: the text form ([`digest_text`], [`parse_digest`])
/// carries the label, and a digest from another algorithm gets its own type rather than a variant
/// here.
///
/// The bytes convert with `AsRef<[u8]>`, `From<[u8; DIGEST_BYTES]>` and
/// `From<Digest> for [u8; DIGEST_BYTES]`. The derived `Debug` prints the bytes as decimal
/// numbers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Digest {
    bytes: [u8; DIGEST_BYTES],
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<[u8; DIGEST_BYTES]> for Digest {
    fn from(bytes: [u8; DIGEST_BYTES]) -> Self {
        Self { bytes }
    }
}

impl From<Digest> for [u8; DIGEST_BYTES] {
    fn from(digest: Digest) -> Self {
        digest.bytes
    }
}

/// The round constants of SHA-256 (FIPS 180-4 section 4.2.2): the first 32 bits of the fractional
/// parts of the cube roots of the first 64 primes.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// The initial hash value (FIPS 180-4 section 5.3.3): the fractional parts of the square roots of
/// the first eight primes.
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A streaming SHA-256, for the caller that hashes a mapped region it must not copy.
///
/// The state is eight working words, a 64-byte block and a byte count, all on the stack. The
/// implementation is portable scalar code: it carries no hardware acceleration.
///
/// # Examples
///
/// ```
/// use sha256_digest::{sha256, Sha256};
///
/// let mut hasher = Sha256::new();
/// hasher.update(b"a");
/// hasher.update(b"bc");
/// assert_eq!(hasher.finalize(), sha256(b"abc"));
/// ```
#[derive(Clone)]
pub struct Sha256 {
    /// The eight working hash words.
    h: [u32; 8],
    /// Bytes not yet part of a full 64-byte block.
    block: [u8; 64],
    /// How many bytes of `block` are filled.
    filled: usize,
    /// Total message length in bytes; the padding encodes it in bits.
    length_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sha256 { ... }")
    }
}

impl Sha256 {
    /// The initial state: `H0` loaded, no bytes absorbed yet.
    ///
    /// # Examples
    ///
    /// ```
    /// use sha256_digest::Sha256;
    ///
    /// assert_eq!(
    ///     Sha256::new().finalize().as_ref()[..4],
    ///     [0xe3, 0xb0, 0xc4, 0x42]
    /// );
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            h: H0,
            block: [0; 64],
            filled: 0,
            length_bytes: 0,
        }
    }

    /// Absorb more of the message.
    ///
    /// Call as many times as you like: the result depends only on the concatenation, which is what
    /// lets a caller hash a region page by page.
    ///
    /// # Examples
    ///
    /// ```
    /// use sha256_digest::Sha256;
    ///
    /// let mut one = Sha256::new();
    /// one.update(b"abc");
    ///
    /// let mut two = Sha256::new();
    /// two.update(b"a");
    /// two.update(b"bc");
    ///
    /// assert_eq!(one.finalize(), two.finalize());
    /// ```
    pub fn update(&mut self, mut bytes: &[u8]) {
        self.length_bytes = self.length_bytes.wrapping_add(bytes.len() as u64);
        if self.filled != 0 {
            let want = 64 - self.filled;
            let take = if bytes.len() < want {
                bytes.len()
            } else {
                want
            };
            self.block[self.filled..self.filled + take].copy_from_slice(&bytes[..take]);
            self.filled += take;
            bytes = &bytes[take..];
            if self.filled == 64 {
                let block = self.block;
                self.compress(&block);
                self.filled = 0;
            }
        }
        let (blocks, rest) = bytes.as_chunks::<64>();
        for block in blocks {
            self.compress(block);
        }
        if let Some(first) = rest.first() {
            self.block[0] = *first;
            self.block[1..rest.len()].copy_from_slice(&rest[1..]);
            self.filled = rest.len();
        }
    }

    /// Pad, absorb the length, and produce the digest (FIPS 180-4 section 5.1.1: a `0x80` byte,
    /// zeros, then the 64-bit big-endian bit length).
    ///
    /// # Examples
    ///
    /// ```
    /// use sha256_digest::Sha256;
    ///
    /// let mut h = Sha256::new();
    /// h.update(b"abc");
    /// assert_eq!(h.finalize().as_ref()[..4], [0xba, 0x78, 0x16, 0xbf]);
    /// ```
    #[must_use]
    pub fn finalize(mut self) -> Digest {
        let bits = self.length_bytes.wrapping_mul(8);
        // Write the padding directly rather than through `update`: a no-op `update` would make a
        // loop waiting on `filled` spin forever instead of failing the digest vector.
        self.block[self.filled] = 0x80;
        self.filled += 1;
        if self.filled > 56 {
            self.block[self.filled..].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block = [0; 64];
            self.filled = 0;
        }
        self.block[self.filled..56].fill(0);
        self.block[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.block;
        self.compress(&block);

        let mut out = [0u8; DIGEST_BYTES];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        Digest::from(out)
    }

    /// One 64-byte block through the compression function (FIPS 180-4 section 6.2.2).
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in self.h.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(add);
        }
    }
}

/// The SHA-256 of one contiguous slice.
///
/// # Examples
///
/// ```
/// use sha256_digest::sha256;
///
/// // The NIST SHA-256 example for "abc", which is what pins this implementation.
/// let d = sha256(b"abc");
/// assert_eq!(
///     d.as_ref()[..4],
///     [0xba, 0x78, 0x16, 0xbf],
/// );
/// // The empty input is the other classic vector, and the one an off-by-one padding bug fails.
/// assert_eq!(sha256(b"").as_ref()[..4], [0xe3, 0xb0, 0xc4, 0x42]);
/// ```
#[must_use]
pub fn sha256(bytes: &[u8]) -> Digest {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize()
}

/// A digest as 64 lowercase hex characters, with no label.
///
/// This is the bare form for a person comparing against `sha256sum`, not the form that leaves a
/// program: that is [`digest_text`], and [`parse_digest`] refuses bare hex.
///
/// # Examples
///
/// ```
/// use sha256_digest::{hex, sha256};
///
/// fn main() -> Result<(), Box<dyn core::error::Error>> {
///     assert_eq!(
///         core::str::from_utf8(&hex(&sha256(b"abc")))?,
///         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
///     );
///     Ok(())
/// }
/// ```
#[must_use]
pub fn hex(digest: &Digest) -> [u8; DIGEST_BYTES * 2] {
    const HEXDIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; DIGEST_BYTES * 2];
    for (i, byte) in digest.as_ref().iter().enumerate() {
        out[i * 2] = HEXDIGITS[(byte >> 4) as usize];
        out[i * 2 + 1] = HEXDIGITS[(byte & 0xf) as usize];
    }
    out
}

/// The label a [`Digest`] carries in text: `sha256`, then a colon and the hex.
///
/// The label lets a digest from another algorithm, such as a Merkle root, be added beside this one
/// with its own name.
///
/// Name: ratified 2026-12-18 (UTC).
pub const SHA256_LABEL: &str = "sha256";

/// The length of a digest's text form: the label, a colon, 64 hex characters.
///
/// Name: ratified 2026-12-18 (UTC).
pub const DIGEST_TEXT_BYTES: usize = SHA256_LABEL.len() + 1 + DIGEST_BYTES * 2;

/// A digest as the text form `sha256:` and 64 lowercase hex characters.
///
/// One formatter and one parser, [`parse_digest`], so a catalog line, a recipe and a manifest line
/// cannot drift apart. Nothing here allocates.
///
/// # Examples
///
/// ```
/// use sha256_digest::{digest_text, parse_digest, sha256};
///
/// # fn main() -> Result<(), Box<dyn core::error::Error>> {
/// let d = sha256(b"abc");
/// let text = digest_text(&d);
/// let text = core::str::from_utf8(&text)?;
/// assert_eq!(
///     text,
///     "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
/// );
/// assert_eq!(parse_digest(text)?, d);
/// # Ok(())
/// # }
/// ```
///
/// Name: ratified 2026-12-18 (UTC).
#[must_use]
pub fn digest_text(digest: &Digest) -> [u8; DIGEST_TEXT_BYTES] {
    let mut out = [0u8; DIGEST_TEXT_BYTES];
    let label = SHA256_LABEL.len();
    out[..label].copy_from_slice(SHA256_LABEL.as_bytes());
    out[label] = b':';
    out[label + 1..].copy_from_slice(&hex(digest));
    out
}

/// Why a digest's text did not parse.
///
/// Each variant is a refusal, and they stay apart so a diagnostic can say which: a digest from
/// before the label existed, one from a format this reader does not know, and one that is simply
/// damaged are three different pieces of news.
///
/// Name: ratified 2026-12-18 (UTC).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum DigestTextError {
    /// There is no digest at all: an empty field, or an empty line.
    Missing,
    /// There is no label, as in bare hex. Refused rather than read as SHA-256, because a reader
    /// that guessed the algorithm would be the format change the label exists to avoid.
    Unlabeled,
    /// A label this reader does not know, such as a Merkle root's, or `SHA256` in capitals.
    UnknownLabel,
    /// `sha256:` followed by something other than 64 characters.
    ///
    /// The length is counted in bytes, so a character outside ASCII counts more than once.
    ///
    /// Name: ratified 2026-12-27 (UTC).
    WrongLength,
    /// `sha256:` followed by 64 bytes, at least one not hexadecimal.
    NotHex,
}

impl core::fmt::Display for DigestTextError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::Missing => "no digest text",
            Self::Unlabeled => "the digest has no label",
            Self::UnknownLabel => "the digest label is not sha256",
            Self::WrongLength => "the digest is not 64 characters",
            Self::NotHex => "the digest has a character that is not hexadecimal",
        };
        f.write_str(message)
    }
}

impl core::error::Error for DigestTextError {}

/// Parse a digest's text form, `sha256:<64 hex>`, the inverse of [`digest_text`].
///
/// The label is exact and its case matters; the hex may be either case, since a person may paste
/// it from a tool that prints capitals.
///
/// # Errors
///
/// - [`DigestTextError::Missing`] when the text is empty.
/// - [`DigestTextError::Unlabeled`] when there is no colon and so no label.
/// - [`DigestTextError::UnknownLabel`] when the text before the colon is not `sha256`.
/// - [`DigestTextError::WrongLength`] when the text after the colon is not exactly 64 characters.
///   The length is counted in bytes, so a character outside ASCII counts more than once.
/// - [`DigestTextError::NotHex`] when a byte after the colon is not hexadecimal.
///
/// # Examples
///
/// ```
/// use sha256_digest::{parse_digest, DigestTextError};
///
/// let bare = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// assert_eq!(parse_digest(bare), Err(DigestTextError::Unlabeled));
/// let merkle = std::format!("merkle-sha256-8k:{bare}");
/// assert_eq!(parse_digest(&merkle), Err(DigestTextError::UnknownLabel));
/// assert_eq!(parse_digest("sha256:abc"), Err(DigestTextError::WrongLength));
/// assert_eq!(
///     parse_digest(&std::format!("sha256:{}", "g".repeat(64))),
///     Err(DigestTextError::NotHex)
/// );
/// assert!(parse_digest(&std::format!("sha256:{bare}")).is_ok());
/// ```
///
/// Name: ratified 2026-12-18 (UTC).
pub fn parse_digest(text: &str) -> Result<Digest, DigestTextError> {
    parse_digest_bytes(text.as_bytes())
}

/// [`parse_digest`] over bytes, which is what the Kani harnesses hand it: a symbolic buffer need
/// not be UTF-8, and proving `from_utf8` along the way would be proving the standard library.
fn parse_digest_bytes(text: &[u8]) -> Result<Digest, DigestTextError> {
    if text.is_empty() {
        return Err(DigestTextError::Missing);
    }
    let Some(colon) = text.iter().position(|&b| b == b':') else {
        return Err(DigestTextError::Unlabeled);
    };
    if text[..colon] != *SHA256_LABEL.as_bytes() {
        return Err(DigestTextError::UnknownLabel);
    }
    let value = &text[colon + 1..];
    if value.len() != DIGEST_BYTES * 2 {
        return Err(DigestTextError::WrongLength);
    }
    parse_hex(value).ok_or(DigestTextError::NotHex)
}

/// Parse 64 hex characters back into a digest: the part of [`parse_digest`] after the label.
///
/// Private, so nothing outside this crate can read a digest without its label. Strict, because a
/// caller that cannot parse its text must not silently accept an empty digest.
///
/// The caller passes exactly 64 bytes: `parse_digest_bytes` checks the length first.
fn parse_hex(bytes: &[u8]) -> Option<Digest> {
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; DIGEST_BYTES];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
    }
    Some(Digest::from(out))
}

#[cfg(test)]
mod tests {
    use std::string::ToString;
    use std::vec;
    use std::vec::Vec;

    use super::*;

    /// Five expected SHA-256 digests, **not** self-consistency checks: an implementation that
    /// agreed only with itself would still produce a digest, while measuring nothing real. The
    /// `abc` and 448-bit digests are the National Institute of Standards and Technology (NIST)
    /// SHA-256 examples in `SHA_All.pdf`. The million-byte digest is the long-message example in
    /// appendix B.3 of Federal Information Processing Standards (FIPS) publication 180-2. The
    /// empty-message digest is in the NIST Cryptographic Algorithm Validation System (CAVS)
    /// byte-oriented `SHA256ShortMsg.rsp` file. The 55-byte digest is the crate's own value for the
    /// padding boundary.
    #[test]
    fn matches_the_published_sha256_vectors() {
        let hexed = |d: &Digest| {
            let h = hex(d);
            core::str::from_utf8(&h).unwrap().to_string()
        };
        assert_eq!(
            hexed(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hexed(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 448 bits: the vector that exercises padding into a second block.
        assert_eq!(
            hexed(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 55 bytes is the longest message that still pads into one block: the `0x80` byte lands
        // at index 55 and the length at 56. It pins the padding boundary that a `>` or `>=` on
        // `filled > 56` separates.
        assert_eq!(
            hexed(&sha256(&[b'a'; 55])),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        // A million 'a's, streamed: the long-message vector, which also catches a length counter
        // that overflows or is fed in bits instead of bytes.
        let mut h = Sha256::new();
        for _ in 0..1000 {
            h.update(&[b'a'; 1000]);
        }
        assert_eq!(
            hexed(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// Streaming must equal one-shot for any split, because a caller may hash a mapped region in
    /// whatever chunks it has while the build hashes one contiguous buffer.
    #[test]
    fn streaming_in_any_chunking_equals_one_shot() {
        let data: Vec<u8> = (0..300u32).map(|i| (i * 7) as u8).collect();
        let want = sha256(&data);
        for chunk in [1usize, 3, 55, 64, 65, 128, 299, 300] {
            let mut h = Sha256::new();
            for piece in data.chunks(chunk) {
                h.update(piece);
            }
            assert_eq!(h.finalize(), want, "chunking by {chunk} changed the digest");
        }
    }

    /// A single flipped bit anywhere must change the digest. An attacker who rewrites one byte of
    /// a measured program cannot keep its measurement.
    #[test]
    fn one_flipped_bit_changes_the_digest() {
        let mut data = vec![0u8; 200];
        for (i, b) in data.iter_mut().enumerate() {
            *b = i as u8;
        }
        let base = sha256(&data);
        for i in [0usize, 1, 63, 64, 100, 199] {
            let mut tampered = data.clone();
            tampered[i] ^= 1;
            assert_ne!(sha256(&tampered), base, "flipping byte {i} kept the digest");
        }
    }

    /// Text out, text in: what the formatter writes must read back as the digest it names.
    #[test]
    fn digest_text_round_trips_and_rejects_malformed_text() {
        let d = sha256(b"round trip");
        let text = digest_text(&d);
        let text = core::str::from_utf8(&text).unwrap();
        assert!(text.starts_with("sha256:"));
        assert_eq!(parse_digest(text), Ok(d));
        assert_eq!(
            parse_digest("sha256:abc"),
            Err(DigestTextError::WrongLength),
            "a short string is not a digest"
        );
        assert_eq!(
            parse_digest(&std::format!("sha256:{}", "g".repeat(64))),
            Err(DigestTextError::NotHex),
            "non-hex characters must not parse as zeros"
        );
        assert_eq!(
            parse_digest(&std::format!("sha256:{}é", "a".repeat(63))),
            Err(DigestTextError::WrongLength),
            "64 characters are 65 bytes when one is outside ASCII"
        );
        assert_eq!(
            parse_digest(&std::format!("sha256:{}é", "a".repeat(62))),
            Err(DigestTextError::NotHex),
            "63 characters are 64 bytes when one is outside ASCII"
        );
        assert_eq!(parse_digest(""), Err(DigestTextError::Missing));
    }

    /// A digest written before the label existed, and one from a format that comes after it, are
    /// both refused by name rather than compared. Bare hex read as SHA-256 would be a guess; a
    /// Merkle root compared as a whole-file hash would be a guaranteed mismatch.
    #[test]
    fn an_unlabeled_or_unknown_digest_is_refused_by_name() {
        let hexed = hex(&sha256(b"x"));
        let hexed = core::str::from_utf8(&hexed).unwrap();
        assert_eq!(parse_digest(hexed), Err(DigestTextError::Unlabeled));
        for label in ["merkle-sha256-8k", "SHA256", "sha512", "sha256 ", ""] {
            assert_eq!(
                parse_digest(&std::format!("{label}:{hexed}")),
                Err(DigestTextError::UnknownLabel),
                "{label:?} is not the label this reader knows"
            );
        }
        // The colon is the separator, so a second one belongs to the value, which is 65 characters.
        assert_eq!(
            parse_digest(&std::format!("sha256::{hexed}")),
            Err(DigestTextError::WrongLength)
        );
    }

    /// Uppercase hex is hex. A digest pasted from a tool that prints capitals must still parse,
    /// and the uppercase arm of the reader must be reached rather than left dead.
    #[test]
    fn uppercase_hex_parses_to_the_same_digest() {
        let lower = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let upper = std::format!("sha256:{}", lower[7..].to_uppercase());
        assert_eq!(parse_digest(&upper), parse_digest(lower));
        assert_eq!(parse_digest(&upper).unwrap().as_ref()[0], 0xBA);
    }

    /// Each refusal says what it refused, in the words a diagnostic prints.
    #[test]
    fn each_refusal_has_its_own_message() {
        assert_eq!(DigestTextError::Missing.to_string(), "no digest text");
        assert_eq!(
            DigestTextError::Unlabeled.to_string(),
            "the digest has no label"
        );
        assert_eq!(
            DigestTextError::UnknownLabel.to_string(),
            "the digest label is not sha256"
        );
        assert_eq!(
            DigestTextError::WrongLength.to_string(),
            "the digest is not 64 characters"
        );
        assert_eq!(
            DigestTextError::NotHex.to_string(),
            "the digest has a character that is not hexadecimal"
        );
    }

    /// The error type fits where any standard error goes, so a caller can box or chain it.
    #[test]
    fn the_error_type_is_a_standard_error() {
        fn assert_error<E: core::error::Error>() {}
        assert_error::<DigestTextError>();
    }

    /// The conversions out of a digest and into one give back the same bytes.
    #[test]
    fn a_digest_converts_to_and_from_its_bytes() {
        let bytes = [7u8; DIGEST_BYTES];
        let digest = Digest::from(bytes);
        assert_eq!(digest.as_ref(), bytes);
        assert_eq!(<[u8; DIGEST_BYTES]>::from(digest), bytes);
    }

    /// The common traits are present: debug printing for the hasher and hashing for the error.
    #[test]
    fn the_common_traits_are_present() {
        fn assert_debug<T: core::fmt::Debug>() {}
        fn assert_hash_eq<T: core::hash::Hash + Eq>() {}
        assert_debug::<Sha256>();
        assert_hash_eq::<DigestTextError>();
        assert_eq!(
            std::format!("{:?}", {
                let mut h = Sha256::new();
                h.update(b"x");
                h
            }),
            "Sha256 { ... }"
        );
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// Falsification: replayable `falsifications/verification.every_digest_reads_back_as_itself.patch`
    ///
    /// **Every digest reads back as itself.** The formatter and the parser are the one definition
    /// of the text that a catalog, a recipe and a manifest share, so a digest that wrote out and
    /// read back as something else would make a vouched byte string unmatched, or a different one
    /// matched. Proved for every digest rather than the few the tests hash.
    #[kani::proof]
    #[kani::unwind(72)]
    fn every_digest_reads_back_as_itself() {
        let bytes: [u8; DIGEST_BYTES] = kani::any();
        let digest = Digest::from(bytes);
        kani::assert(
            parse_digest_bytes(&digest_text(&digest)) == Ok(digest),
            "a digest written as text reads back as the same digest",
        );
    }

    /// Falsification: replayable `falsifications/verification.only_a_labeled_sha256_parses.patch`
    ///
    /// **Only `sha256:` and 64 hex characters parse, whatever the bytes and however many.** An
    /// unlabeled digest and a foreign label are refused, never read as a SHA-256, and no input
    /// panics. The space runs to one byte past the text form, so the too-long case is in it too.
    #[kani::proof]
    #[kani::unwind(73)]
    fn only_a_labeled_sha256_parses() {
        let bytes: [u8; DIGEST_TEXT_BYTES + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let text = &bytes[..len];
        if let Ok(digest) = parse_digest_bytes(text) {
            kani::assert(
                len == DIGEST_TEXT_BYTES,
                "a parsed text is exactly DIGEST_TEXT_BYTES bytes long",
            );
            kani::assert(
                &text[..SHA256_LABEL.len() + 1] == b"sha256:",
                "a parsed text begins with the sha256: label",
            );
            // What parsed is what the text says, up to the case of the hex.
            kani::assert(
                digest_text(&digest).eq_ignore_ascii_case(text),
                "a parsed text equals the formatted digest apart from hex case",
            );
        }
    }
}
