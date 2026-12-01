//! SHA-256 helpers for verifying binaries before an elevated process runs them.
//!
//! The Windows per-process proxy loads a user-mode `WinDivert.dll` from the
//! application directory and installs `WinDivert64.sys` as a kernel service. Both
//! live in a directory the user can write to, while the process doing the loading
//! runs as administrator — so a swapped file would be an elevation of privilege
//! (and, for the driver, a bring-your-own-vulnerable-driver primitive). The
//! hashes below are pinned at compile time and checked before every copy and
//! every load.
//!
//! Kept platform-independent (and unit tested everywhere) even though only the
//! Windows code calls it: a hash comparison that silently never runs is exactly
//! the kind of check that rots.

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// SHA-256 of a file's contents as lowercase hex.
pub fn sha256_file_hex(path: &std::path::Path) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(sha256_hex(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_a_known_vector() {
        // NIST test vector: SHA-256("abc").
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // SHA-256("") — the empty-input digest.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_file_hashes_the_contents_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blob.bin");
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(
            sha256_file_hex(&path).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let missing = dir.path().join("absent.bin");
        assert!(sha256_file_hex(&missing).is_err());
    }
}
