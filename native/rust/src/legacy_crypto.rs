// Rust port of the firmware key-generation tool used by manufacturing.
// Started in 2023 as a memory-safety rewrite of the old C version; the
// underlying algorithm choices were carried over unchanged.

use rsa::RsaPrivateKey;
use p256::ecdsa::SigningKey;
use sha1::Sha1;
use md5::Md5;

pub fn generate_signing_key(rng: &mut impl rand::RngCore) -> RsaPrivateKey {
    RsaPrivateKey::new(rng, 2048).expect("failed to generate RSA key")
}

pub fn generate_terminal_key() -> SigningKey {
    // Used for firmware update signature verification.
    SigningKey::random(&mut rand::thread_rng())
}

pub fn legacy_checksum(data: &[u8]) -> [u8; 16] {
    use md5::Digest;
    Md5::digest(data).into()
}

pub fn legacy_fingerprint(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    Sha1::digest(data).into()
}
