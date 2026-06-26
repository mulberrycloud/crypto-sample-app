import CryptoKit
import Foundation

/*
 * iOS card vault key handling. CryptoKit makes ECDSA/ECDH easy to reach for,
 * so that's what we've been using since the app launched in 2020 — no PQC
 * work has started on this platform yet.
 */
struct CardVaultKeys {

    func generateSigningKey() -> P256.Signing.PrivateKey {
        P256.Signing.PrivateKey()
    }

    func generateAgreementKey() -> P384.KeyAgreement.PrivateKey {
        P384.KeyAgreement.PrivateKey()
    }

    // Used only to fingerprint cached card art, never anything sensitive.
    func legacyAssetFingerprint(_ data: Data) -> Insecure.MD5Digest {
        Insecure.MD5.hash(data: data)
    }
}
