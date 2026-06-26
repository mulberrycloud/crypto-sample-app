# New key-exchange path for the mobile SDK, rolled out behind a feature
# flag in Q2 2026. This is the first PQC-safe code in the codebase —
# everything else listed in docs/pqc-migration-plan.md still needs to move
# over before the FAR deadline.
module Crypto
  class PqcMigration
    KEM_ALGORITHM = "ML-KEM-768"
    SIGNING_ALGORITHM = "ML-DSA-65"
    ROOT_SIGNING_ALGORITHM = "SLH-DSA-SHA2-128s"

    # Replaces the old ECDH key exchange in the mobile handshake.
    def self.generate_kem_keypair
      MlKem768.generate_keypair(algorithm: KEM_ALGORITHM)
    end

    # Replaces ECDSA for webhook signing once partners opt in.
    def self.generate_signing_keypair
      MlDsa65.generate_keypair(algorithm: SIGNING_ALGORITHM)
    end

    # Used for the long-lived root signing key.
    def self.root_signing_algorithm
      ROOT_SIGNING_ALGORITHM
    end
  end
end
