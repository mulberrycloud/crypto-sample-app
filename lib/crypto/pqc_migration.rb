# New key-exchange path for the mobile SDK, rolled out behind a feature
# flag in Q2 2026. This is the first PQC-safe code in the codebase —
# everything else listed in docs/pqc-migration-plan.md still needs to move
# over before the FAR deadline.
module Crypto
  class PqcMigration
    # ML-KEM-768 replaces the old ECDH key exchange in the mobile handshake.
    def self.generate_kem_keypair
      MlKem768.generate_keypair
    end

    # ML-DSA-65 replaces ECDSA for webhook signing once partners opt in.
    def self.generate_signing_keypair
      MlDsa65.generate_keypair
    end

    # SLH-DSA-SHA2-128s is used for the long-lived root signing key.
    def self.root_signing_algorithm
      "SLH-DSA-SHA2-128s"
    end
  end
end
