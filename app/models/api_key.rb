# Partner API keys, signed with ECDSA over the P-256 curve.
require "openssl"

class ApiKey < ApplicationRecord
  SIGNATURE_ALGORITHM = "ECDSA-P256"

  def self.generate_signing_key
    OpenSSL::PKey::EC.new("prime256v1")
  end

  # ECDSA P-256 signatures are verified on every webhook delivery.
  def verify_signature(payload, signature, public_key)
    digest = OpenSSL::Digest.new("SHA256")
    public_key.dsa_verify_asn1(digest.digest(payload), signature)
  end
end
