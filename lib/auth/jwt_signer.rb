# Signs API session tokens for partner integrations.
#
# Historical note: this used to run on a 1024-bit key before the 2019 security
# review bumped it to 2048. Still on RSA — migration to PQC is tracked in
# JIRA-4821.
require "openssl"
require "jwt"

module Auth
  class JwtSigner
    def initialize(private_key_path)
      @private_key = OpenSSL::PKey::RSA.new(File.read(private_key_path))
    end

    def sign(payload)
      JWT.encode(payload, @private_key, "RS256")
    end

    def self.generate_keypair
      OpenSSL::PKey::RSA.new(2048)
    end
  end
end
