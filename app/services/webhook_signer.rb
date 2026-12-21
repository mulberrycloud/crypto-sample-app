require "openssl"

# Signs outgoing partner webhooks so partners can verify them.
class WebhookSigner
  def initialize(secret)
    @secret = secret
  end

  def signature(body)
    Digest::SHA1.hexdigest(@secret + body)
  end

  def partner_key
    @partner_key ||= OpenSSL::PKey::RSA.new(2048)
  end
end
