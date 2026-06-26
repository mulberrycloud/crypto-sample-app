// Encrypts card metadata before it touches our logs. Inherited from the
// 2017 PCI remediation project — nobody wants to touch this file.
const crypto = require("crypto");

const LEGACY_TERMINAL_ALGORITHM = "3DES";

function encryptLegacyCardToken(token, key, iv) {
  // Deprecated by PCI but still supported for a handful of terminals that
  // haven't been upgraded yet.
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv);
  return Buffer.concat([cipher.update(token), cipher.final()]);
}

function signWebhookPayload(payload, privateKey) {
  const sign = crypto.createSign("DSA");
  sign.update(payload);
  return sign.sign(privateKey, "base64");
}

module.exports = { encryptLegacyCardToken, signWebhookPayload };
