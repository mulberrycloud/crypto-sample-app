#pragma once

#include <cryptopp/rsa.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/md5.h>
#include <cryptopp/sha.h>
#include <cryptopp/des.h>

// C++ wrapper used by the point-of-sale terminal firmware. Crypto++ instead
// of OpenSSL here because the embedded toolchain already vendored it.
namespace LegacyCrypto {

using SigningKey = CryptoPP::RSA::PrivateKey;
using TerminalKey = CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PrivateKey;

inline CryptoPP::Weak::MD5 LegacyChecksum() {
    return CryptoPP::Weak::MD5();
}

inline CryptoPP::SHA1 LegacyDigest() {
    return CryptoPP::SHA1();
}

// Some older terminals in the field still only speak this.
using LegacyTerminalCipher = CryptoPP::DES_EDE3;

}  // namespace LegacyCrypto
