#import <CommonCrypto/CommonDigest.h>
#import <Security/Security.h>

// Objective-C bridge used by the parts of the iOS app that haven't been
// ported to the Swift CryptoKit code in CardVaultKeys.swift yet — mostly
// the legacy card-art cache and an old partner SDK integration.

@implementation LegacyCrypto

- (NSData *)legacyAssetChecksum:(NSData *)data {
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(data.bytes, (CC_LONG)data.length, digest);
    return [NSData dataWithBytes:digest length:CC_MD5_DIGEST_LENGTH];
}

- (NSData *)legacyPartnerFingerprint:(NSData *)data {
    unsigned char digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(data.bytes, (CC_LONG)data.length, digest);
    return [NSData dataWithBytes:digest length:CC_SHA1_DIGEST_LENGTH];
}

- (SecKeyRef)generatePartnerSigningKey {
    // Old partner SDK still expects an RSA key for its handshake.
    NSDictionary *attrs = @{
        (id)kSecAttrKeyType: (id)kSecAttrKeyTypeRSA,
        (id)kSecAttrKeySizeInBits: @2048,
    };
    return SecKeyCreateRandomKey((CFDictionaryRef)attrs, NULL);
}

@end
