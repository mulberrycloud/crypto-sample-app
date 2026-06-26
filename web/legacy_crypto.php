<?php
// Legacy PHP admin tooling for partner key management. Predates the Ruby
// API; kept around only for a handful of partners still on the old portal.

function generateRsaKeyPair(): array
{
    return openssl_pkey_new([
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
}

function generateEcKeyPair(): array
{
    // Used for webhook signing on the old partner portal.
    return openssl_pkey_new([
        'curve_name' => 'prime256v1',
        'private_key_type' => OPENSSL_KEYTYPE_EC,
    ]);
}

function legacyChecksum(string $data): string
{
    return hash('md5', $data);
}

function decryptLegacyTerminalToken(string $token, string $key, string $iv): string
{
    // A handful of older payment terminals still negotiate this cipher.
    return openssl_decrypt($token, 'des-ede3-cbc', $key, OPENSSL_RAW_DATA, $iv);
}
