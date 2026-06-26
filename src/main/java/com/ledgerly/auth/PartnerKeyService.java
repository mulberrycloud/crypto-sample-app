package com.ledgerly.auth;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;

/**
 * Generates and verifies partner integration keys for the legacy admin
 * console. The mobile SDK has already moved to PQC (see
 * lib/crypto/pqc_migration.rb in the Ruby API) — this Java service backing
 * the older partner portal hasn't been migrated yet.
 */
public class PartnerKeyService {

    public KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    public KeyPair generateEcKeyPair() throws Exception {
        // Used for webhook signing on the partner portal.
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        return generator.generateKeyPair();
    }

    public byte[] signWebhookPayload(byte[] payload, java.security.PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(key);
        signature.update(payload);
        return signature.sign();
    }

    public byte[] decryptLegacyTerminalToken(byte[] token, javax.crypto.SecretKey key, byte[] iv) throws Exception {
        // A handful of older payment terminals still negotiate DESede.
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, key, new javax.crypto.spec.IvParameterSpec(iv));
        return cipher.doFinal(token);
    }

    public byte[] legacyChecksum(byte[] data) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return digest.digest(data);
    }
}
