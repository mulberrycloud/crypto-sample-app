package com.ledgerly.wallet

import java.security.KeyPairGenerator
import java.security.MessageDigest
import javax.crypto.Cipher

/*
 * Android wallet key storage. Ported from the old Java implementation in
 * 2021 — still on the same JCA algorithm choices, hasn't been revisited
 * since.
 */
class WalletKeyStore {

    fun generateDeviceKeyPair() = KeyPairGenerator.getInstance("EC").genKeyPair()

    fun legacyTransactionChecksum(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(data)

    // Older point-of-sale hardware in the field only speaks DESede.
    fun decryptPosToken(token: ByteArray, key: javax.crypto.SecretKey, iv: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding")
        cipher.init(Cipher.DECRYPT_MODE, key, javax.crypto.spec.IvParameterSpec(iv))
        return cipher.doFinal(token)
    }
}
