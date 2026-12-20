package com.cybershield.domain.online

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * End-to-end encryption for cloud backup. A random recovery code shown to the user is the only
 * secret. From it the phone derives (HKDF-SHA256) an AES-256-GCM key, a backup id and an access token.
 * The server stores ciphertext under the id and never sees the code or the key.
 */
object BackupCrypto {

    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32
    private const val CODE_BYTES = 20 // 160 bits -> 32 characters
    private const val VERSION: Byte = 1
    private val SALT = "cybershield-backup-v1".toByteArray()
    private val random = SecureRandom()

    data class Keys(val backupId: String, val accessToken: String, val encryptionKey: ByteArray)

    fun newRecoveryCode(): String {
        val bytes = ByteArray(CODE_BYTES).also(random::nextBytes)
        return format(encodeBase32(bytes))
    }

    /** Accepts the code with or without dashes, spaces or lowercase letters. Returns null if malformed. */
    fun normalizeCode(input: String): String? {
        val cleaned = input.uppercase().filter { it.isLetterOrDigit() }
            .replace('O', '0').replace('I', '1').replace('L', '1')
        return if (cleaned.length == 32 && cleaned.all { it in ALPHABET }) format(cleaned) else null
    }

    fun deriveKeys(recoveryCode: String): Keys {
        val normalized = requireNotNull(normalizeCode(recoveryCode)) { "Invalid recovery code" }
        val ikm = decodeBase32(normalized.replace("-", ""))
        val prk = hmac(SALT, ikm)
        return Keys(
            backupId = hex(expand(prk, "backup-id", 32)),
            accessToken = hex(expand(prk, "access-token", 32)),
            encryptionKey = expand(prk, "encryption-key", 32),
        )
    }

    fun encrypt(plaintext: ByteArray, key: ByteArray): String {
        val nonce = ByteArray(12).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(byteArrayOf(VERSION))
        val sealed = cipher.doFinal(plaintext)
        return Base64.getEncoder().encodeToString(byteArrayOf(VERSION) + nonce + sealed)
    }

    /** Throws if the data was tampered with or the key is wrong. */
    fun decrypt(encoded: String, key: ByteArray): ByteArray {
        val data = Base64.getDecoder().decode(encoded)
        require(data.size > 29 && data[0] == VERSION) { "Unsupported backup format" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, data.copyOfRange(1, 13)))
        cipher.updateAAD(byteArrayOf(VERSION))
        return cipher.doFinal(data.copyOfRange(13, data.size))
    }

    private fun format(code: String) = code.chunked(4).joinToString("-")

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)

    private fun expand(prk: ByteArray, info: String, length: Int): ByteArray {
        val output = ArrayList<Byte>()
        var previous = ByteArray(0)
        var counter = 1
        while (output.size < length) {
            previous = hmac(prk, previous + info.toByteArray() + byteArrayOf(counter.toByte()))
            output.addAll(previous.toList())
            counter++
        }
        return output.take(length).toByteArray()
    }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun encodeBase32(bytes: ByteArray): String = buildString {
        var buffer = 0
        var bits = 0
        for (b in bytes) {
            buffer = (buffer shl 8) or (b.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                append(ALPHABET[(buffer shr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) append(ALPHABET[(buffer shl (5 - bits)) and 31])
    }

    private fun decodeBase32(text: String): ByteArray {
        val out = ArrayList<Byte>()
        var buffer = 0
        var bits = 0
        for (c in text) {
            buffer = (buffer shl 5) or ALPHABET.indexOf(c)
            bits += 5
            if (bits >= 8) {
                out.add(((buffer shr (bits - 8)) and 0xff).toByte())
                bits -= 8
            }
        }
        return out.toByteArray()
    }
}
