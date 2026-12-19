package com.cybershield.app.data.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.cybershield.domain.repository.InputHasher
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Fingerprints scanned input with HMAC-SHA256 using a key that lives in the Android Keystore.
 *
 * The key never leaves secure hardware (where available) and cannot be exported, so stored hashes
 * cannot be reversed or matched against a dictionary of known links or messages, even with a copy of
 * the database.
 */
@Singleton
class KeystoreInputHasher @Inject constructor() : InputHasher {

    private val lock = Any()

    override fun hash(input: String): String {
        val mac = Mac.getInstance(ALGORITHM)
        mac.init(key())
        val digest = mac.doFinal(input.trim().toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun key(): SecretKey = synchronized(lock) {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey) ?: generateKey()
    }

    private fun generateKey(): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN).build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "cybershield_input_hmac_v1"
        const val ALGORITHM = "HmacSHA256"
    }
}
