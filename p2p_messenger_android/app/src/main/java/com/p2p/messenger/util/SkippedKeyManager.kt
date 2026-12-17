package com.p2p.messenger.util

import android.content.Context
import com.p2p.messenger.P2PLib
import java.io.File
import java.security.SecureRandom

/**
 * Manages the key that keeps the skipped-message-key cache (the Double Ratchet's support for out-of-order and late messages) persisted on disk, encrypted.
 * Unlike `MessageHistoryManager`, this key is ALWAYS loaded, regardless of node mode. It is a mechanism needed for messaging reliability, not an optional archive.
 *
 * The key lifecycle follows the same pattern (consistent with IdentityManager and MessageHistoryManager): a random 256-bit data key is generated, encrypted with
 * a SEPARATE wrap key in the Keystore (ALIAS_SKIPPED_KEYS), and written to disk. On every start it is decrypted and loaded into Rust. A plaintext key never
 * exists on disk.
 */
object SkippedKeyManager {
    private const val TAG = "SkippedKeyManager"
    // A key file that exists but cannot be decrypted is never regenerated: a new key would make the old data unreadable.
    // A new key is generated only when the file does not exist.

    private const val KEY_FILENAME = "skipped_key_enc.enc"

    // The stored master key is never used directly for two purposes. Each use
    // gets its own key via HMAC-SHA256(master, label):
    //  - DB_LABEL:      the SQLCipher database key
    //  - SKIPPED_LABEL: the skipped-message-key cache encryption key
    // Existing databases were encrypted with the raw master key. openDatabase
    // tries the derived DB key first and falls back to the legacy raw key;
    // a legacy-opened DB is then migrated in place (owner decision): Rust
    // rekeys the SQLCipher DB to the derived DB key and re-seals every local
    // blob to the derived skipped-cache key, atomically enough that any
    // failure leaves the DB openable by the legacy key (see P2PCore.rekey_with).
    // Until the P2PLib.rekeyDatabase JNI wiring lands, that call is guarded
    // (UnsatisfiedLinkError) and the legacy DB simply keeps opening as before.
    private const val DB_LABEL = "typeon-skipped-master-db-v1"
    private const val SKIPPED_LABEL = "typeon-skipped-master-skipped-v1"

    /** True when the open DB used the legacy raw master key (see above). */
    @Volatile private var legacyDb = false

    private fun derive(master: ByteArray, label: String): ByteArray {
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(master, "HmacSHA256"))
        return mac.doFinal(label.toByteArray(Charsets.UTF_8))
    }

    /** Must be called every time the app starts (after initDatabase), regardless of node mode. */
    @Synchronized
    fun ensureLoaded(context: Context) {
        val master = loadOrCreate(context.filesDir)
        if (master == null) {
            // Unreadable key, or a first key that could not be stored.
            KeystoreCrypto.reportKeyFailure(context)
            return
        }
        // Legacy DB => legacy raw key for the skipped cache too, so the
        // existing cache stays readable. Fresh/derived DB => derived key.
        val cacheKey = if (legacyDb) master else derive(master, SKIPPED_LABEL)
        try {
            P2PLib.setSkippedKeyEncryptionKey(cacheKey)
        } finally {
            if (cacheKey !== master) cacheKey.fill(0)
            master.fill(0)
        }
    }

    /** The database is encrypted under a key derived from the stored master,
     *  so it is needed before the database opens. Only through
     *  [P2PLib.initDatabase]. Same lock as [ensureLoaded]: two first starts
     *  must not make two keys. */
    @Synchronized
    fun openDatabase(filesDir: File): Boolean {
        val master = loadOrCreate(filesDir) ?: return false
        var dbKey: ByteArray? = null
        var skippedKey: ByteArray? = null
        try {
            dbKey = derive(master, DB_LABEL)
            if (P2PLib.initDatabaseKeyed(filesDir.absolutePath, dbKey)) {
                legacyDb = false
                // Crash-window recovery: a kill between PRAGMA rekey and the
                // re-seal leaves this DB openable on the derived key but with
                // blobs still sealed under the legacy master. Rust finishes
                // the re-seal iff the pending flag is set; failures are logged
                // and retried next start (the flag stays set), never fatal here.
                try {
                    val skippedKey2 = derive(master, SKIPPED_LABEL)
                    try {
                        P2PLib.completePendingRekey(master, skippedKey2)
                    } finally {
                        skippedKey2.fill(0)
                    }
                } catch (e: Throwable) {
                    com.p2p.messenger.util.Log.e(TAG, "completing interrupted rekey failed; will retry next start", e)
                }
                return true
            }
            // Legacy fallback: a DB written before key separation opens with
            // the raw master. A failed derived open leaves no DB handle in
            // Rust (init_db only stores the connection on success), so this
            // second attempt is safe.
            com.p2p.messenger.util.Log.w(TAG, "derived DB key rejected; falling back to legacy raw key (rekey migration)")
            if (!P2PLib.initDatabaseKeyed(filesDir.absolutePath, master)) return false
            // Legacy DB is open. Migrate it now, before ensureLoaded installs
            // the skipped-cache key: Rust rekeys the DB to the derived DB key
            // and re-seals every local blob to the derived skipped key; any
            // failure leaves the DB openable by the legacy key. Guarded until
            // the P2PLib.rekeyDatabase JNI wiring exists: without it the DB
            // just keeps opening with the legacy keys (legacyDb stays true).
            legacyDb = true
            skippedKey = derive(master, SKIPPED_LABEL)
            val migrated = try {
                P2PLib.rekeyDatabase(master, dbKey!!, skippedKey!!)
            } catch (e: UnsatisfiedLinkError) {
                com.p2p.messenger.util.Log.w(TAG, "rekeyDatabase JNI not wired yet; legacy DB unchanged")
                false
            } catch (e: Exception) {
                com.p2p.messenger.util.Log.e(TAG, "rekey migration failed; legacy DB unchanged", e)
                false
            }
            if (migrated) legacyDb = false
            return true
        } finally {
            dbKey?.fill(0)
            skippedKey?.fill(0)
            master.fill(0)
        }
    }

    /** `null`: the key file could not be read or decrypted (it is never made
     *  again then), or a first key could not be stored. */
    private fun loadOrCreate(filesDir: File): ByteArray? {
        val file = File(filesDir, KEY_FILENAME)
        if (file.exists()) {
            return try {
                KeystoreCrypto.decrypt(file.readBytes(), KeystoreCrypto.ALIAS_SKIPPED_KEYS)
            } catch (e: Exception) {
                com.p2p.messenger.util.Log.e(TAG, "Key could not be decrypted, NOT REGENERATING", e)
                null
            }
        }
        val dataKey = ByteArray(32)
        SecureRandom().nextBytes(dataKey)
        return try {
            file.writeBytesAtomic(KeystoreCrypto.encrypt(dataKey, KeystoreCrypto.ALIAS_SKIPPED_KEYS))
            dataKey
        } catch (e: Exception) {
            // Keystore or disk failure: this runs on unguarded start-up
            // paths and took the process down before the network started.
            com.p2p.messenger.util.Log.e(TAG, "Key generation failed", e)
            dataKey.fill(0)
            null
        }
    }
}
