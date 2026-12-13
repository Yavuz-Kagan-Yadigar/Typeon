//! JNI: cryptographic vault lock — wipe the device secrets the core holds.

use super::*;

/// Cryptographic lock: zeroizes and drops the secret keys `loadSecretBundle`
/// installed in the core (`P2PCore::lock_secrets`), so no signing, handshake
/// or prekey use is possible until Kotlin reloads the bundle after the next
/// password unlock. Returns true when the core now holds no device secrets.
/// Does not close the DB or clear ratchet sessions (see `lock_secrets`).
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_lockVault<'local>(_env: JNIEnv<'local>, _class: JClass<'local>) -> jboolean {
    let result = catch_panic(|| {
        let mut core = core_lock();
        core.lock_secrets()
    });
    match result {
        Ok(locked) => locked as jboolean,
        Err(e) => { error!("lockVault panicked: {}", e); false as jboolean }
    }
}

/// Finishes a rekey interrupted by a crash between `PRAGMA rekey` and the
/// re-seal (see `P2PCore::complete_pending_rekey`): the DB already opened on
/// the derived key, so only the legacy-sealed blobs still need resealing
/// from `master` to `skippedKey`. Returns true when a pending rekey was
/// completed; false when none was pending or on any error (logged; the
/// pending flag stays set so the next start retries). Both keys must be
/// exactly 32 bytes.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_completePendingRekey<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, master: JByteArray<'local>, skipped_key: JByteArray<'local>) -> jboolean {
    let copy32 = |env: &mut JNIEnv<'local>, data: &JByteArray<'local>| -> Option<zeroize::Zeroizing<[u8; 32]>> {
        let raw = zeroize::Zeroizing::new(jbytearray_to_vec(env, data));
        <[u8; 32]>::try_from(raw.as_slice()).ok().map(zeroize::Zeroizing::new)
    };
    let (Some(old), Some(skipped)) = (copy32(&mut env, &master), copy32(&mut env, &skipped_key)) else {
        return false as jboolean;
    };
    let result = catch_panic(move || {
        let _guard = RUNTIME.enter();
        let mut core = core_lock();
        core.complete_pending_rekey(old.as_slice(), skipped.as_slice())
    });
    match result {
        Ok(Ok(completed)) => completed as jboolean,
        Ok(Err(e)) => { error!("completePendingRekey failed: {}", e); false as jboolean }
        Err(e) => { error!("completePendingRekey panicked: {}", e); false as jboolean }
    }
}
