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
