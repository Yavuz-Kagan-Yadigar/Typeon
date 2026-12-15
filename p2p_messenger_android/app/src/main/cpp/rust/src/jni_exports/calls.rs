//! JNI: call controls (mute-all, screen share), call history,
//! and the power / update / auto-download prefs setters.

use super::*;

/// Toggle host mute-all (`CallAction::MuteAll`). `false` when not the host,
/// no such call, or the core panicked.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callMuteAll<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, call_id: JString<'local>) -> jboolean {
    let id: String = jstr(&mut env, &call_id).unwrap_or_default();
    let result = catch_panic(move || {
        let _guard = RUNTIME.enter();
        let mut core = core_lock();
        core.send_mute_all(&id).map_err(|e| error!("send_mute_all failed: {}", e)).is_ok()
    });
    result.unwrap_or(false) as jboolean
}

/// Local screen-share toggle for the current call. `false` when there is no
/// call or the core panicked.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callSetScreenShare<'local>(mut _env: JNIEnv<'local>, _class: JClass<'local>, sharing: jboolean) -> jboolean {
    let sharing = sharing != 0;
    let result = catch_panic(move || {
        let _guard = RUNTIME.enter();
        let mut core = core_lock();
        core.set_call_screen_share(sharing).map_err(|e| error!("set_call_screen_share failed: {}", e)).is_ok()
    });
    result.unwrap_or(false) as jboolean
}

/// All chats' call history, newest first (see `call_history_all_json`). On a panic, `[]`.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callHistoryAll<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>) -> jstring {
    let out = catch_panic(|| core_lock_read().call_history_all_json()).unwrap_or_else(|e| {
        error!("call_history_all_json panicked: {}", e);
        "[]".to_string()
    });
    safe_new_jstring(&mut env, out)
}

/// Stores the update prefs in meta (`update_over_tor` / `update_wifi_only`).
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_setUpdatePrefs<'local>(mut _env: JNIEnv<'local>, _class: JClass<'local>, over_tor: jboolean, wifi_only: jboolean) {
    let over_tor = over_tor != 0;
    let wifi_only = wifi_only != 0;
    let _ = catch_panic(move || core_lock().set_update_prefs(over_tor, wifi_only));
}

/// Stores the auto-download prefs in meta (`autodl_wifi_*` / `autodl_data_*`,
/// `autodl_max_mb`; 0 = unlimited).
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_setAutodownloadPrefs<'local>(mut _env: JNIEnv<'local>, _class: JClass<'local>, wifi_media: jboolean, wifi_voice: jboolean, wifi_file: jboolean, data_media: jboolean, data_voice: jboolean, data_file: jboolean, max_mb: jni::sys::jint) {
    let flags = (wifi_media != 0, wifi_voice != 0, wifi_file != 0, data_media != 0, data_voice != 0, data_file != 0);
    let max_mb = max_mb.max(0) as u64;
    let _ = catch_panic(move || core_lock().set_autodownload_prefs(flags.0, flags.1, flags.2, flags.3, flags.4, flags.5, max_mb));
}
