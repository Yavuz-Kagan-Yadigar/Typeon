//! JNI: call controls (raise hand, mute-all, screen share), call history,
//! and the power / update / auto-download prefs setters.

use super::*;

/// Raise or lower my hand in a call (`CallAction::RaiseHand`). `false` when
/// there is no such call or the core panicked.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callRaiseHand<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, call_id: JString<'local>, raised: jboolean) -> jboolean {
    let id: String = jstr(&mut env, &call_id).unwrap_or_default();
    let raised = raised != 0;
    let result = catch_panic(move || {
        let _guard = RUNTIME.enter();
        let mut core = core_lock();
        core.send_raise_hand(&id, raised).map_err(|e| error!("send_raise_hand failed: {}", e)).is_ok()
    });
    result.unwrap_or(false) as jboolean
}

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

/// One chat's call history as JSON (`{"chat_key":…,"calls":[…]}`); an unknown
/// chat key yields an empty list. On a panic, an empty list for that key.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_callHistory<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, chat_key: JString<'local>) -> jstring {
    let key: String = jstr(&mut env, &chat_key).unwrap_or_default();
    let result = catch_panic({
        let key = key.clone();
        move || core_lock_read().call_history_json(&key)
    });
    let out = result.unwrap_or_else(|e| {
        error!("call_history_json panicked: {}", e);
        format!("{{\"chat_key\":{},\"calls\":[]}}", serde_json::Value::String(key))
    });
    safe_new_jstring(&mut env, out)
}

/// Validates and stores the power profile in meta (`power_profile`); `false`
/// (storing nothing) for an unknown name or a panic.
#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_P2PLib_setPowerProfile<'local>(mut env: JNIEnv<'local>, _class: JClass<'local>, name: JString<'local>) -> jboolean {
    let profile: String = jstr(&mut env, &name).unwrap_or_default();
    let result = catch_panic(move || core_lock().set_power_profile(&profile));
    result.unwrap_or(false) as jboolean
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
