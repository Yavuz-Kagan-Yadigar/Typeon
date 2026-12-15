//! JNI wrapper around whisper.cpp for `com.p2p.messenger.util.SttNative`.
//! One transcription at a time. The model is loaded per call and freed after,
//! so a messenger process does not hold hundreds of MB while idle.

use jni::objects::{JClass, JFloatArray, JString};
use jni::sys::{jint, jstring};
use jni::JNIEnv;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Mutex;
use whisper_rs::{FullParams, SamplingStrategy, WhisperContext, WhisperContextParameters};

static BUSY: Mutex<()> = Mutex::new(());
static CANCEL: AtomicBool = AtomicBool::new(false);
static PROGRESS: AtomicI32 = AtomicI32::new(0);

unsafe extern "C" fn on_progress(
    _: *mut whisper_rs::WhisperSysContext,
    _: *mut whisper_rs::WhisperSysState,
    progress: i32,
    _: *mut c_void,
) {
    PROGRESS.store(progress.clamp(0, 100), Ordering::Relaxed);
}

unsafe extern "C" fn on_abort(_: *mut c_void) -> bool {
    CANCEL.load(Ordering::Relaxed)
}

/// `pcm`: 16 kHz mono f32. `lang`: a Whisper language code, or "" to detect it.
/// Returns the text, or "Error: ..." (also "Error: cancelled").
fn run(model: &str, pcm: &[f32], lang: &str, threads: i32) -> Result<String, String> {
    let ctx = WhisperContext::new_with_params(model, WhisperContextParameters::default())
        .map_err(|e| format!("model: {e}"))?;
    if CANCEL.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    let mut state = ctx.create_state().map_err(|e| format!("state: {e}"))?;
    let mut params = FullParams::new(SamplingStrategy::Greedy { best_of: 1 });
    params.set_n_threads(threads.max(1));
    params.set_translate(false);
    params.set_no_timestamps(true);
    params.set_print_progress(false);
    params.set_print_realtime(false);
    params.set_print_special(false);
    params.set_print_timestamps(false);
    params.set_language(Some(if lang.is_empty() { "auto" } else { lang }));
    // SAFETY: both callbacks only touch statics; user data is unused.
    unsafe {
        params.set_progress_callback(Some(on_progress));
        params.set_abort_callback(Some(on_abort));
    }
    state.full(params, pcm).map_err(|e| {
        if CANCEL.load(Ordering::Relaxed) { "cancelled".to_string() } else { format!("decode: {e}") }
    })?;
    if CANCEL.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    let mut text = String::new();
    for seg in state.as_iter() {
        if let Ok(s) = seg.to_str_lossy() {
            text.push_str(&s);
        }
    }
    Ok(text.trim().to_string())
}

fn new_string(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_util_SttNative_transcribe<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    model: JString<'l>,
    pcm: JFloatArray<'l>,
    lang: JString<'l>,
    threads: jint,
) -> jstring {
    let model: String = match env.get_string(&model) { Ok(s) => s.into(), Err(_) => return new_string(&mut env, "Error: bad model path") };
    let lang: String = match env.get_string(&lang) { Ok(s) => s.into(), Err(_) => String::new() };
    let len = env.get_array_length(&pcm).unwrap_or(0).max(0) as usize;
    if len == 0 {
        return new_string(&mut env, "Error: no audio");
    }
    let mut samples = vec![0f32; len];
    if env.get_float_array_region(&pcm, 0, &mut samples).is_err() {
        return new_string(&mut env, "Error: bad audio");
    }
    let _guard = BUSY.lock().unwrap_or_else(|p| p.into_inner());
    CANCEL.store(false, Ordering::Relaxed);
    PROGRESS.store(0, Ordering::Relaxed);
    let out = match std::panic::catch_unwind(|| run(&model, &samples, &lang, threads)) {
        Ok(Ok(text)) => text,
        Ok(Err(e)) => format!("Error: {e}"),
        Err(_) => "Error: engine panic".to_string(),
    };
    new_string(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_util_SttNative_progress(_env: JNIEnv, _class: JClass) -> jint {
    PROGRESS.load(Ordering::Relaxed)
}

#[no_mangle]
pub extern "system" fn Java_com_p2p_messenger_util_SttNative_cancel(_env: JNIEnv, _class: JClass) {
    CANCEL.store(true, Ordering::Relaxed);
}
