//! Offline voice-message transcription with whisper.cpp (the desktop twin of
//! Android `util/Transcriber.kt`). Audio is decoded with GStreamer to 16 kHz
//! mono and never leaves the machine; only the model is downloaded, once,
//! through the core (over Tor, or straight from Hugging Face with the user's
//! switch off). Transcripts are sealed with the vault-derived local key.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;
use sha2::{Digest, Sha256};
use whisper_rs::{FullParams, SamplingStrategy, WhisperContext, WhisperContextParameters};

pub struct Model {
    pub id: &'static str,
    pub file: &'static str,
    pub size: u64,
    pub sha256: &'static str,
}

/// Same pinned files as Android.
pub const MODELS: [Model; 3] = [
    Model {
        id: "fast",
        file: "ggml-base-q5_1.bin",
        size: 59_707_625,
        sha256: "422f1ae452ade6f30a004d7e5c6a43195e4433bc370bf23fac9cc591f01a8898",
    },
    Model {
        id: "balanced",
        file: "ggml-small-q5_1.bin",
        size: 190_085_487,
        sha256: "ae85e4a935d7a567bd102fe55afc16bb595bdb618e11b2fc7591bc08120411bb",
    },
    Model {
        id: "accurate",
        file: "ggml-large-v3-turbo-q5_0.bin",
        size: 574_041_195,
        sha256: "394221709cd5ad1f40c46e6031ca61bce88931e6e088c188294c6d5a55ffa7e2",
    },
];

pub const CUSTOM: &str = "custom";
const BASE_URL: &str = "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/";
/// 30 minutes of 16 kHz audio.
const MAX_SAMPLES: usize = 16_000 * 60 * 30;

pub fn model(id: &str) -> Option<&'static Model> {
    MODELS.iter().find(|m| m.id == id)
}

pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("stt-models")
}

pub fn file_for(data_dir: &Path, id: &str) -> PathBuf {
    dir(data_dir).join(model(id).map(|m| m.file).unwrap_or("custom.bin"))
}

pub fn installed(data_dir: &Path, id: &str) -> bool {
    let len = std::fs::metadata(file_for(data_dir, id)).map(|m| m.len()).unwrap_or(0);
    match model(id) {
        Some(m) => len == m.size,
        None => id == CUSTOM && len > 0,
    }
}

/// The builds use AVX2/FMA/F16C (see `.cargo/config.toml`); older x86 CPUs would crash in ggml.
pub fn cpu_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
            && std::arch::is_x86_feature_detected!("f16c")
    }
    #[cfg(target_arch = "aarch64")]
    {
        true
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Blocking: downloads `model` into the models folder, checked against its pinned hash.
pub fn download(data_dir: &Path, model: &Model, over_tor: bool) -> Result<(), String> {
    std::fs::create_dir_all(dir(data_dir)).map_err(|e| e.to_string())?;
    let dest = file_for(data_dir, model.id);
    p2p_messenger::update::download_model_blocking(
        &format!("{BASE_URL}{}", model.file),
        model.sha256,
        model.size,
        &dest.to_string_lossy(),
        over_tor,
    )
}

pub fn downloaded() -> u64 {
    p2p_messenger::update::model_download_progress()
}

pub fn cancel_download() {
    p2p_messenger::update::cancel_model_download();
}

/// Copies a user-picked ggml model in as the custom model.
pub fn import(data_dir: &Path, src: &Path) -> Result<(), String> {
    let mut magic = [0u8; 4];
    std::io::Read::read_exact(&mut std::fs::File::open(src).map_err(|e| e.to_string())?, &mut magic)
        .map_err(|e| e.to_string())?;
    // "ggml" written little-endian, as whisper.cpp model files start. whisper.cpp
    // cannot load GGUF; the caller shows its own message for "gguf".
    if &magic == b"GGUF" {
        return Err("gguf".into());
    }
    if magic != [0x6c, 0x6d, 0x67, 0x67] {
        return Err("not a ggml model".into());
    }
    std::fs::create_dir_all(dir(data_dir)).map_err(|e| e.to_string())?;
    let dest = file_for(data_dir, CUSTOM);
    // A temp name of its own per import: two imports at once must not rename each other's half copy in.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp = dest.with_extension(format!("{}.{nanos}.tmp", std::process::id()));
    std::fs::copy(src, &tmp).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

/// Deletes one model and any partial download of it (`<file>.part*`); returns the bytes freed.
pub fn remove(data_dir: &Path, id: &str) -> u64 {
    let file = file_for(data_dir, id);
    let name = file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let mut freed = 0;
    for entry in std::fs::read_dir(dir(data_dir)).into_iter().flatten().flatten() {
        let entry_name = entry.file_name().to_string_lossy().to_string();
        if entry_name == name || entry_name.starts_with(&format!("{name}.part")) {
            freed += entry.metadata().map(|m| m.len()).unwrap_or(0);
            let _ = std::fs::remove_file(entry.path());
        }
    }
    freed
}

// --- audio ---

/// Decodes any audio file GStreamer can play to 16 kHz mono f32 (at most 30 minutes).
pub fn decode(path: &str) -> Result<Vec<f32>, String> {
    gst::init().map_err(|e| e.to_string())?;
    let pipeline = gst::parse::launch(
        "filesrc name=src ! decodebin ! audioconvert ! audioresample ! \
         audio/x-raw,format=F32LE,channels=1,rate=16000 ! appsink name=sink sync=false",
    )
    .map_err(|e| e.to_string())?
    .downcast::<gst::Pipeline>()
    .map_err(|_| "not a pipeline".to_string())?;
    pipeline.by_name("src").ok_or("no source")?.set_property("location", path);
    let sink = pipeline
        .by_name("sink")
        .ok_or("no sink")?
        .downcast::<gst_app::AppSink>()
        .map_err(|_| "not an appsink".to_string())?;
    pipeline.set_state(gst::State::Playing).map_err(|e| e.to_string())?;
    let mut pcm = Vec::new();
    // pull_sample fails at end of stream and on errors; the bus says which.
    while let Ok(sample) = sink.pull_sample() {
        if let Some(map) = sample.buffer().and_then(|b| b.map_readable().ok()) {
            pcm.extend(map.chunks_exact(4).map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]])));
        }
        if pcm.len() >= MAX_SAMPLES {
            pcm.truncate(MAX_SAMPLES);
            break;
        }
    }
    let error = pipeline.bus().and_then(|bus| bus.pop_filtered(&[gst::MessageType::Error])).and_then(|m| match m.view() {
        gst::MessageView::Error(e) => Some(e.error().to_string()),
        _ => None,
    });
    let _ = pipeline.set_state(gst::State::Null);
    match error {
        Some(e) if pcm.is_empty() => Err(e),
        _ if pcm.is_empty() => Err("no audio".into()),
        _ => Ok(pcm),
    }
}

// --- engine ---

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

pub fn progress() -> i32 {
    PROGRESS.load(Ordering::Relaxed)
}

pub fn cancel() {
    CANCEL.store(true, Ordering::Relaxed);
}

pub fn cancelled() -> bool {
    CANCEL.load(Ordering::Relaxed)
}

/// Resets the cancel flag and progress; call before [`decode`] so a cancel during decoding counts.
pub fn begin() {
    CANCEL.store(false, Ordering::Relaxed);
    PROGRESS.store(0, Ordering::Relaxed);
}

/// `lang`: a Whisper language code or "auto". The model is loaded per call and freed after.
pub fn transcribe(model: &Path, pcm: &[f32], lang: &str) -> Result<String, String> {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 8) as i32;
    let ctx = WhisperContext::new_with_params(model, WhisperContextParameters::default())
        .map_err(|e| format!("model: {e}"))?;
    if cancelled() {
        return Err("cancelled".into());
    }
    let mut state = ctx.create_state().map_err(|e| format!("state: {e}"))?;
    let mut params = FullParams::new(SamplingStrategy::Greedy { best_of: 1 });
    params.set_n_threads(threads);
    params.set_translate(false);
    params.set_no_timestamps(true);
    params.set_print_progress(false);
    params.set_print_realtime(false);
    params.set_print_special(false);
    params.set_print_timestamps(false);
    params.set_language(Some(lang));
    // SAFETY: both callbacks only touch statics; user data is unused.
    unsafe {
        params.set_progress_callback(Some(on_progress));
        params.set_abort_callback(Some(on_abort));
    }
    state.full(params, pcm).map_err(|e| if cancelled() { "cancelled".to_string() } else { format!("decode: {e}") })?;
    if cancelled() {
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

/// Whisper writes non-speech as tags ("[Music]", "(wind)", "[BLANK_AUDIO]"): only those means no speech.
pub fn is_speech(text: &str) -> bool {
    let mut close: Option<char> = None;
    for c in text.chars() {
        match close {
            Some(end) if c == end => close = None,
            Some(_) => {}
            None => match c {
                '[' => close = Some(']'),
                '(' => close = Some(')'),
                '*' => close = Some('*'),
                c if c.is_alphanumeric() => return true,
                _ => {}
            },
        }
    }
    false
}

// --- stored transcripts ---

fn transcript_path(data_dir: &Path, file_id: &str) -> PathBuf {
    let name = hex::encode(Sha256::digest(file_id.as_bytes()));
    data_dir.join("transcripts").join(name)
}

pub fn read_transcript(data_dir: &Path, file_id: &str) -> Option<String> {
    let raw = std::fs::read(transcript_path(data_dir, file_id)).ok()?;
    String::from_utf8(crate::secrets::open_local(&raw).ok()?).ok()
}

pub fn delete_transcript(data_dir: &Path, file_id: &str) {
    let _ = std::fs::remove_file(transcript_path(data_dir, file_id));
}

pub fn save_transcript(data_dir: &Path, file_id: &str, text: &str) -> Result<(), String> {
    let path = transcript_path(data_dir, file_id);
    let dir = path.parent().unwrap_or(data_dir);
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    crate::util::set_mode(dir, 0o700).map_err(|e| e.to_string())?;
    crate::secrets::write_private(&path, &crate::secrets::seal_local(text.as_bytes())?)
}

#[cfg(test)]
mod tests {
    use super::is_speech;

    #[test]
    fn tags_only_is_no_speech() {
        assert!(!is_speech("[Music]"));
        assert!(!is_speech(" (wind) [BLANK_AUDIO] *laughs* "));
        assert!(is_speech("[Music] hello"));
        assert!(is_speech("Merhaba, nasılsın?"));
    }

    #[test]
    fn remove_and_gguf_import() {
        let data = std::env::temp_dir().join(format!("typeon-stt-test-{}", std::process::id()));
        let models = super::dir(&data);
        std::fs::create_dir_all(&models).unwrap();
        for name in ["ggml-base-q5_1.bin", "ggml-base-q5_1.bin.part0", "ggml-base-q5_1.bin.part", "ggml-small-q5_1.bin"] {
            std::fs::write(models.join(name), b"1234").unwrap();
        }
        assert_eq!(super::remove(&data, "fast"), 12);
        assert!(models.join("ggml-small-q5_1.bin").exists());
        assert_eq!(std::fs::read_dir(&models).unwrap().count(), 1);
        let gguf = data.join("m.gguf");
        std::fs::write(&gguf, b"GGUF\x03\0\0\0").unwrap();
        assert_eq!(super::import(&data, &gguf).unwrap_err(), "gguf");
        std::fs::remove_dir_all(&data).unwrap();
    }

    /// Direct (non-Tor) download through the core: `STT_TEST_DIR=<folder> cargo test stt -- --ignored`.
    #[test]
    #[ignore]
    fn download_direct() {
        let dir = std::path::PathBuf::from(std::env::var("STT_TEST_DIR").expect("STT_TEST_DIR"));
        let started = std::time::Instant::now();
        super::download(&dir, super::model("balanced").unwrap(), false).expect("download");
        println!("downloaded in {:?}", started.elapsed());
        assert!(super::installed(&dir, "balanced"));
    }

    /// Real decode + transcription: `STT_TEST_MODEL=<ggml .bin> STT_TEST_AUDIO=<file> cargo test stt -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn transcribe_file() {
        let model = std::env::var("STT_TEST_MODEL").expect("STT_TEST_MODEL");
        let audio = std::env::var("STT_TEST_AUDIO").expect("STT_TEST_AUDIO");
        let started = std::time::Instant::now();
        let pcm = super::decode(&audio).expect("decode");
        println!("decoded {:.1} s of audio in {:?}", pcm.len() as f64 / 16_000.0, started.elapsed());
        let started = std::time::Instant::now();
        super::begin();
        let text = super::transcribe(std::path::Path::new(&model), &pcm, "auto").expect("transcribe");
        println!("transcribed in {:?}: {text}", started.elapsed());
        assert!(is_speech(&text));
    }
}
