//! Local preferences — the desktop counterpart of the Android app's
//! SharedPreferences (`P2PService` node/Tor/storage keys, `ReadStatePrefs`,
//! `PinnedChatsPrefs`, `ThemePrefs`). One JSON file, rewritten on change;
//! these are all small, low-frequency settings.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Matches `P2PService.DEFAULT_HISTORY_STORAGE_LIMIT_BYTES`.
pub const DEFAULT_HISTORY_LIMIT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Same bounds as `ThemePrefs` on Android, so the two clients feel identical.
pub const TEXT_SCALE_MIN: f64 = 0.70;
pub const TEXT_SCALE_MAX: f64 = 1.60;
pub const UI_SCALE_MIN: f64 = 0.75;
pub const UI_SCALE_MAX: f64 = 1.30;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// Spec 4.3 node mode — archive live traffic locally and relay for others.
    pub node_mode: bool,
    /// On by default, exactly as on Android: two devices behind CGNAT can
    /// reach each other out of the box. Only takes effect at `start_network`.
    pub tor_enabled: bool,
    /// The user's Snowflake bridge lines; empty = built-in. A fallback (core `tor::set_transport`). Start-time only.
    pub tor_snowflake_bridges: String,
    /// The user's obfs4 bridge lines; empty = built-in. Start-time only.
    pub tor_bridges: String,
    /// Start on the bridge, never try Direct first (core `tor::set_transport` `always`). Start-time only.
    pub tor_always_bridge: bool,
    pub history_storage_limit_bytes: u64,
    /// Conversation id -> last-read epoch ms. Key is the peer device
    /// fingerprint for 1:1, `"group:<id>"` for groups — the same convention
    /// the core uses for `read_state_sync` events.
    pub read_state: HashMap<String, u64>,
    /// Conversation keys pinned to the top of the chat list (identity id /
    /// `"group:<id>"`, same as `archived`).
    pub pinned: HashSet<String>,
    /// Conversation keys (identity id / `"group:<id>"`) archived out of the
    /// chat list; shown again behind the "Show archived" toggle.
    pub archived: HashSet<String>,
    /// Conversation keys manually marked unread (same key form as `archived`).
    pub unread_marks: HashSet<String>,
    /// Identity id -> local nickname shown next to the contact's name.
    pub nicknames: HashMap<String, String>,
    /// Conversation key (identity id / `"group:<id>"` pin key, and also the
    /// fingerprint conversation key) -> mute-until epoch ms; `u64::MAX` is
    /// muted forever. Android's per-chat mute (`ChatListPrefs`), local only.
    pub muted_until: HashMap<String, u64>,
    /// Closing the window hides it (to the tray on Windows, to the
    /// background on Linux) instead of quitting. Default on: the behaviour
    /// the desktop clients have always had.
    pub minimize_to_tray: bool,
    /// UI language code (see `i18n::LANGUAGES`); `None` follows the system.
    pub language: Option<String>,
    /// `None` follows the desktop's light/dark preference.
    pub dark_mode: Option<bool>,
    /// `#rrggbb` seed for the Material 3 palette; `None` uses M3's own
    /// baseline seed. Every other colour role is derived from it.
    pub accent_color: Option<String>,
    /// `#rrggbb` window background override; `None` derives it from the seed.
    /// Container surfaces are stepped off whatever this ends up being.
    pub background_color: Option<String>,
    /// `#rrggbb` text colour override; `None` derives it from the seed.
    pub foreground_color: Option<String>,
    /// Font multiplier, same 0.70–1.60 range as the Android slider.
    pub text_scale: f64,
    /// Overall density multiplier, same 0.75–1.30 range as Android. Applied
    /// through `gtk-xft-dpi`, which is the toolkit's own scaling knob.
    pub ui_scale: f64,
    /// Remembered so the identity is not re-created on every launch when the
    /// user aborts linking halfway.
    pub device_name: String,
    /// True while this device is waiting to be adopted by an existing account.
    /// Set when the user picks "link to an existing device" and cleared once a
    /// primary adopts us — it is what lets a half-finished pairing resume on
    /// the next launch instead of dumping the user into an empty main window.
    /// A device created as its own account never sets it.
    pub awaiting_link: bool,
    /// Absolute path to a chat background image; `None` uses the plain surface.
    pub chat_wallpaper: Option<String>,
    /// CSS font family for the whole app; `None` follows the desktop font.
    pub font_family: Option<String>,
    /// Absolute paths to user-imported .ttf/.otf font files, keyed by a
    /// timestamp-based id. Values store the original file display name so
    /// the settings UI can show "Fira Code" instead of "custom_font_17249…".
    #[serde(default)]
    pub custom_fonts: HashMap<String, String>,
    /// Id of the custom font currently selected by the user; `None` means a
    /// built-in font or the system default is active.
    pub active_custom_font_id: Option<String>,
    /// Settings → Appearance → Accessibility: no animations (`gtk-enable-animations` off).
    pub disable_animations: bool,
    /// Settings → Appearance → Accessibility: pure black/white palette.
    pub high_contrast: bool,
    /// Voice-message transcription: selected model id (`stt::MODELS` or `stt::CUSTOM`).
    pub stt_model: Option<String>,
    /// File name of the imported custom model, for display.
    pub stt_custom_name: Option<String>,
    /// Models download over Tor (default) or straight from Hugging Face.
    pub stt_over_tor: bool,
    /// Transcribe without asking for the language; Whisper detects it.
    pub stt_auto_lang: bool,
    /// Last language picked ("auto" or a Whisper code).
    pub stt_lang: String,
    /// Minutes without input before the idle lock engages; 0 = never.
    pub idle_lock_minutes: u32,

    #[serde(skip)]
    path: PathBuf,
    /// Set by the read-state helpers instead of writing immediately. Marking a
    /// conversation read happens on *every* arriving message, and rewriting
    /// the whole settings file that often is a lot of disk churn for something
    /// nobody misses if it lands a few seconds later. `flush` does the write.
    #[serde(skip)]
    dirty: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            node_mode: false,
            tor_enabled: true,
            tor_snowflake_bridges: String::new(),
            tor_bridges: String::new(),
            tor_always_bridge: false,
            history_storage_limit_bytes: DEFAULT_HISTORY_LIMIT_BYTES,
            read_state: HashMap::new(),
            pinned: HashSet::new(),
            archived: HashSet::new(),
            unread_marks: HashSet::new(),
            nicknames: HashMap::new(),
            muted_until: HashMap::new(),
            minimize_to_tray: true,
            language: None,
            dark_mode: None,
            accent_color: None,
            background_color: None,
            foreground_color: None,
            text_scale: 1.0,
            ui_scale: 1.0,
            device_name: String::new(),
            awaiting_link: false,
            chat_wallpaper: None,
            font_family: None,
            custom_fonts: HashMap::new(),
            active_custom_font_id: None,
            disable_animations: false,
            high_contrast: false,
            stt_model: None,
            stt_custom_name: None,
            stt_over_tor: true,
            stt_auto_lang: false,
            stt_lang: "auto".into(),
            idle_lock_minutes: 10,
            path: PathBuf::new(),
            dirty: false,
        }
    }
}

impl Prefs {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join("settings.json");
        let mut prefs: Prefs = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                // Keep the unreadable file for inspection; defaults would
                // otherwise overwrite it on the next save.
                log::warn!("settings.json unparsable ({e}); using defaults");
                let _ = std::fs::rename(&path, dir.join("settings.json.bad"));
                Prefs::default()
            }),
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    log::warn!("settings.json unreadable ({e}); using defaults");
                }
                Prefs::default()
            }
        };
        // A hand-edited file must not smuggle out-of-range scales in.
        prefs.text_scale = prefs.text_scale.clamp(TEXT_SCALE_MIN, TEXT_SCALE_MAX);
        prefs.ui_scale = prefs.ui_scale.clamp(UI_SCALE_MIN, UI_SCALE_MAX);
        prefs.path = path;
        prefs
    }

    /// Returns whether the file was written.
    pub fn save(&self) -> bool {
        if self.path.as_os_str().is_empty() {
            return false;
        }
        let Ok(text) = serde_json::to_string_pretty(self) else {
            return false;
        };
        // A failed write must not take the app down: the worst case is a
        // setting that does not survive a restart. `write_private` writes an
        // owner-only temp file (unpredictable name, `create_new`) + fsync +
        // rename, so a crash cannot leave a torn file (= silent reset to
        // defaults), and the Tor bridge lines in this file are not left in a
        // predictably-named, world-readable temp file.
        if let Err(e) = crate::secrets::write_private(&self.path, text.as_bytes()) {
            log::warn!("settings.json not saved: {e}");
            return false;
        }
        true
    }

    pub fn is_pinned(&self, conversation_id: &str) -> bool {
        self.pinned.contains(conversation_id)
    }

    pub fn set_pinned(&mut self, conversation_id: &str, pinned: bool) {
        if pinned {
            self.pinned.insert(conversation_id.to_string());
        } else {
            self.pinned.remove(conversation_id);
        }
        self.save();
    }

    pub fn is_archived(&self, key: &str) -> bool {
        self.archived.contains(key)
    }

    pub fn set_archived(&mut self, key: &str, archived: bool) {
        if archived {
            self.archived.insert(key.to_string());
        } else {
            self.archived.remove(key);
        }
        self.save();
    }

    pub fn is_unread_marked(&self, key: &str) -> bool {
        self.unread_marks.contains(key)
    }

    pub fn set_unread_marked(&mut self, key: &str, marked: bool) {
        if marked {
            self.unread_marks.insert(key.to_string());
        } else {
            self.unread_marks.remove(key);
        }
        self.save();
    }

    /// Whether `key` is muted at `now_ms` (any key form the caller has:
    /// pin key, conversation key). An expired mute reads as unmuted.
    pub fn is_muted(&self, key: &str, now_ms: u64) -> bool {
        self.muted_until.get(key).is_some_and(|until| *until > now_ms)
    }

    /// Mute every key form of one chat (identity id, fingerprint, pin key)
    /// until `until_ms` (epoch ms, `u64::MAX` = forever); 0 clears. One save
    /// for the whole set.
    pub fn set_muted_all(&mut self, keys: &[String], until_ms: u64) {
        for key in keys {
            self.mute(key, until_ms);
        }
        self.save();
    }

    fn mute(&mut self, key: &str, until_ms: u64) {
        if until_ms == 0 {
            self.muted_until.remove(key);
        } else {
            self.muted_until.insert(key.to_string(), until_ms);
        }
    }

    pub fn nickname(&self, identity_id: &str) -> Option<&str> {
        self.nicknames
            .get(identity_id)
            .map(String::as_str)
            .filter(|n| !n.is_empty())
    }

    /// An empty nickname clears it. Local display only: never sent out.
    pub fn set_nickname(&mut self, identity_id: &str, nickname: &str) {
        let nickname = nickname.trim();
        if nickname.is_empty() {
            self.nicknames.remove(identity_id);
        } else {
            self.nicknames
                .insert(identity_id.to_string(), nickname.to_string());
        }
        self.save();
    }

    pub fn last_read_at(&self, conversation_id: &str) -> u64 {
        self.read_state.get(conversation_id).copied().unwrap_or(0)
    }

    pub fn mark_read_now(&mut self, conversation_id: &str) {
        self.mark_read_at(conversation_id, crate::util::now_ms());
    }

    /// Writes out anything the read-state helpers deferred. Called on a slow
    /// timer and when the window closes.
    pub fn flush(&mut self) {
        if self.dirty && self.save() {
            self.dirty = false;
        }
    }

    /// Drops read marks and pins of conversations that no longer exist, so
    /// this plaintext file does not keep deleted contacts' fingerprints and
    /// group ids. An empty list is not trusted: a failed core read returns one.
    pub fn prune_conversations(
        &mut self,
        contacts: &[crate::core::ContactSummary],
        groups: &[crate::core::GroupSummary],
    ) {
        let (contacts_known, groups_known) = (!contacts.is_empty(), !groups.is_empty());
        let group_live = |key: &str| {
            key.strip_prefix("group:")
                .map(|id| !groups_known || groups.iter().any(|g| g.group_id == id))
        };
        let before = (
            self.read_state.len(),
            self.pinned.len(),
            self.archived.len(),
            self.unread_marks.len(),
            self.nicknames.len(),
            self.muted_until.len(),
        );
        self.read_state.retain(|key, _| {
            group_live(key.as_str()).unwrap_or_else(|| {
                !contacts_known
                    || contacts
                        .iter()
                        .any(|c| c.active_device_fingerprint.as_deref() == Some(key.as_str()))
            })
        });
        self.pinned.retain(|key| {
            group_live(key.as_str())
                .unwrap_or_else(|| !contacts_known || contacts.iter().any(|c| c.identity_id == *key))
        });
        self.archived.retain(|key| {
            group_live(key.as_str())
                .unwrap_or_else(|| !contacts_known || contacts.iter().any(|c| c.identity_id == *key))
        });
        self.unread_marks.retain(|key| {
            group_live(key.as_str())
                .unwrap_or_else(|| !contacts_known || contacts.iter().any(|c| c.identity_id == *key))
        });
        // Mutes are keyed by pin key and by conversation key (fingerprint);
        // either form may be the one still in use, so retain on either match.
        self.muted_until.retain(|key, _| {
            group_live(key.as_str()).unwrap_or_else(|| {
                !contacts_known
                    || contacts.iter().any(|c| {
                        c.identity_id == *key || c.active_device_fingerprint.as_deref() == Some(key.as_str())
                    })
            })
        });
        if contacts_known {
            self.nicknames
                .retain(|id, _| contacts.iter().any(|c| c.identity_id == *id));
        }
        if (
            self.read_state.len(),
            self.pinned.len(),
            self.archived.len(),
            self.unread_marks.len(),
            self.nicknames.len(),
            self.muted_until.len(),
        ) != before
        {
            self.dirty = true;
        }
    }

    /// Only ever moves forward — a sibling device's `read_state_sync` must not
    /// drag a conversation back to unread (see `ReadStatePrefs.markReadAt`).
    pub fn mark_read_at(&mut self, conversation_id: &str, timestamp_ms: u64) {
        if conversation_id.is_empty() || timestamp_ms == 0 {
            return;
        }
        let entry = self
            .read_state
            .entry(conversation_id.to_string())
            .or_insert(0);
        if timestamp_ms > *entry {
            *entry = timestamp_ms;
            self.dirty = true;
        }
    }
}
