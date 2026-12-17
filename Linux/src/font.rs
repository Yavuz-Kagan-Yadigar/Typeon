//! Custom font loading — the desktop counterpart of Android's `FontOverride` +
//! `ThemePrefs.CustomFont`.
//!
//! ## How it works
//!
//! 1. A user picks a `.ttf`/`.otf` file via the settings file picker.
//!    The file is copied into the app's data directory
//!    (`$XDG_DATA_HOME/typeon/`).
//! 2. On every `apply_theme` call the `FontManager` scans the data directory,
//!    parses every `.ttf`/`.otf` it finds with `fontdb` (only to read the
//!    family name — `fontdb` does not install anything), and copies the active
//!    font into `$XDG_DATA_HOME/fonts`, the directory fontconfig/Pango scan.
//! 3. `Appearance.custom_font_family` carries the active family name into the
//!    CSS generator, which injects it as a plain quoted
//!    `font-family: "Family Name";` so the *entire* app (including stock
//!    libadwaita widgets) uses it. Fontconfig may only notice the new file
//!    after a restart.
//!
//! This mirrors the Android flow:
//! - `SettingsFragment.onFontPicked` → copies file, registers it.
//! - `FontOverride.applyFile` → replaces Android's default `Typeface` via
//!   reflection so *every* `TextView` uses the custom font.

use std::path::PathBuf;

/// A single imported font, keyed by a timestamp-based id (epoch-ms).
#[derive(Debug, Clone)]
pub struct CustomFont {
    /// Unique id (epoch-ms timestamp) — used as the file name prefix.
    pub id: String,
    /// Original file display name (e.g. "Fira Code").
    pub display_name: String,
    /// Absolute path to the `.ttf`/`.otf` file.
    pub path: PathBuf,
    /// CSS `font-family` name extracted from the font file.
    pub family_name: String,
}

/// Font manager — tracks all imported fonts and the active one.
pub struct FontManager {
    data_dir: PathBuf,
    /// All loaded custom fonts, keyed by id.
    custom_fonts: std::collections::HashMap<String, CustomFont>,
    /// Id of the currently active custom font.
    active_id: Option<String>,
    /// (path, length, mtime) of every file the last `discover` parsed: an unchanged
    /// set skips the parse, which `apply_theme` would otherwise repeat per slider step.
    scanned: Vec<(PathBuf, u64, Option<std::time::SystemTime>)>,
}

impl FontManager {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            custom_fonts: std::collections::HashMap::new(),
            active_id: None,
            scanned: Vec::new(),
        }
    }

    /// Install the active custom font for fontconfig and return its CSS family
    /// name (if any).
    ///
    /// This must be called **before** applying the theme stylesheet.
    pub fn register_active(&mut self) -> Option<String> {
        let font = self
            .active_id
            .as_ref()
            .and_then(|id| self.custom_fonts.get(id));
        // Make it visible to Pango: copy into the user font directory, and
        // take out the ones no longer active (that directory serves every app).
        #[cfg(not(windows))]
        {
            let fonts_dir = gtk::glib::user_data_dir().join("fonts");
            let target = font.map(|font| {
                let ext = font
                    .path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("ttf");
                fonts_dir.join(format!("typeon-{}.{ext}", font.id))
            });
            for entry in std::fs::read_dir(&fonts_dir)
                .into_iter()
                .flatten()
                .flatten()
            {
                let path = entry.path();
                let ours = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("typeon-"));
                if ours && Some(&path) != target.as_ref() {
                    let _ = std::fs::remove_file(&path);
                }
            }
            if let (Some(font), Some(target)) = (font, &target) {
                // Refresh when the installed copy is missing or stale (a
                // truncated earlier copy must not stick forever).
                let stale = std::fs::metadata(target).map(|m| m.len()).ok()
                    != std::fs::metadata(&font.path).map(|m| m.len()).ok();
                if stale && std::fs::create_dir_all(&fonts_dir).is_ok() {
                    let tmp = target.with_extension("tmp");
                    if std::fs::copy(&font.path, &tmp).is_ok() {
                        if let Err(e) = std::fs::rename(&tmp, target) {
                            log::warn!("could not install font: {e}");
                            let _ = std::fs::remove_file(&tmp);
                        }
                    } else if let Err(e) = std::fs::copy(&font.path, target) {
                        log::warn!("could not install font: {e}");
                    }
                }
            }
        }
        let font = font?;
        log::debug!(
            "register_active: font family={} path={}",
            font.family_name,
            font.path.display()
        );
        #[cfg(windows)]
        if !crate::win::register_font(&font.path) {
            log::warn!("could not register font {}", font.path.display());
        }
        Some(font.family_name.clone())
    }

    /// Set which custom font is currently active (by id).
    pub fn set_active(&mut self, id: Option<String>) {
        self.active_id = id;
    }

    /// Discover all `.ttf`/`.otf` files in the data directory, load them with
    /// fontdb, and return them sorted by id (oldest first).
    ///
    /// Returns a list of discovered fonts (for the settings UI to show in the
    /// font selector combo box).
    pub fn discover(&mut self) -> Vec<CustomFont> {

        // Collect font files from the data directory.
        let font_files: Vec<PathBuf> = if self.data_dir.is_dir() {
            std::fs::read_dir(&self.data_dir)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    let path = e.path();
                    let ext = path
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string();
                    ext == "ttf" || ext == "otf"
                })
                .map(|e| e.path())
                .collect()
        } else {
            Vec::new()
        };

        let mut stamp: Vec<(PathBuf, u64, Option<std::time::SystemTime>)> = font_files
            .iter()
            .map(|f| {
                let m = std::fs::metadata(f).ok();
                (f.clone(), m.as_ref().map_or(0, |m| m.len()), m.and_then(|m| m.modified().ok()))
            })
            .collect();
        stamp.sort();
        if stamp == self.scanned && !self.custom_fonts.is_empty() {
            let mut fonts: Vec<CustomFont> = self.custom_fonts.values().cloned().collect();
            fonts.sort_by(|a, b| a.id.cmp(&b.id));
            return fonts;
        }
        self.scanned = stamp;
        self.custom_fonts.clear();

        // Only the imported files are parsed (family names); no system font scan.
        let mut db = fontdb::Database::new();

        // Load each font file into fontdb and extract family names.
        for file in &font_files {
            // Parse to read the family name.
            let _ = db.load_font_file(file);
        }

        // Now iterate all loaded faces and match by file path.
        for file in &font_files {
            let family_name = db
                .faces()
                .find(|face| match &face.source {
                    fontdb::Source::File(path) => path == file,
                    _ => false,
                })
                .and_then(|face| {
                    face.families
                        .first()
                        .map(|f: &(String, fontdb::Language)| f.0.clone())
                })
                .unwrap_or_else(|| {
                    // Fallback: use the file stem as the family name.
                    file.file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Custom")
                        .trim_start_matches("custom_font_")
                        .to_string()
                });

            let id = file
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .trim_start_matches("custom_font_")
                .to_string();

            let display_name = id.clone();

            self.custom_fonts.insert(
                id.clone(),
                CustomFont {
                    id,
                    display_name,
                    path: file.clone(),
                    family_name,
                },
            );
        }

        // Sort by id (oldest first, since ids are epoch-ms timestamps).
        let mut fonts: Vec<CustomFont> = self.custom_fonts.values().cloned().collect();
        fonts.sort_by(|a, b| a.id.cmp(&b.id));
        fonts
    }
}
