//! UI translations. The English text is the key. `lang/<code>.json` maps it to
//! the translation; a missing entry shows the English text. The tables are
//! embedded, so Linux and Windows need no gettext. A language change applies
//! at the next start.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::RwLock;

/// (code, name in its own language). The codes match the Android picker.
pub const LANGUAGES: &[(&str, &str)] = &[
    ("en", "English"),
    ("tr", "Türkçe"),
    ("es", "Español"),
    ("ru", "Русский"),
    ("uk", "Українська"),
    ("hi", "हिन्दी"),
    ("ar", "العربية"),
    ("zh-CN", "简体中文"),
];

fn source(code: &str) -> Option<&'static str> {
    Some(match code {
        "tr" => include_str!("lang/tr.json"),
        "es" => include_str!("lang/es.json"),
        "ru" => include_str!("lang/ru.json"),
        "uk" => include_str!("lang/uk.json"),
        "hi" => include_str!("lang/hi.json"),
        "ar" => include_str!("lang/ar.json"),
        "zh-CN" => include_str!("lang/zh-CN.json"),
        _ => return None,
    })
}

/// Swapped by the first-start language popup. Each language's table is parsed and leaked once (`LOADED`).
static TABLE: RwLock<Option<&'static HashMap<String, String>>> = RwLock::new(None);
static LOADED: std::sync::Mutex<Vec<(String, &'static HashMap<String, String>)>> =
    std::sync::Mutex::new(Vec::new());

/// The language of the desktop session, from names such as `ru_RU.UTF-8`.
fn system_code(names: &[impl AsRef<str>]) -> &'static str {
    let first = names.first().map(|n| n.as_ref()).unwrap_or("en");
    let base = first.split(['_', '-', '.', '@']).next().unwrap_or("en");
    LANGUAGES
        .iter()
        .map(|(c, _)| *c)
        .find(|c| c.split('-').next() == Some(base))
        .unwrap_or("en")
}

/// Call before the first widget. `chosen = None` follows the system.
/// Returns the code in use.
pub fn init(chosen: Option<&str>) -> String {
    let code = match chosen {
        Some(code) => code.to_string(),
        None => system_code(&gtk::glib::language_names()).to_string(),
    };
    let mut loaded = LOADED.lock().unwrap_or_else(|e| e.into_inner());
    let table = match loaded.iter().find(|(c, _)| *c == code) {
        Some((_, table)) => *table,
        None => {
            let parsed = source(&code)
                .and_then(|json| serde_json::from_str(json).ok())
                .unwrap_or_default();
            let table: &'static HashMap<String, String> = Box::leak(Box::new(parsed));
            loaded.push((code.clone(), table));
            table
        }
    };
    *TABLE.write().unwrap_or_else(|e| e.into_inner()) = Some(table);
    code
}

/// [`init`], plus the layout direction: Arabic mirrors the layout.
pub fn apply(chosen: Option<&str>) -> String {
    let code = init(chosen);
    let direction = if code == "ar" {
        gtk::TextDirection::Rtl
    } else {
        gtk::TextDirection::Ltr
    };
    gtk::Widget::set_default_direction(direction);
    code
}

/// Translates a fixed text.
pub fn t(english: &'static str) -> &'static str {
    let table: Option<&'static HashMap<String, String>> =
        *TABLE.read().unwrap_or_else(|e| e.into_inner());
    table
        .and_then(|table| table.get(english))
        .map(String::as_str)
        .unwrap_or(english)
}

/// Puts `args` into `{}` (in order) or `{0}`, `{1}` (a translation can move
/// them). `{{` and `}}` are literal braces.
pub fn fill(pattern: &str, args: &[&dyn Display]) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    let mut next = 0;
    while let Some(c) = chars.next() {
        match c {
            '{' | '}' if chars.peek() == Some(&c) => {
                chars.next();
                out.push(c);
            }
            '{' => {
                let digits: String =
                    std::iter::from_fn(|| chars.next_if(|d| d.is_ascii_digit())).collect();
                if chars.next_if_eq(&'}').is_none() {
                    // Not a placeholder: emit the brace (and digits) literally
                    // instead of silently consuming an argument.
                    out.push('{');
                    out.push_str(&digits);
                    continue;
                }
                let index = digits.parse().unwrap_or_else(|_| {
                    next += 1;
                    next - 1
                });
                match args.get(index) {
                    Some(arg) => out.push_str(&arg.to_string()),
                    // Out of range: keep the placeholder so a bad translation
                    // is visible instead of silently dropping the value.
                    None => {
                        out.push('{');
                        out.push_str(&digits);
                        out.push('}');
                    }
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// `format!` for a translated pattern: `tf!("Edit failed: {}", error)`.
/// Only `{}` placeholders: format a number first if it needs a precision.
macro_rules! tf {
    ($pattern:literal $(, $arg:expr)* $(,)?) => {
        $crate::i18n::fill($crate::i18n::t($pattern), &[$(&$arg as &dyn std::fmt::Display),*])
    };
}

/// The singular key for `n == 1`, the plural key otherwise. Both are whole
/// sentences in the tables, so a language can word them independently;
/// `n` itself is passed to `fill` by [`tn!`] as the first argument.
pub fn plural(singular: &'static str, plural: &'static str, n: u64) -> &'static str {
    t(if n == 1 { singular } else { plural })
}

/// `tn!("{} member", "{} members", count)` / `tn!("{} member · {} online",
/// "{} members · {} online", count, online)`: the count picks the key and
/// is also the first `{}` argument.
macro_rules! tn {
    ($singular:literal, $plural:literal, $n:expr $(, $arg:expr)* $(,)?) => {
        $crate::i18n::fill(
            $crate::i18n::plural($singular, $plural, $n as u64),
            &[&$n as &dyn std::fmt::Display $(, &$arg as &dyn std::fmt::Display)*],
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_in_order_and_by_index() {
        assert_eq!(fill("{} of {} {{x}}", &[&1, &2]), "1 of 2 {x}");
        assert_eq!(fill("{1}: {0}", &[&"a", &"b"]), "b: a");
    }

    #[test]
    fn system_language() {
        assert_eq!(system_code(&["ru_RU.UTF-8"]), "ru");
        assert_eq!(system_code(&["zh_CN"]), "zh-CN");
        assert_eq!(system_code(&["de_DE"]), "en");
    }

    #[test]
    fn every_table_parses_and_keeps_placeholders() {
        for (code, _) in &LANGUAGES[1..] {
            let table: HashMap<String, String> =
                serde_json::from_str(source(code).unwrap()).unwrap();
            for (key, value) in table {
                let count = |s: &str| s.replace("{{", "").matches('{').count();
                assert_eq!(count(&key), count(&value), "{code}: {key}");
            }
        }
    }
}
