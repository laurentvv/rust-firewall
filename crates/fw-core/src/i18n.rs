//! Minimal interface translation: English (default) and French.
//!
//! The language is a process-wide setting, chosen in the configuration and switchable
//! at runtime from the GUI. Every user-facing string is written once per language at
//! its call site with [`tr`], so a missing translation cannot go unnoticed in review.

use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    Fr,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::En, Language::Fr];

    /// The language's own name, shown in the language selector.
    pub fn native_name(self) -> &'static str {
        match self {
            Language::En => "English",
            Language::Fr => "Français",
        }
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn set_language(language: Language) {
    CURRENT.store(language as u8, Ordering::Relaxed);
}

pub fn language() -> Language {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Language::Fr,
        _ => Language::En,
    }
}

/// Picks the text of the current language.
pub fn tr(en: &'static str, fr: &'static str) -> &'static str {
    match language() {
        Language::En => en,
        Language::Fr => fr,
    }
}

/// Like [`tr`] for a text with `{}` placeholders, filled in order with `args`.
pub fn tr_args(en: &'static str, fr: &'static str, args: &[&dyn Display]) -> String {
    let template = tr(en, fr);
    let mut out = String::with_capacity(template.len() + 16);
    let mut args = args.iter();
    let mut rest = template;
    while let Some(position) = rest.find("{}") {
        out.push_str(&rest[..position]);
        if let Some(arg) = args.next() {
            out.push_str(&arg.to_string());
        }
        rest = &rest[position + 2..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_filled_in_order_in_both_languages() {
        set_language(Language::En);
        assert_eq!(tr_args("{} of {}", "{} sur {}", &[&1, &"two"]), "1 of two");
        set_language(Language::Fr);
        assert_eq!(tr_args("{} of {}", "{} sur {}", &[&1, &"two"]), "1 sur two");
        set_language(Language::En);
    }

    #[test]
    fn english_is_the_default_language() {
        assert_eq!(Language::default(), Language::En);
    }
}
