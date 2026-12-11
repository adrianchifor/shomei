//! The look of the sign-in and approval pages, from the `[ui]` settings.

use std::{fs, io::Read, path::PathBuf};

use anyhow::{Context, Result, ensure};
use axum::{body::Bytes, http::HeaderValue};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;

const TITLE: &str = "Shomei auth proxy";
const AUTH_HTML: &str = include_str!("../../../assets/auth.html");
const APPROVE_HTML: &str = include_str!("../../../assets/approve.html");
const AUTH_CSS: &str = include_str!("../../../assets/auth.css");
const APPROVAL_CSS: &str = include_str!("../../../assets/approval.css");
const MAX_LOGO_BYTES: u64 = 1024 * 1024;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiConfig {
    pub title: Option<String>,
    pub logo: Option<PathBuf>,
    pub background: Option<String>,
}

impl UiConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(title) = &self.title {
            ensure!(
                (1..=80).contains(&title.chars().count())
                    && title.trim() == title
                    && !title.chars().any(|character| {
                        character.is_control() || matches!(character, '\u{2028}' | '\u{2029}')
                    }),
                "ui.title must be 1 to 80 characters on one line"
            );
        }
        self.background.as_deref().map(Color::parse).transpose()?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Color([u8; 3]);

impl Color {
    const WHITE: Self = Self([255; 3]);
    const BLACK: Self = Self([0; 3]);

    fn parse(value: &str) -> Result<Self> {
        let digits = value.strip_prefix('#').unwrap_or_default();
        let digit = |index: usize| u8::from_str_radix(digits.get(index..=index)?, 16).ok();
        let channels = match digits.len() {
            3 => (0..3)
                .map(|index| digit(index).map(|half| half * 17))
                .collect(),
            6 => (0..3)
                .map(|index| Some(digit(index * 2)? * 16 + digit(index * 2 + 1)?))
                .collect::<Option<Vec<_>>>(),
            _ => None,
        };
        let channels: [u8; 3] = channels
            .and_then(|channels| channels.try_into().ok())
            .context("ui.background must be a color such as #202022")?;
        Ok(Self(channels))
    }

    /// Whether light text would be hard to read on this color.
    fn is_light(self) -> bool {
        let [red, green, blue] = self.0.map(u32::from);
        (red * 299 + green * 587 + blue * 114) / 1000 >= 140
    }

    fn toward(self, other: Self, percent: u32) -> Self {
        let mix = |from: u8, to: u8| {
            ((u32::from(from) * (100 - percent) + u32::from(to) * percent) / 100) as u8
        };
        Self([0, 1, 2].map(|channel| mix(self.0[channel], other.0[channel])))
    }
}

impl std::fmt::Display for Color {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [red, green, blue] = self.0;
        write!(output, "#{red:02x}{green:02x}{blue:02x}")
    }
}

/// The pages and assets that depend on the settings, rendered once.
pub struct Ui {
    /// Changes when any asset does, so that browsers revalidate their copies.
    pub tag: HeaderValue,
    pub auth_html: String,
    pub approve_html: String,
    pub auth_css: Bytes,
    pub approval_css: Bytes,
    pub logo: Bytes,
}

impl Ui {
    pub fn new(config: &UiConfig) -> Result<Self> {
        config.validate()?;
        let mut auth_html = AUTH_HTML.to_owned();
        let mut approve_html = APPROVE_HTML.to_owned();
        let mut auth_css = AUTH_CSS.to_owned();
        let mut approval_css = APPROVAL_CSS.to_owned();
        if let Some(title) = &config.title {
            auth_html = auth_html.replace(TITLE, &escape(title));
        }
        if let Some(background) = config.background.as_deref() {
            let background = Color::parse(background)?;
            // The text colors follow the background, so both stay readable.
            let (page, dialog) = if background.is_light() {
                for page in [&mut auth_html, &mut approve_html] {
                    *page = page.replace("content=\"dark\"", "content=\"light\"");
                }
                (
                    format!(
                        "--background:{background};--glow:{};--text:#1d1c1b;--muted:#4d4947;\
                         --link:#5c5754;--rule:#a8a29e;--hover:#000000;color-scheme:light",
                        background.toward(Color::WHITE, 40)
                    ),
                    format!(
                        "--shomei-background:{};--shomei-text:#1d1c1b;--shomei-muted:#4d4947;\
                         --shomei-border:{};--shomei-button:{};--shomei-verify:#f1cfc9;\
                         color-scheme:light",
                        background.toward(Color::WHITE, 40),
                        background.toward(Color::BLACK, 25),
                        background.toward(Color::BLACK, 8)
                    ),
                )
            } else {
                (
                    format!(
                        "--background:{background};--glow:{}",
                        background.toward(Color::WHITE, 4)
                    ),
                    format!(
                        "--shomei-background:{};--shomei-border:{};--shomei-button:{}",
                        background.toward(Color::WHITE, 2),
                        background.toward(Color::WHITE, 22),
                        background.toward(Color::WHITE, 10)
                    ),
                )
            };
            auth_css.push_str(&format!("\n:root {{{page}}}\n"));
            approval_css.push_str(&format!("\nbody, dialog {{{dialog}}}\n"));
        }
        let logo = match &config.logo {
            Some(path) => {
                let mut logo = Vec::new();
                fs::File::open(path)
                    .and_then(|file| file.take(MAX_LOGO_BYTES + 1).read_to_end(&mut logo))
                    .with_context(|| format!("read ui.logo {}", path.display()))?;
                ensure!(logo.len() as u64 <= MAX_LOGO_BYTES, "ui.logo exceeds 1 MiB");
                ensure!(
                    logo.starts_with(b"\x89PNG\r\n\x1a\n"),
                    "ui.logo must be a PNG image"
                );
                Bytes::from(logo)
            }
            None => Bytes::from_static(include_bytes!("../../../assets/seal.png")),
        };
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        for asset in [
            include_bytes!("../../../assets/auth.js").as_slice(),
            include_bytes!("../../../assets/webauthn.js"),
            include_bytes!("../../../assets/approval.js"),
            include_bytes!("../../../assets/approve.js"),
            include_bytes!("../../../assets/approval.html"),
            include_bytes!("../../../assets/geist.woff2"),
            approval_css.as_bytes(),
            auth_css.as_bytes(),
            &logo,
        ] {
            hash.update(&(asset.len() as u64).to_be_bytes());
            hash.update(asset);
        }
        let tag = format!(
            "\"{}\"",
            URL_SAFE_NO_PAD.encode(&hash.finish().as_ref()[..16])
        );
        Ok(Self {
            tag: HeaderValue::from_str(&tag)?,
            auth_html,
            approve_html,
            auth_css: auth_css.into(),
            approval_css: approval_css.into(),
            logo,
        })
    }
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ui(config: &str) -> Result<Ui> {
        Ui::new(&toml::from_str(config).unwrap())
    }

    #[test]
    fn the_default_pages_are_the_built_in_assets() {
        let default = ui("").unwrap();
        assert_eq!(default.auth_html, AUTH_HTML);
        assert_eq!(default.auth_css, AUTH_CSS.as_bytes());
        assert_eq!(default.approval_css, APPROVAL_CSS.as_bytes());
        // Both the tab title and the heading carry the title that a setting replaces.
        assert_eq!(AUTH_HTML.matches(TITLE).count(), 2);
        assert!(AUTH_HTML.contains("content=\"dark\""));
    }

    #[test]
    fn a_title_replaces_both_titles_and_cannot_add_markup() {
        let named = ui("title = 'Deploys <at> \"Example\" & co'").unwrap();
        let escaped = "Deploys &lt;at&gt; &quot;Example&quot; &amp; co";
        assert_eq!(named.auth_html.matches(escaped).count(), 2);
        assert!(!named.auth_html.contains(TITLE));
        assert!(named.auth_html.contains("Tap your YubiKey to continue."));
        for refused in [
            "title = ''",
            "title = ' padded'",
            "title = \"two\\nlines\"",
            "title = \"two\\u2028lines\"",
            "title = \"two\\u2029paragraphs\"",
        ] {
            assert!(ui(refused).is_err(), "{refused}");
        }
        assert!(ui(&format!("title = '{}'", "a".repeat(81))).is_err());
    }

    #[test]
    fn a_background_recolors_the_pages_and_keeps_the_text_readable() {
        let css = |ui: &Ui| String::from_utf8(ui.auth_css.to_vec()).unwrap();
        let dark = ui("background = '#102030'").unwrap();
        assert!(css(&dark).ends_with(":root {--background:#102030;--glow:#192838}\n"));
        assert!(dark.auth_html.contains("content=\"dark\""));
        assert!(!css(&dark).contains("color-scheme:light"));

        let light = ui("background = '#fff'").unwrap();
        assert!(css(&light).contains("--background:#ffffff;"));
        assert!(
            css(&light).contains("--text:#1d1c1b;") && css(&light).contains("color-scheme:light")
        );
        assert!(light.auth_html.contains("content=\"light\""));
        assert!(light.approve_html.contains("content=\"light\""));
        assert!(dark.approve_html.contains("content=\"dark\""));
        let dialog = String::from_utf8(light.approval_css.to_vec()).unwrap();
        assert!(dialog.contains("--shomei-text:#1d1c1b;") && dialog.contains("color-scheme:light"));
        assert_ne!(dark.tag, light.tag);

        for refused in ["202022", "#20202", "#gggggg", "red", "#2020222", "url(x)"] {
            assert!(
                ui(&format!("background = '{refused}'")).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_logo_is_a_png_file_of_bounded_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logo.png");
        let config = format!("logo = {path:?}");
        assert!(ui(&config).is_err());
        fs::write(&path, b"<svg/>").unwrap();
        assert!(ui(&config).is_err());
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend([0; 64]);
        fs::write(&path, &png).unwrap();
        let branded = ui(&config).unwrap();
        assert_eq!(branded.logo, png);
        assert_ne!(branded.tag, ui("").unwrap().tag);
        png.resize(MAX_LOGO_BYTES as usize + 1, 0);
        fs::write(&path, &png).unwrap();
        assert!(ui(&config).is_err());
    }
}
