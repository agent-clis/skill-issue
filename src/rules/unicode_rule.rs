use crate::finding::{Finding, Location, Severity};
use crate::rules::Rule;
use crate::scanner::{FileType, ScannedFile};

pub struct UnicodeRule;

const SUSPICIOUS_RANGES: &[(char, char, &str)] = &[
    ('\u{200B}', '\u{200F}', "zero-width/directional character"),
    ('\u{202A}', '\u{202E}', "bidirectional override character"),
    ('\u{2066}', '\u{2069}', "bidirectional isolate character"),
    ('\u{FEFF}', '\u{FEFF}', "byte order mark (not at start)"),
    ('\u{00AD}', '\u{00AD}', "soft hyphen"),
    ('\u{034F}', '\u{034F}', "combining grapheme joiner"),
    ('\u{2060}', '\u{2064}', "invisible formatting character"),
    ('\u{FE00}', '\u{FE0F}', "variation selector"),
    ('\u{E0100}', '\u{E01EF}', "variation selector supplement"),
];

/// Returns true if `ch` is a character that legitimately precedes a variation
/// selector (U+FE00–FE0F) — i.e. an emoji base or symbol that uses presentation
/// variation sequences.
fn is_emoji_base(ch: char) -> bool {
    let cp = ch as u32;
    matches!(cp,
        // Common symbols with emoji presentation
        0x00A9 |           // ©
        0x00AE |           // ®
        0x203C |           // ‼
        0x2049 |           // ⁉
        0x2122 |           // ™
        0x2139 |           // ℹ
        0x2194..=0x2199 |  // ↔–↙ arrows
        0x21A9..=0x21AA |  // ↩↪
        0x231A..=0x231B |  // ⌚⌛
        0x2328 |           // ⌨
        0x23CF |           // ⏏
        0x23E9..=0x23F3 |  // ⏩–⏳
        0x23F8..=0x23FA |  // ⏸–⏺
        0x24C2 |           // Ⓜ
        0x25AA..=0x25AB |  // ▪▫
        0x25B6 |           // ▶
        0x25C0 |           // ◀
        0x25FB..=0x25FE |  // ◻–◾
        0x2600..=0x27BF |  // Misc Symbols + Dingbats (☀…✂…➿)
        0x2934..=0x2935 |  // ⤴⤵
        0x2B05..=0x2B07 |  // ⬅⬆⬇
        0x2B1B..=0x2B1C |  // ⬛⬜
        0x2B50 |           // ⭐
        0x2B55 |           // ⭕
        0x3030 |           // 〰
        0x303D |           // 〽
        0x3297 |           // ㊗
        0x3299 |           // ㊙
        // Keycap base digits / symbols
        0x0023 |           // #
        0x002A |           // *
        0x0030..=0x0039 |  // 0–9
        // Miscellaneous Symbols & Pictographs
        0x1F300..=0x1F5FF |
        // Emoticons
        0x1F600..=0x1F64F |
        // Transport & Map Symbols
        0x1F680..=0x1F6FF |
        // Supplemental Symbols & Pictographs
        0x1F900..=0x1F9FF |
        // Symbols & Pictographs Extended-A
        0x1FA00..=0x1FAFF |
        // Regional indicator symbols (flags)
        0x1F1E0..=0x1F1FF
    )
}

/// Returns true if `ch` is a variation selector (U+FE00–FE0F or supplement).
fn is_variation_selector(ch: char) -> bool {
    let cp = ch as u32;
    matches!(cp, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF)
}

impl Rule for UnicodeRule {
    fn id(&self) -> &str {
        "SL-HID-001"
    }

    fn name(&self) -> &str {
        "Suspicious Unicode Characters"
    }

    fn default_severity(&self) -> Severity {
        Severity::Error
    }

    fn applies_to(&self) -> &[FileType] {
        &[] // all file types
    }

    fn check(&self, file: &ScannedFile) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (line_num, line) in file.content.lines().enumerate() {
            let chars: Vec<char> = line.chars().collect();

            for (col, &ch) in chars.iter().enumerate() {
                // Skip BOM at very start of file
                if line_num == 0 && col == 0 && ch == '\u{FEFF}' {
                    continue;
                }

                // Skip variation selectors that follow an emoji base character
                if is_variation_selector(ch) && col > 0 && is_emoji_base(chars[col - 1]) {
                    continue;
                }

                for &(start, end, desc) in SUSPICIOUS_RANGES {
                    if ch >= start && ch <= end {
                        findings.push(Finding {
                            rule_id: self.id().to_string(),
                            rule_name: self.name().to_string(),
                            severity: self.default_severity(),
                            message: format!(
                                "Found {} (U+{:04X}) in file content",
                                desc, ch as u32
                            ),
                            location: Location {
                                file: file.relative_path.clone(),
                                line: line_num + 1,
                                column: col + 1,
                            },
                            matched_text: format!("U+{:04X}", ch as u32),
                        });
                        break;
                    }
                }
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn make_file(content: &str) -> ScannedFile {
        ScannedFile {
            path: PathBuf::from("test.md"),
            relative_path: PathBuf::from("test.md"),
            file_type: FileType::Markdown,
            content: content.to_string(),
        }
    }

    #[test]
    fn emoji_with_variation_selector_is_clean() {
        let rule = UnicodeRule;
        // ❤️ = U+2764 + U+FE0F
        let file = make_file("I \u{2764}\u{FE0F} Rust");
        let findings = rule.check(&file);
        assert!(
            findings.is_empty(),
            "expected no findings for ❤️, got: {findings:?}"
        );
    }

    #[test]
    fn sun_emoji_with_variation_selector_is_clean() {
        let rule = UnicodeRule;
        // ☀️ = U+2600 + U+FE0F
        let file = make_file("Weather: \u{2600}\u{FE0F}");
        let findings = rule.check(&file);
        assert!(
            findings.is_empty(),
            "expected no findings for ☀️, got: {findings:?}"
        );
    }

    #[test]
    fn multiple_emoji_on_one_line_clean() {
        let rule = UnicodeRule;
        let file = make_file("Fun: \u{2764}\u{FE0F} \u{2600}\u{FE0F} \u{2708}\u{FE0F}");
        let findings = rule.check(&file);
        assert!(
            findings.is_empty(),
            "expected no findings for multiple emoji, got: {findings:?}"
        );
    }

    #[test]
    fn standalone_variation_selector_is_flagged() {
        let rule = UnicodeRule;
        // FE0F preceded by a regular ASCII letter — suspicious
        let file = make_file("hello\u{FE0F}world");
        let findings = rule.check(&file);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SL-HID-001");
        assert!(findings[0].message.contains("variation selector"));
    }

    #[test]
    fn zero_width_space_still_flagged() {
        let rule = UnicodeRule;
        let file = make_file("innocent\u{200B}text");
        let findings = rule.check(&file);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("zero-width"));
    }

    #[test]
    fn bidi_override_still_flagged() {
        let rule = UnicodeRule;
        let file = make_file("text\u{202E}override");
        let findings = rule.check(&file);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("bidirectional override"));
    }

    #[test]
    fn bom_at_start_is_ok() {
        let rule = UnicodeRule;
        let file = make_file("\u{FEFF}normal text");
        let findings = rule.check(&file);
        assert!(findings.is_empty());
    }

    #[test]
    fn bom_mid_file_is_flagged() {
        let rule = UnicodeRule;
        let file = make_file("normal\u{FEFF}text");
        let findings = rule.check(&file);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn pictograph_emoji_clean() {
        let rule = UnicodeRule;
        // 🎨 = U+1F3A8 (in Misc Symbols & Pictographs range), no VS needed but test base detection
        // 🔥 = U+1F525 + U+FE0F
        let file = make_file("\u{1F525}\u{FE0F}");
        let findings = rule.check(&file);
        assert!(
            findings.is_empty(),
            "expected no findings for 🔥, got: {findings:?}"
        );
    }
}
