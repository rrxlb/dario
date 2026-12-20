pub use dario_unicode::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_tables_match_the_oracle_unicode_version() {
        assert_eq!(UNICODE_VERSION, "17.0.0");
    }

    #[test]
    fn normalization_nfc_composes_a_decomposed_accent() {
        assert_eq!(nfc("cafe\u{301}"), "caf\u{e9}");
        assert_eq!(nfc("/tmp/re\u{301}sume\u{301}"), "/tmp/r\u{e9}sum\u{e9}");
    }

    #[test]
    fn normalization_nfc_composes_hangul_jamo() {
        assert_eq!(nfc("\u{1100}\u{1161}"), "\u{ac00}");
        assert_eq!(nfc("\u{1100}\u{1161}\u{11a8}"), "\u{ac01}");
        assert_eq!(nfc("\u{ac00}\u{11a8}"), "\u{ac01}");
        assert_eq!(nfc("\u{d55c}\u{ae00}"), "\u{d55c}\u{ae00}");
    }

    #[test]
    fn normalization_nfc_keeps_composition_exclusions_decomposed() {
        assert_eq!(nfc("\u{958}"), "\u{915}\u{93c}");
        assert_eq!(nfc("\u{915}\u{93c}"), "\u{915}\u{93c}");
        assert_eq!(nfc("\u{212a}"), "K");
        assert_eq!(nfc("\u{344}"), "\u{308}\u{301}");
    }

    #[test]
    fn normalization_nfc_reorders_by_combining_class() {
        assert_eq!(nfc("q\u{307}\u{323}"), "q\u{323}\u{307}");
        assert_eq!(nfc("s\u{307}\u{323}"), "\u{1e69}");
        assert_eq!(nfc("a\u{301}\u{301}"), "\u{e1}\u{301}");
        let marks = "\u{301}\u{323}\u{307}".repeat(100);
        let ordered = format!("{}{}", "\u{323}".repeat(100), "\u{301}\u{307}".repeat(100));
        assert_eq!(nfd(&format!("{marks}q{marks}")), format!("{ordered}q{ordered}"));
    }

    #[test]
    fn normalization_nfkc_folds_compatibility_forms() {
        assert_eq!(nfkc("\u{fb01}le"), "file");
        assert_eq!(nfkc("\u{ff33}\u{ff4b}\u{ff49}\u{ff4c}\u{ff4c}\u{ff11}"), "Skill1");
        assert_eq!(nfkc("\u{320e}"), "(\u{ac00})");
        assert_eq!(nfc("\u{fb01}"), "\u{fb01}");
    }
}
