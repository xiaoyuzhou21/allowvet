//! Language selection: explicit `--lang zh|en` wins; otherwise the
//! locale decides (`LC_ALL` > `LC_MESSAGES` > `LANG`, first non-empty
//! value; containing `zh` means Chinese, anything else English).

/// Pick the string for the active language.
pub fn t<'a>(lang_zh: bool, en: &'a str, zh: &'a str) -> &'a str {
    if lang_zh {
        zh
    } else {
        en
    }
}

/// Whether the process locale asks for Chinese.
pub fn locale_zh() -> bool {
    locale_zh_from(|name| std::env::var(name).ok())
}

pub fn locale_zh_from(get: impl Fn(&str) -> Option<String>) -> bool {
    for name in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(value) = get(name) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_ascii_lowercase().contains("zh");
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(pairs: &[(&str, &str)]) -> bool {
        locale_zh_from(|name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn locale_precedence_and_zh_detection() {
        assert!(from(&[("LANG", "zh_CN.UTF-8")]));
        assert!(from(&[("LANG", "zh-Hans")]));
        assert!(from(&[
            ("LC_MESSAGES", "zh_TW.UTF-8"),
            ("LANG", "en_US.UTF-8")
        ]));
        // LC_ALL beats LANG, in both directions.
        assert!(!from(&[("LC_ALL", "en_US.UTF-8"), ("LANG", "zh_CN.UTF-8")]));
        assert!(from(&[("LC_ALL", "zh_CN.UTF-8"), ("LANG", "en_US.UTF-8")]));
        // Empty values fall through; unset/C/POSIX mean English.
        assert!(from(&[("LC_ALL", ""), ("LANG", "zh_CN.UTF-8")]));
        assert!(!from(&[]));
        assert!(!from(&[("LANG", "C.UTF-8")]));
        assert!(!from(&[("LANG", "ja_JP.UTF-8")]));
    }
}
