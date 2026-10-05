use anyhow::{Context, Result};
use regex::bytes::Regex;
use serde::Deserialize;
use std::collections::HashMap;

pub type Attributes = HashMap<String, String>;

pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Attributes, D::Error> {
    Ok(Option::<Attributes>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug)]
pub(super) struct AttributeMatcher(HashMap<String, Regex>);
impl AttributeMatcher {
    pub(super) fn compile(config: &Attributes) -> Result<Option<Self>> {
        if config.is_empty() {
            return Ok(None);
        }
        let mut keys = HashMap::new();
        for (key, pattern) in config {
            keys.insert(
                key.to_lowercase(),
                Regex::new(&go_ascii_classes(pattern))
                    .with_context(|| format!("invalid attribute regex for {key:?}"))?,
            );
        }
        Ok(Some(Self(keys)))
    }
    pub(super) fn matches(&self, attrs: &Attributes) -> bool {
        let attrs: HashMap<_, _> = attrs
            .iter()
            .map(|(key, value)| (key.to_lowercase(), value))
            .collect();
        self.0.iter().all(|(key, regex)| {
            attrs
                .get(key)
                .is_some_and(|value| regex.is_match(value.as_bytes()))
        })
    }
}

// Go regexp's Perl character classes and word boundaries are ASCII. Keep
// Unicode literal/`.`/property semantics while converting just these escapes.
fn go_ascii_classes(pattern: &str) -> String {
    let mut output = String::new();
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            output.push(ch);
            continue;
        }
        let Some(escaped) = chars.next() else {
            output.push('\\');
            break;
        };
        match escaped {
            'd' => output.push_str("[0-9]"),
            'D' => output.push_str("[^0-9]"),
            'w' => output.push_str("[A-Za-z0-9_]"),
            'W' => output.push_str("[^A-Za-z0-9_]"),
            's' => output.push_str("[\\t\\n\\f\\r ]"),
            'S' => output.push_str("[^\\t\\n\\f\\r ]"),
            'b' => output.push_str("(?-u:\\b)"),
            'B' => output.push_str("(?-u:\\B)"),
            _ => {
                output.push('\\');
                output.push(escaped);
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attribute_keys_fold_values_keep_case_and_all_fields_are_required() {
        let matcher = AttributeMatcher::compile(&HashMap::from([
            ("USER-AGENT".into(), "^Example/".into()),
            (":Method".into(), "^GET$".into()),
        ]))
        .unwrap()
        .unwrap();
        let mut attrs = HashMap::from([
            ("User-Agent".into(), "Example/1".into()),
            (":method".into(), "GET".into()),
        ]);
        assert!(matcher.matches(&attrs));
        attrs.insert(":method".into(), "get".into());
        assert!(!matcher.matches(&attrs));
        attrs.remove(":method");
        assert!(!matcher.matches(&attrs));
        assert!(AttributeMatcher::compile(&HashMap::from([("x".into(), "[".into())])).is_err());
    }
    #[test]
    fn perl_classes_are_ascii_like_go_without_losing_unicode_literals() {
        for (pattern, value, expected) in [
            (r"^\d+$", "123", true),
            (r"^\d+$", "١٢٣", false),
            (r"^\w+$", "é", false),
            (r"^\W+$", "é", true),
            (r"^\s$", "\u{a0}", false),
            (r"^\S$", "\u{a0}", true),
            (r"\bé", "é", false),
            (r"^é.$", "é雪", true),
            (r"^[\dA]+$", "A١", false),
            (r"^[\D]+$", "é", true),
        ] {
            let matcher = AttributeMatcher::compile(&HashMap::from([("x".into(), pattern.into())]))
                .unwrap()
                .unwrap();
            assert_eq!(
                matcher.matches(&HashMap::from([("X".into(), value.into())])),
                expected,
                "{pattern} {value}"
            );
        }
    }
}
