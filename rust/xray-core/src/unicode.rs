//! Unicode case operations matching the Go runtime used by the reference core.
//! Rust full lowercase expands some characters; Go's simple mappings do not.
#[path = "unicode_tables.rs"]
mod tables;

fn mapped(value: char, table: &[(u32, u32)]) -> char {
    table
        .binary_search_by_key(&(value as u32), |(from, _)| *from)
        .map_or(value, |index| char::from_u32(table[index].1).unwrap())
}

pub(crate) fn lower(value: &str) -> String {
    value
        .chars()
        .map(|value| {
            if value.is_ascii() {
                value.to_ascii_lowercase()
            } else {
                mapped(value, tables::LOWER)
            }
        })
        .collect()
}

pub(crate) fn equal_fold(left: &str, right: &str) -> bool {
    fn fold(value: char) -> char {
        if value.is_ascii() {
            value.to_ascii_lowercase()
        } else {
            mapped(value, tables::FOLD)
        }
    }
    let mut left = left.chars();
    let mut right = right.chars();
    loop {
        match (left.next(), right.next()) {
            (Some(left), Some(right)) if fold(left) == fold(right) => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simple_lowercase_and_fold_have_distinct_source_semantics() {
        assert_eq!(lower("İΣK"), "iσk");
        for (left, right) in [("ſmith", "Smith"), ("KEY", "key"), ("Σ", "ς"), ("σ", "ς")] {
            assert!(equal_fold(left, right));
        }
        for (left, right) in [("İ", "i"), ("I", "ı"), ("ß", "ss"), ("email", "emails")] {
            assert!(!equal_fold(left, right));
        }
    }
}
