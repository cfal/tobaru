use serde::Deserialize;

use crate::hostname::normalize_hostname_pattern;

#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub enum SniValue {
    None,
    Any,
    Specified(String),
}

impl<'de> Deserialize<'de> for SniValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "none" => Ok(SniValue::None),
            "any" => Ok(SniValue::Any),
            _ => {
                let normalized =
                    normalize_hostname_pattern(&s).map_err(serde::de::Error::custom)?;
                Ok(SniValue::Specified(normalized))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_normalized_and_validated() {
        for (text, expected) in [
            ("none", Some(SniValue::None)),
            ("any", Some(SniValue::Any)),
            (
                "example.com.",
                Some(SniValue::Specified("example.com".into())),
            ),
            ("example..com", None),
        ] {
            let parsed = serde_json::from_value(serde_json::json!(text)).ok();
            assert_eq!(parsed, expected, "{text}");
        }
    }
}
