//! Serde wrappers for optional and one-or-more list values.

use serde::Deserialize;

#[derive(Default, Debug, Clone, Copy)]
pub enum NoneOrOne<T> {
    #[default]
    Unspecified,
    None,
    One(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for NoneOrOne<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::Null => Ok(Self::None),
            value => T::deserialize(value)
                .map(Self::One)
                .map_err(serde::de::Error::custom),
        }
    }
}

impl<T> NoneOrOne<T> {
    pub fn resolve(self, fallback: Option<T>) -> Option<T> {
        match self {
            Self::Unspecified => fallback,
            Self::None => None,
            Self::One(value) => Some(value),
        }
    }
}

#[derive(Default, Debug, Clone)]
pub enum NoneOrSome<T> {
    #[default]
    Unspecified,
    None,
    One(T),
    Some(Vec<T>),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for NoneOrSome<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::Null => Ok(Self::None),
            value @ serde_json::Value::Array(_) => Vec::<T>::deserialize(value)
                .map(Self::Some)
                .map_err(serde::de::Error::custom),
            value => T::deserialize(value)
                .map(Self::One)
                .map_err(serde::de::Error::custom),
        }
    }
}

impl<T> NoneOrSome<T> {
    pub fn is_empty(&self) -> bool {
        match self {
            NoneOrSome::Unspecified => true,
            NoneOrSome::None => true,
            NoneOrSome::One(_) => false,
            NoneOrSome::Some(v) => v.is_empty(),
        }
    }

    pub fn into_vec(self) -> Vec<T> {
        match self {
            NoneOrSome::Unspecified | NoneOrSome::None => vec![],
            NoneOrSome::One(item) => vec![item],
            NoneOrSome::Some(v) => v,
        }
    }

    pub fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = &'a T> + Send + 'a>
    where
        T: Sync,
    {
        match self {
            NoneOrSome::Unspecified | NoneOrSome::None => Box::new(std::iter::empty()),
            NoneOrSome::One(item) => Box::new(SingleItemIter(Some(item))),
            NoneOrSome::Some(v) => Box::new(v.iter()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum OneOrSome<T> {
    One(T),
    Some(Vec<T>),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for OneOrSome<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::Array(values) => {
                if values.is_empty() {
                    return Err(serde::de::Error::invalid_length(0, &"at least one element"));
                }
                Vec::<T>::deserialize(serde_json::Value::Array(values))
                    .map(Self::Some)
                    .map_err(serde::de::Error::custom)
            }
            value => T::deserialize(value)
                .map(Self::One)
                .map_err(serde::de::Error::custom),
        }
    }
}

impl<T> OneOrSome<T> {
    pub fn into_vec(self) -> Vec<T> {
        match self {
            OneOrSome::One(item) => vec![item],
            OneOrSome::Some(v) => v,
        }
    }

    pub fn into_iter(self) -> Box<dyn Iterator<Item = T> + Send>
    where
        T: Send + 'static,
    {
        match self {
            OneOrSome::One(item) => Box::new(SingleItemIter(Some(item))),
            OneOrSome::Some(v) => Box::new(v.into_iter()),
        }
    }

    pub fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = &'a T> + Send + 'a>
    where
        T: Sync,
    {
        match self {
            OneOrSome::One(item) => Box::new(SingleItemIter(Some(item))),
            OneOrSome::Some(v) => Box::new(v.iter()),
        }
    }

    pub fn iter_mut<'a>(&'a mut self) -> Box<dyn Iterator<Item = &'a mut T> + Send + 'a>
    where
        T: Send,
    {
        match self {
            OneOrSome::One(ref mut item) => Box::new(SingleItemIter(Some(item))),
            OneOrSome::Some(v) => Box::new(v.iter_mut()),
        }
    }
}

struct SingleItemIter<T>(Option<T>);

impl<T> Iterator for SingleItemIter<T> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.take()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use serde::de::DeserializeOwned;
    use serde_json::json;

    use super::*;

    fn json<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
        serde_json::from_value(value).map_err(|error| error.to_string())
    }

    fn yaml<T: DeserializeOwned>(text: &str) -> Result<T, String> {
        serde_yaml::from_str(text).map_err(|error| error.to_string())
    }

    #[test]
    fn list_types_pass_nested_errors_through() {
        type PathConfigs = OneOrSome<super::super::HttpPathConfig>;
        let action = |value: serde_json::Value| {
            json::<PathConfigs>(serde_json::json!({"http_action": value})).map(|_| ())
        };
        for (value, yaml_text, expected) in [
            (
                json!({"type": "proxy"}),
                "http_action: {type: proxy}\n",
                "unknown variant `proxy`, expected one of `close`, `serve-message`, `serve-directory`, `forward`",
            ),
            (
                json!({"type": "serve-message", "status_code": 999}),
                "http_action:\n    type: serve-message\n    status_code: 999\n",
                "serve-message requires a final HTTP status code between 200 and 599",
            ),
            (
                json!({}),
                "http_action: {}\n",
                "missing field `type`",
            ),
        ] {
            assert_eq!(action(value.clone()).unwrap_err(), expected, "{value}");
            assert_eq!(yaml::<PathConfigs>(yaml_text).map(|_| ()).unwrap_err(), expected);
        }
        type Forward = super::super::HttpForwardConfig;
        for (value, yaml_text) in [
            (json!({"location": "a:notaport"}), "location: a:notaport\n"),
            (
                json!({"location": ["backend:443", 7]}),
                "location: [backend:443, 7]\n",
            ),
        ] {
            for error in [
                json::<Forward>(value.clone()).unwrap_err(),
                yaml::<Forward>(yaml_text).unwrap_err(),
            ] {
                assert!(
                    error.contains("expected a host:port or socket path string, or a mapping with address, path or tunnel")
                        || error.contains("Invalid net address: a:notaport; expected host:port or [IPv6]:port"),
                    "{value}: {error}"
                );
            }
        }
        assert_eq!(
            json::<OneOrSome<String>>(json!([1])).unwrap_err(),
            "invalid type: integer `1`, expected a string"
        );
        assert_eq!(
            yaml::<NoneOrSome<u8>>("[1, 300]\n").unwrap_err(),
            "invalid value: integer `300`, expected u8"
        );
        assert_eq!(
            json::<NoneOrOne<NonZeroU64>>(json!(0)).unwrap_err(),
            "invalid value: integer `0`, expected a nonzero u64"
        );
        assert_eq!(
            json::<NoneOrOne<String>>(json!([])).unwrap_err(),
            "invalid type: sequence, expected a string"
        );
        assert_eq!(
            json::<OneOrSome<String>>(json!([])).unwrap_err(),
            "invalid length 0, expected at least one element"
        );
    }

    fn shape<T>(value: &NoneOrSome<T>) -> &'static str {
        match value {
            NoneOrSome::Unspecified => "omitted",
            NoneOrSome::None => "null",
            NoneOrSome::One(_) => "one",
            NoneOrSome::Some(values) if values.is_empty() => "empty",
            NoneOrSome::Some(_) => "list",
        }
    }

    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Settings {
        alpn: NoneOrSome<String>,
        sni: NoneOrOne<String>,
    }

    fn assert_shapes(
        text: &str,
        parse: fn(&str) -> Result<Settings, String>,
        alpn: &str,
        sni: &str,
    ) {
        let settings = parse(text).unwrap();
        assert_eq!(shape(&settings.alpn), alpn, "{text}");
        assert_eq!(
            matches!(settings.sni, NoneOrOne::One(_)),
            sni == "one",
            "{text}"
        );
        assert_eq!(matches!(settings.sni, NoneOrOne::None), sni == "null");
    }

    #[test]
    fn omitted_null_and_an_empty_list_stay_apart() {
        for (text, alpn, sni) in [
            ("{}\n", "omitted", "omitted"),
            ("alpn: null\nsni: null\n", "null", "null"),
            ("alpn: ~\nsni:\n", "null", "null"),
            ("alpn: []\n", "empty", "omitted"),
            ("alpn: h2\nsni: example.com\n", "one", "one"),
            ("alpn: [h2, http/1.1]\n", "list", "omitted"),
        ] {
            assert_shapes(text, yaml, alpn, sni);
        }
        for (text, alpn, sni) in [
            ("{}", "omitted", "omitted"),
            (r#"{"alpn": null, "sni": null}"#, "null", "null"),
            (r#"{"alpn": []}"#, "empty", "omitted"),
            (r#"{"alpn": "h2", "sni": "example.com"}"#, "one", "one"),
            (r#"{"alpn": ["h2", "http/1.1"]}"#, "list", "omitted"),
        ] {
            assert_shapes(
                text,
                |text| serde_json::from_str(text).map_err(|error| error.to_string()),
                alpn,
                sni,
            );
        }
        assert!(matches!(
            json::<OneOrSome<String>>(json!("a")).unwrap(),
            OneOrSome::One(_)
        ));
        assert_eq!(
            json::<OneOrSome<String>>(json!(["a", "b"]))
                .unwrap()
                .into_vec(),
            ["a", "b"]
        );
        for value in [json!([]), json!(null)] {
            assert!(json::<OneOrSome<String>>(value.clone()).is_err(), "{value}");
        }
    }
}
