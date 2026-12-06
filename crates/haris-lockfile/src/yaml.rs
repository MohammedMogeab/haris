//! Typed access to YAML values, with Go yaml.v3 decoding rules: scalars decode into
//! strings, `null` and missing values read as zero values, other mismatches are errors.

use std::collections::BTreeMap;

use yaml_rust2::{Yaml, YamlLoader};

use crate::Error;

/// Parses all documents of a YAML file.
pub(crate) fn load(input: &[u8], what: &str) -> Result<Vec<Yaml>, Error> {
    let text =
        std::str::from_utf8(input).map_err(|_| yaml_err(format!("{what} is not valid UTF-8")))?;
    YamlLoader::load_from_str(text).map_err(|e| Error::Format {
        line: e.marker().line(),
        message: e.to_string(),
    })
}

pub(crate) fn yaml_err(message: impl Into<String>) -> Error {
    Error::Format {
        line: 0,
        message: message.into(),
    }
}

pub(crate) type StrMap = BTreeMap<String, String>;

/// A scalar as text. `null` and a missing value read as "".
pub(crate) fn scalar(y: &Yaml, what: &str) -> Result<String, Error> {
    match y {
        Yaml::String(s) | Yaml::Real(s) => Ok(s.clone()),
        Yaml::Integer(i) => Ok(i.to_string()),
        Yaml::Boolean(b) => Ok(b.to_string()),
        Yaml::Null | Yaml::BadValue => Ok(String::new()),
        _ => Err(yaml_err(format!("{what} must be a scalar"))),
    }
}

pub(crate) fn field<'a>(y: &'a Yaml, key: &str) -> &'a Yaml {
    &y[key]
}

/// A mapping as (key, value) pairs. `null` or missing reads as `None`.
pub(crate) fn mapping<'a>(
    y: &'a Yaml,
    what: &str,
) -> Result<Option<Vec<(String, &'a Yaml)>>, Error> {
    match y {
        Yaml::Null | Yaml::BadValue => Ok(None),
        Yaml::Hash(h) => h
            .iter()
            .map(|(k, v)| Ok((scalar(k, what)?, v)))
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        _ => Err(yaml_err(format!("{what} must be a mapping"))),
    }
}

pub(crate) fn str_map(y: &Yaml, what: &str) -> Result<StrMap, Error> {
    mapping(y, what)?
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| Ok((k, scalar(v, what)?)))
        .collect()
}

pub(crate) fn bool_value(y: &Yaml, what: &str) -> Result<bool, Error> {
    match y {
        Yaml::Boolean(b) => Ok(*b),
        Yaml::Null | Yaml::BadValue => Ok(false),
        _ => Err(yaml_err(format!("{what} must be a boolean"))),
    }
}
