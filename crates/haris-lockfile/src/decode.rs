//! Typed access to fields of a parsed JSON object, with strict type checks.
//!
//! Missing fields and `null` read as the zero value; a value of the wrong type is an error.

use crate::Error;
use crate::json::{Node, Value};

/// A string field. Missing or `null` is the empty string.
pub(crate) fn str_field(obj: &Node, key: &str) -> Result<String, Error> {
    match obj.get(key).map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => Ok(String::new()),
        Some((_, Value::String(s))) => Ok(s.clone()),
        Some((n, _)) => Err(Error::format(n, format!("\"{key}\" must be a string"))),
    }
}

/// A boolean field. Missing or `null` is `false`.
pub(crate) fn bool_field(obj: &Node, key: &str) -> Result<bool, Error> {
    match obj.get(key).map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => Ok(false),
        Some((_, Value::Bool(b))) => Ok(*b),
        Some((n, _)) => Err(Error::format(n, format!("\"{key}\" must be a boolean"))),
    }
}

/// An integer field. Missing or `null` is 0. Fractions and exponents are rejected.
pub(crate) fn int_field(obj: &Node, key: &str) -> Result<i64, Error> {
    match obj.get(key).map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => Ok(0),
        Some((n, Value::Number(s))) => s
            .parse()
            .map_err(|_| Error::format(n, format!("\"{key}\" must be an integer"))),
        Some((n, _)) => Err(Error::format(n, format!("\"{key}\" must be an integer"))),
    }
}

/// An object field. Missing or `null` is `None`.
pub(crate) fn object_field<'a>(
    obj: &'a Node,
    key: &str,
) -> Result<Option<&'a [(String, Node)]>, Error> {
    match obj.get(key).map(|n| (n, &n.value)) {
        None | Some((_, Value::Null)) => Ok(None),
        Some((_, Value::Object(members))) => Ok(Some(members)),
        Some((n, _)) => Err(Error::format(n, format!("\"{key}\" must be an object"))),
    }
}

/// An object whose values are strings (`null` values read as ""). Missing or `null` is `None`.
pub(crate) fn string_map(obj: &Node, key: &str) -> Result<Option<Vec<(String, String)>>, Error> {
    let Some(members) = object_field(obj, key)? else {
        return Ok(None);
    };
    members
        .iter()
        .map(|(k, v)| match &v.value {
            Value::String(s) => Ok((k.clone(), s.clone())),
            Value::Null => Ok((k.clone(), String::new())),
            _ => Err(Error::format(
                v,
                format!("values of \"{key}\" must be strings"),
            )),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Requires `node` to be an object (or `null`, read as an empty object).
pub(crate) fn expect_object(node: &Node, what: &str) -> Result<(), Error> {
    match node.value {
        Value::Object(_) | Value::Null => Ok(()),
        _ => Err(Error::format(node, format!("{what} must be an object"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    #[test]
    fn zero_values_for_missing_and_null() {
        let n = parse(br#"{"s":null,"b":null,"i":null,"o":null}"#).unwrap();
        assert_eq!(str_field(&n, "s").unwrap(), "");
        assert_eq!(str_field(&n, "missing").unwrap(), "");
        assert!(!bool_field(&n, "b").unwrap());
        assert_eq!(int_field(&n, "i").unwrap(), 0);
        assert!(object_field(&n, "o").unwrap().is_none());
        assert!(string_map(&n, "o").unwrap().is_none());
    }

    #[test]
    fn wrong_types_are_errors() {
        let n = parse(br#"{"s":1,"b":"true","i":2.0,"j":"3","o":[],"m":{"a":1}}"#).unwrap();
        assert!(str_field(&n, "s").is_err());
        assert!(bool_field(&n, "b").is_err());
        assert!(int_field(&n, "i").is_err());
        assert!(int_field(&n, "j").is_err());
        assert!(object_field(&n, "o").is_err());
        assert!(string_map(&n, "m").is_err());
    }

    #[test]
    fn string_map_keeps_order_and_null_values() {
        let n = parse(br#"{"m":{"b":"2","a":null}}"#).unwrap();
        assert_eq!(
            string_map(&n, "m").unwrap().unwrap(),
            vec![
                ("b".to_string(), "2".to_string()),
                ("a".to_string(), String::new())
            ]
        );
    }
}
