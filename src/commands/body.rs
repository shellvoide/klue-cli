//! Request bodies from flags: `--body FILE` and `--set key=value`.
//!
//! A value is sent as JSON when it parses as JSON (`3`, `true`, `null`,
//! `["a","b"]`, `{"k":1}`, `"quoted"`), otherwise as text. `@path` sends the
//! text of a file, and `@-` the text from stdin.

use std::{
    fs,
    io::{self, Read},
};

use serde_json::{Map, Value};

use crate::error::{Error, Result};

/// A JSON object: `--body FILE` (when given) with each `--set` on top.
pub fn object(body: Option<&str>, sets: &[String]) -> Result<Map<String, Value>> {
    let mut object = match body {
        Some(path) => match serde_json::from_str::<Value>(&read_text(path)?) {
            Ok(Value::Object(map)) => map,
            Ok(_) => return Err(Error::Usage(format!("{path} must hold a JSON object."))),
            Err(err) => return Err(Error::Usage(format!("{path} is not valid JSON: {err}"))),
        },
        None => Map::new(),
    };
    for pair in sets {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| Error::Usage(format!("`{pair}` should be key=value.")))?;
        let key = key.trim();
        if key.is_empty() {
            return Err(Error::Usage(format!("`{pair}` has no key.")));
        }
        object.insert(key.to_owned(), value_of(value)?);
    }
    Ok(object)
}

/// One `--set` value.
pub fn value_of(raw: &str) -> Result<Value> {
    if let Some(path) = raw.strip_prefix('@') {
        return Ok(Value::String(read_text(path)?));
    }
    Ok(serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_owned())))
}

/// `key=value` pairs, such as query parameters.
pub fn pairs(raw: &[String]) -> Result<Vec<(&str, String)>> {
    raw.iter()
        .map(|pair| {
            pair.split_once('=')
                .map(|(key, value)| (key.trim(), value.to_owned()))
                .filter(|(key, _)| !key.is_empty())
                .ok_or_else(|| Error::Usage(format!("`{pair}` should be key=value.")))
        })
        .collect()
}

/// The text of a file, or of stdin for `-`.
pub fn read_text(path: &str) -> Result<String> {
    if path == "-" {
        let mut text = String::new();
        io::stdin()
            .read_to_string(&mut text)
            .map_err(|err| Error::io("stdin", err))?;
        Ok(text)
    } else {
        fs::read_to_string(path).map_err(|err| Error::io(path, err))
    }
}
