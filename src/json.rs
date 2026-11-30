//! Reading fields out of KLUE's JSON. Responses are the dashboard's own JSON,
//! so the CLI reads the few fields it shows and ignores the rest instead of
//! mapping every response onto a struct.
//!
//! Text in responses comes partly from the scanned targets (finding evidence,
//! agent logs, repository files), which an attacker may control, so text that
//! reaches a terminal goes through `clean` first: an escape sequence in it
//! could otherwise rewrite the screen or set the clipboard.

use std::borrow::Cow;

use serde_json::Value;

pub trait Json {
    /// A field as display text: strings as they are, numbers and booleans
    /// formatted, and "" for null or a missing field.
    fn text(&self, key: &str) -> String;
    /// A string field, when it is a non-empty string.
    fn str_of(&self, key: &str) -> Option<&str>;
    /// A whole number, also when KLUE sends it as a string or a float.
    fn num(&self, key: &str) -> Option<i64>;
    /// A boolean field; false when missing.
    fn flag(&self, key: &str) -> bool;
    /// An array field; empty when missing.
    fn list(&self, key: &str) -> &[Value];
}

impl Json for Value {
    fn text(&self, key: &str) -> String {
        self.get(key).map(scalar).unwrap_or_default()
    }

    fn str_of(&self, key: &str) -> Option<&str> {
        self.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    }

    fn num(&self, key: &str) -> Option<i64> {
        let value = self.get(key)?;
        value
            .as_i64()
            .or_else(|| value.as_f64().map(|f| f.round() as i64))
            .or_else(|| value.as_str()?.trim().parse().ok())
    }

    fn flag(&self, key: &str) -> bool {
        self.get(key).and_then(Value::as_bool).unwrap_or(false)
    }

    fn list(&self, key: &str) -> &[Value] {
        self.get(key)
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

/// Any JSON value as display text ("" for null).
pub fn scalar(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Text that is safe to print on a terminal: control characters (escape
/// sequences, carriage returns, C1 controls) removed; newlines and tabs kept.
pub fn clean(text: &str) -> Cow<'_, str> {
    if text.chars().any(is_unsafe) {
        Cow::Owned(text.chars().filter(|c| !is_unsafe(*c)).collect())
    } else {
        Cow::Borrowed(text)
    }
}

/// `clean` every string in a JSON value, object keys included.
pub fn clean_value(value: &mut Value) {
    match value {
        Value::String(text) => text.retain(|c| !is_unsafe(c)),
        Value::Array(items) => items.iter_mut().for_each(clean_value),
        Value::Object(map) => {
            for (mut key, mut item) in std::mem::take(map) {
                key.retain(|c| !is_unsafe(c));
                clean_value(&mut item);
                map.insert(key, item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn is_unsafe(c: char) -> bool {
    c.is_control() && c != '\n' && c != '\t'
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn clean_removes_terminal_controls_and_keeps_layout() {
        // OSC 52 (set clipboard), a carriage return and a C1 CSI.
        let hostile = "a\u{1b}]52;c;cHduZWQ=\u{7}b\r\nc\td\u{9b}2J";
        assert_eq!(clean(hostile), "a]52;c;cHduZWQ=b\nc\td2J");
        assert!(matches!(clean("plain\ttext\n"), Cow::Borrowed(_)));
    }

    #[test]
    fn clean_value_reaches_nested_strings_and_keys() {
        let mut value = json!({ "k\u{1b}": ["x\u{1b}[2J", { "b": "y\u{85}" }], "n": 1 });
        clean_value(&mut value);
        assert_eq!(value, json!({ "k": ["x[2J", { "b": "y" }], "n": 1 }));
    }
}
