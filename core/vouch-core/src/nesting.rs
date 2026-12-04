//! How deeply JSON may nest, checked before anything recursive touches it.
//!
//! Reading JSON (serde_json) and walking it are recursive, so the stack they
//! need grows with how deeply the text nests arrays and objects. On a laptop
//! the stack is large and has a guard page. On a microcontroller it is a few
//! kilobytes with nothing below it, and running off the end silently
//! overwrites other memory. So the `no_std` build refuses any JSON text that
//! nests deeper than [`NO_STD_MAX_NESTING`] levels, with a scan of the raw
//! bytes that uses no recursion, before the text is parsed. Protocol objects
//! nest about ten levels deep, so real credentials never come near it.
//!
//! The `std` build keeps its existing limits (serde_json's own 128 levels and
//! the per-input limits elsewhere in the core), so nothing changes there.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::Value;

use crate::error::{CoreError, Result};

/// The deepest JSON nesting the `no_std` build reads: `[[1]]` nests 2 levels.
pub const NO_STD_MAX_NESTING: usize = 32;

/// Whether JSON text nests objects and lists more than `limit` deep: one scan
/// of the raw bytes, before parsing. Every `[` or `{` outside a string adds a
/// level and every `]` or `}` takes one away (escapes inside strings are
/// honoured, and a string with no closing quote runs to the end), so the
/// answer does not depend on what else is wrong with the text.
pub(crate) fn text_too_deep(text: &[u8], limit: usize) -> bool {
    let mut depth: i64 = 0;
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'"' => {
                i += 1;
                while i < text.len() {
                    match text[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' if i + 1 < text.len() => i += 2,
                        b'\\' => break,
                        _ => i += 1,
                    }
                }
                continue;
            }
            b'[' | b'{' => {
                depth += 1;
                if depth > limit as i64 {
                    return true;
                }
            }
            b']' | b'}' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    false
}

/// The refusal for JSON nested past [`NO_STD_MAX_NESTING`].
pub fn too_deep() -> CoreError {
    CoreError::Json(format!(
        "json: nested more than {NO_STD_MAX_NESTING} levels deep, the limit of the no_std build"
    ))
}

/// Refuse JSON text that nests past [`NO_STD_MAX_NESTING`] in a `no_std`
/// build. The `std` build accepts it here and applies its own limits.
#[inline]
pub(crate) fn check_text(text: &[u8]) -> Result<()> {
    #[cfg(not(feature = "std"))]
    if text_too_deep(text, NO_STD_MAX_NESTING) {
        return Err(too_deep());
    }
    let _ = text;
    Ok(())
}

/// Refuse a JSON value that nests past [`NO_STD_MAX_NESTING`] in a `no_std`
/// build (a walk with its own stack, no recursion). For values the caller
/// built or parsed itself.
#[inline]
pub(crate) fn check_value(value: &Value) -> Result<()> {
    #[cfg(not(feature = "std"))]
    if crate::attenuation::json_nesting_exceeds(value, NO_STD_MAX_NESTING) {
        return Err(too_deep());
    }
    let _ = value;
    Ok(())
}

/// Parse JSON text into a [`Value`], refusing text nested past
/// [`NO_STD_MAX_NESTING`] in a `no_std` build before serde_json reads it.
/// Firmware should read every JSON input it hands to the core with this.
pub fn parse(text: &str) -> Result<Value> {
    check_text(text.as_bytes())?;
    serde_json::from_str(text).map_err(|e| CoreError::Json(format!("json: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scan_counts_brackets_outside_strings() {
        let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(!text_too_deep(nested(32).as_bytes(), 32));
        assert!(text_too_deep(nested(33).as_bytes(), 32));
        let quoted = format!("{{\"a\":\"{}\\\"{}\"}}", "[".repeat(100), "{".repeat(100));
        assert!(!text_too_deep(quoted.as_bytes(), 2));
    }

    #[test]
    #[cfg_attr(feature = "std", ignore = "checks the no_std build")]
    fn no_std_parse_refuses_past_the_cap() {
        let nested = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
        assert!(parse(&nested(NO_STD_MAX_NESTING)).is_ok());
        let e = parse(&nested(NO_STD_MAX_NESTING + 1)).unwrap_err();
        assert!(e.to_string().contains("no_std"), "{e}");
    }
}
