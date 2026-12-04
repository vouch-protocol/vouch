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

/// The text of the refusal for JSON nested past [`NO_STD_MAX_NESTING`].
pub const TOO_DEEP: &str = "json: nested more than 32 levels deep, the limit of the no_std build";

/// The refusal for JSON nested past [`NO_STD_MAX_NESTING`].
pub fn too_deep() -> CoreError {
    CoreError::Json(TOO_DEEP.into())
}

/// The JSON a public function takes, as the depth guard sees it.
#[cfg_attr(feature = "std", allow(dead_code))]
pub(crate) trait Nested {
    /// Whether it nests arrays or objects deeper than `limit` (a walk with
    /// its own stack, no recursion).
    fn nests_past(&self, limit: usize) -> bool;
}

impl Nested for Value {
    fn nests_past(&self, limit: usize) -> bool {
        crate::attenuation::json_nesting_exceeds(self, limit)
    }
}

impl Nested for serde_json::Map<String, Value> {
    fn nests_past(&self, limit: usize) -> bool {
        limit == 0 || self.values().any(|v| v.nests_past(limit - 1))
    }
}

impl<T: Nested> Nested for [T] {
    fn nests_past(&self, limit: usize) -> bool {
        self.iter().any(|v| v.nests_past(limit))
    }
}

impl<T: Nested> Nested for Vec<T> {
    fn nests_past(&self, limit: usize) -> bool {
        self.as_slice().nests_past(limit)
    }
}

impl<T: Nested> Nested for Option<T> {
    fn nests_past(&self, limit: usize) -> bool {
        self.as_ref().is_some_and(|v| v.nests_past(limit))
    }
}

impl<T: Nested + ?Sized> Nested for &T {
    fn nests_past(&self, limit: usize) -> bool {
        (**self).nests_past(limit)
    }
}

impl<T: Nested + ?Sized> Nested for &mut T {
    fn nests_past(&self, limit: usize) -> bool {
        (**self).nests_past(limit)
    }
}

/// The first statement of every public function that takes JSON values: in
/// a `no_std` build, return `$refusal` (that function's fail-closed answer)
/// when any of the values nests past [`NO_STD_MAX_NESTING`]. Serde_json's
/// clone, comparison, printing and drop all recurse, so this runs before any
/// of them. The `std` build compiles it away.
macro_rules! deep_guard {
    ($refusal:expr; $($value:expr),+ $(,)?) => {
        #[cfg(not(feature = "std"))]
        if false
            $(|| $crate::nesting::Nested::nests_past(
                &$value,
                $crate::nesting::NO_STD_MAX_NESTING,
            ))+
        {
            return $refusal;
        }
    };
}
pub(crate) use deep_guard;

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
pub fn check_value(value: &Value) -> Result<()> {
    #[cfg(not(feature = "std"))]
    if value.nests_past(NO_STD_MAX_NESTING) {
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

    /// Public functions that take JSON but only read one scalar out of it (or
    /// walk it with their own stack), so deep input costs them no stack.
    const UNGUARDED: &[&str] = &[
        "as_int",
        "clock_skew_from_json",
        "json_nesting_exceeds",
        "is_strict_int",
        "strict_int",
        "finite_number",
        "time_ns",
        "issuer_id",
        "issuer_did",
        "valid_cap",
        "parse_window",
        "parse_windows",
        "parse_zones",
        "is_canary_value",
        "wipe_secrets",
        "approx_size",
        "encoded_size",
        "canonicalize",
        "canonicalize_to_string",
        "parse",
        "check_value",
    ];

    fn word(params: &str, w: &str) -> bool {
        params.match_indices(w).any(|(i, _)| {
            let before = params[..i].chars().last();
            let after = params[i + w.len()..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    }

    /// Every public function that takes a JSON value starts with the depth
    /// guard, so the no_std build refuses deep input before serde_json's
    /// recursive clone, comparison, printing or drop can touch it.
    #[test]
    fn every_public_json_entry_point_is_guarded() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        let std_only = [
            "recovery.rs",
            "recovery_json.rs",
            "threshold.rs",
            "threshold_json.rs",
        ];
        let mut missing = Vec::new();
        let mut guarded = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let file = path.file_name().unwrap().to_str().unwrap().to_string();
            if !file.ends_with(".rs") || std_only.contains(&file.as_str()) {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let end = text.find("\n#[cfg(test)]\nmod ").unwrap_or(text.len());
            let text = &text[..end];
            for (at, _) in text.match_indices("\npub fn ") {
                let rest = &text[at + 8..];
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                let open = rest.find('(').unwrap();
                let mut depth = 0;
                let mut close = open;
                for (i, c) in rest[open..].char_indices() {
                    match c {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                close = open + i;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let params = &rest[open + 1..close];
                if !word(params, "Value") || UNGUARDED.contains(&name.as_str()) {
                    continue;
                }
                let body = &rest[close..];
                let first = &body[body.find('{').unwrap() + 1..];
                let first = &first[..first.len().min(400)];
                if first
                    .trim_start()
                    .starts_with("crate::nesting::deep_guard!")
                    || first.contains("crate::nesting::Nested::nests_past(")
                {
                    guarded += 1;
                } else {
                    missing.push(format!("{file}: {name}"));
                }
            }
        }
        assert!(missing.is_empty(), "no depth guard: {missing:#?}");
        assert!(guarded > 250, "only {guarded} guarded entry points found");
    }

    #[test]
    fn the_refusal_text_names_the_limit() {
        assert!(TOO_DEEP.contains(&format!(" {NO_STD_MAX_NESTING} levels")));
    }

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
