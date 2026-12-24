//! The short link of a signed file, and where to draw its code.
//!
//! The rules are those of the Python reference
//! (`vouch.profiles.media.badge.BadgeFactory.generate_verify_url` and
//! `calculate_position`, and `native.generate_verify_shortlink`). The core
//! draws nothing: the host puts the QR code of `url` on the picture at `x`
//! and `y`.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::media_pixels::lower_hex;
use crate::rule_request::object;

/// Where the short links lead by default.
pub(crate) const SHORTLINK_DOMAIN: &str = "https://vch.sh";
const POSITIONS: [&str; 5] = [
    "top-left",
    "top-right",
    "bottom-left",
    "bottom-right",
    "center-bottom",
];
/// The largest picture side, badge and padding this module works with.
const MAX_SIDE: i64 = 1_000_000;

fn refuse(text: &str) -> CoreError {
    CoreError::Json(text.to_string())
}

/// The short link for a signature: the first eight hex letters of its
/// SHA-256 after the domain.
pub(crate) fn verify_url(base: &str, signature: &str) -> String {
    let digest = lower_hex(&Sha256::digest(signature.as_bytes()));
    format!("{}/{}", base.trim_end_matches('/'), &digest[..8])
}

/// Where the top-left corner of a badge goes.
fn position(width: i64, height: i64, size: i64, place: &str, padding: i64) -> (i64, i64) {
    match place {
        "top-left" => (padding, padding),
        "top-right" => (width - size - padding, padding),
        "bottom-left" => (padding, height - size - padding),
        "center-bottom" => ((width - size).div_euclid(2), height - size - padding),
        _ => (width - size - padding, height - size - padding),
    }
}

fn whole(map: &serde_json::Map<String, Value>, name: &str, default: i64, min: i64) -> Result<i64> {
    match map.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => value
            .as_i64()
            .filter(|n| (min..=MAX_SIDE).contains(n))
            .ok_or_else(|| {
                CoreError::Json(format!(
                    "\"{name}\" must be a whole number from {min} to {MAX_SIDE}"
                ))
            }),
    }
}

/// A base for the link: `https://` or `http://` and a host, in printable
/// ASCII.
fn checked_base(base: &str) -> Result<&str> {
    let trimmed = base.trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    let printable = trimmed.bytes().all(|b| (0x21..0x7f).contains(&b));
    match rest {
        Some(host) if !host.is_empty() && printable && trimmed.len() <= 2048 => Ok(base),
        _ => Err(refuse(
            "\"baseUrl\" must start with https:// or http:// and name a host",
        )),
    }
}

/// `{"fn": "badge", "signature" | "record", "baseUrl"?, "image"?: {"width",
/// "height"}, "size"?, "padding"?, "position"?}` to `{"url", "x", "y",
/// "size", "position"}`.
///
/// `signature` is the record's `signature` value; or give the whole
/// `record` text. `baseUrl` is `https://vch.sh` unless given. `position` is
/// `top-left`, `top-right`, `bottom-left`, `bottom-right` (the default) or
/// `center-bottom`; `size` (64) and `padding` (16) are in pixels. Without
/// `image`, `x` and `y` are null. They may be below 0 on a picture smaller
/// than the badge.
pub(crate) fn badge_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = object(
        request,
        &[
            "fn",
            "signature",
            "record",
            "baseUrl",
            "image",
            "size",
            "padding",
            "position",
        ],
    )?;
    let signature = match (map.get("signature"), map.get("record")) {
        (Some(Value::String(s)), None) => s.clone(),
        (None, Some(Value::String(text))) => {
            crate::media_record::parse_record(text)
                .map_err(|why| CoreError::Json(format!("the record could not be read: {why}")))?
                .signature
        }
        _ => {
            return Err(refuse(
                "give one of \"signature\" and \"record\", as a string",
            ))
        }
    };
    let base = match map.get("baseUrl") {
        None | Some(Value::Null) => SHORTLINK_DOMAIN,
        Some(Value::String(s)) => checked_base(s)?,
        Some(_) => return Err(refuse("\"baseUrl\" must be a string")),
    };
    let size = whole(map, "size", 64, 1)?;
    let padding = whole(map, "padding", 16, 0)?;
    let place = match map.get("position") {
        None | Some(Value::Null) => "bottom-right",
        Some(Value::String(p)) if POSITIONS.contains(&p.as_str()) => p.as_str(),
        Some(_) => {
            return Err(refuse(
                "\"position\" must be top-left, top-right, bottom-left, bottom-right or \
                 center-bottom",
            ))
        }
    };
    let (x, y) = match map.get("image") {
        None | Some(Value::Null) => (Value::Null, Value::Null),
        Some(image) => {
            let image = object(image, &["width", "height"])?;
            let width = whole(image, "width", -1, 1)?;
            let height = whole(image, "height", -1, 1)?;
            if width < 0 || height < 0 {
                return Err(refuse("\"image\" needs its width and height"));
            }
            let (x, y) = position(width, height, size, place, padding);
            (Value::from(x), Value::from(y))
        }
    };
    Ok(json!({
        "url": verify_url(base, &signature),
        "x": x,
        "y": y,
        "size": size,
        "position": place,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_link_matches_the_reference() {
        // hashlib.sha256(b"test_signature").hexdigest()[:8]
        let expected = &lower_hex(&Sha256::digest(b"test_signature"))[..8];
        let answer = badge_json(&json!({"fn": "badge", "signature": "test_signature"})).unwrap();
        assert_eq!(answer["url"], format!("https://vch.sh/{expected}"));
        let answer = badge_json(&json!({"fn": "badge", "signature": "test_signature",
            "baseUrl": "https://example.com///"}))
        .unwrap();
        assert_eq!(answer["url"], format!("https://example.com/{expected}"));
    }

    #[test]
    fn positions_match_the_reference() {
        assert_eq!(position(800, 600, 64, "top-left", 16), (16, 16));
        assert_eq!(position(800, 600, 64, "top-right", 16), (720, 16));
        assert_eq!(position(800, 600, 64, "bottom-left", 16), (16, 520));
        assert_eq!(position(800, 600, 64, "bottom-right", 16), (720, 520));
        assert_eq!(position(800, 600, 64, "center-bottom", 16), (368, 520));
        // Python's // rounds down: (5 - 64) // 2 == -30.
        assert_eq!(position(5, 5, 64, "center-bottom", 0).0, -30);
    }

    #[test]
    fn bad_requests_are_refused() {
        for request in [
            json!({"fn": "badge"}),
            json!({"fn": "badge", "signature": "s", "record": "{}"}),
            json!({"fn": "badge", "signature": "s", "position": "middle"}),
            json!({"fn": "badge", "signature": "s", "baseUrl": "javascript:alert(1)"}),
            json!({"fn": "badge", "signature": "s", "baseUrl": "https://"}),
            json!({"fn": "badge", "signature": "s", "baseUrl": "https://a b"}),
            json!({"fn": "badge", "signature": "s", "size": 0}),
            json!({"fn": "badge", "signature": "s", "image": {"width": 10}}),
            json!({"fn": "badge", "signature": "s", "image": {"width": 10, "height": 1, "d": 1}}),
            json!({"fn": "badge", "record": "{}"}),
        ] {
            assert!(badge_json(&request).is_err(), "{request}");
        }
    }
}
