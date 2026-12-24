//! The digest of a file, and of the pixels of a picture the host has opened.
//!
//! The rules are those of the Python reference
//! (`vouch.profiles.media.native.compute_file_digest` and
//! `compute_image_hash`). The core opens no picture: the host decodes it and
//! hands over each frame's pixels and the settings that change how a viewer
//! draws them.
//!
//! The data beside a `pixelDigest` request is laid out like this: the colour
//! profile's bytes first (`display.iccProfileLength` of them, none for
//! version 2), then each frame's pixels in turn (`frames[i].length` bytes
//! each). Nothing may be left over.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

/// The digest version that covers a whole file, byte for byte. Records in
/// format 3.2 carry it.
pub(crate) const FILE_DIGEST_VERSION: u8 = 4;

const FILE_DOMAIN: &[u8] = b"vouch-protocol/media-file/v4\x00";
const PIXELS_V2: &[u8] = b"vouch-protocol/media-pixels/v2\x00";
const PIXELS_V3: &[u8] = b"vouch-protocol/media-pixels/v3\x00";

/// The most frames one picture may have.
const MAX_FRAMES: usize = 100_000;
/// The largest whole number a display setting may hold. Every number up to
/// it reads the same in every language.
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

fn refuse(text: &str) -> CoreError {
    CoreError::Json(text.to_string())
}

/// The labelled SHA-256 of a file's exact bytes, as lower-case hex.
pub(crate) fn file_digest(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(FILE_DOMAIN);
    h.update(data);
    hex::encode(h.finalize())
}

/// One frame of a picture, as the host decoded it.
pub(crate) struct Frame<'a> {
    /// The pixel layout, in the names the Python reference uses ("RGB",
    /// "RGBA", "L", "I;16" and so on). Palette pixels are expanded to RGBA
    /// first.
    pub mode: &'a str,
    pub width: u32,
    pub height: u32,
    pub pixels: &'a [u8],
}

/// The display settings of a picture, read by the host from its first frame.
/// Each is None when the picture does not carry it.
#[derive(Default)]
pub(crate) struct Display<'a> {
    /// The EXIF orientation: None when absent, -1 when it is not a whole
    /// number.
    pub orientation: Option<i64>,
    /// The bytes of the embedded colour profile.
    pub icc_profile: Option<&'a [u8]>,
    /// The PNG gamma, as the whole number the file stores.
    pub gamma: Option<i64>,
    /// The eight PNG chromaticity values, as the file stores them.
    pub chromaticity: Option<Vec<i64>>,
    /// The PNG sRGB rendering intent.
    pub srgb: Option<i64>,
    /// The transparent colour, or the palette's alpha values as hex.
    pub transparency: Option<Value>,
}

/// The settings as the canonical JSON that the version 3 digest covers.
fn display_bytes(display: &Display<'_>) -> Vec<u8> {
    let number = |n: Option<i64>| n.map_or(Value::Null, Value::from);
    let mut settings = Map::new();
    settings.insert(
        "orientation".into(),
        Value::from(display.orientation.unwrap_or(1)),
    );
    // An empty profile counts as none, as in the reference.
    settings.insert(
        "icc_profile".into(),
        match display.icc_profile {
            Some(icc) if !icc.is_empty() => Value::String(hex::encode(Sha256::digest(icc))),
            _ => Value::Null,
        },
    );
    settings.insert("gamma".into(), number(display.gamma));
    settings.insert(
        "chromaticity".into(),
        display.chromaticity.as_ref().map_or(Value::Null, |values| {
            Value::Array(values.iter().copied().map(Value::from).collect())
        }),
    );
    settings.insert("srgb".into(), number(display.srgb));
    settings.insert(
        "transparency".into(),
        display.transparency.clone().unwrap_or(Value::Null),
    );
    crate::jcs::canonicalize(&Value::Object(settings))
}

/// The digest of what a picture shows: version 2 covers the frames only,
/// version 3 the frames and the display settings.
pub(crate) fn pixel_digest(
    version: u8,
    display: Option<&Display<'_>>,
    frames: &[Frame<'_>],
) -> Result<String> {
    let domain = match (version, display) {
        (2, None) => PIXELS_V2,
        (3, Some(_)) => PIXELS_V3,
        (2, Some(_)) => {
            return Err(refuse(
                "a version 2 pixel digest takes no display settings",
            ))
        }
        (3, None) => {
            return Err(refuse(
                "a version 3 pixel digest needs the display settings",
            ))
        }
        _ => return Err(refuse("the pixel digest version must be 2 or 3")),
    };
    if frames.is_empty() || frames.len() > MAX_FRAMES {
        return Err(refuse("a picture has from 1 to 100000 frames"));
    }
    for frame in frames {
        check_frame(frame)?;
    }
    let mut h = Sha256::new();
    h.update(domain);
    if let Some(display) = display {
        let settings = display_bytes(display);
        h.update((settings.len() as u64).to_be_bytes());
        h.update(&settings);
    }
    h.update((frames.len() as u32).to_be_bytes());
    for frame in frames {
        let mode = frame.mode.as_bytes();
        h.update((mode.len() as u32).to_be_bytes());
        h.update(mode);
        h.update(frame.width.to_be_bytes());
        h.update(frame.height.to_be_bytes());
        h.update((frame.pixels.len() as u64).to_be_bytes());
        h.update(frame.pixels);
    }
    Ok(hex::encode(h.finalize()))
}

/// The bytes one row of pixels takes in a layout this module knows, or None
/// for a layout it does not know.
fn row_bytes(mode: &str, width: u32) -> Option<u128> {
    let width = u128::from(width);
    let per_pixel = match mode {
        "1" => return Some(width.div_ceil(8)),
        "L" => 1,
        "LA" | "La" | "I;16" | "I;16B" | "I;16L" | "I;16N" => 2,
        "RGB" | "YCbCr" | "LAB" | "HSV" => 3,
        "RGBA" | "RGBa" | "RGBX" | "CMYK" | "I" | "F" => 4,
        _ => return None,
    };
    Some(width * per_pixel)
}

fn check_frame(frame: &Frame<'_>) -> Result<()> {
    let mode = frame.mode;
    if mode.is_empty() || mode.len() > 32 || !mode.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return Err(refuse(
            "a frame's mode is a short name such as RGB, RGBA or L",
        ));
    }
    if mode == "P" || mode == "PA" {
        return Err(refuse(
            "palette pixels (mode P or PA) must be expanded to RGBA first",
        ));
    }
    if let Some(row) = row_bytes(mode, frame.width) {
        if row * u128::from(frame.height) != frame.pixels.len() as u128 {
            return Err(refuse(
                "a frame's length does not fit its mode, width and height",
            ));
        }
    }
    Ok(())
}

/// `{"fn": "fileDigest"}`, with the file's bytes beside it, to
/// `{"digest", "version": 4}`.
pub(crate) fn file_digest_bytes(request: &Value, data: &[u8]) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    crate::rule_request::object(request, &["fn"])?;
    Ok(serde_json::json!({
        "digest": file_digest(data),
        "version": FILE_DIGEST_VERSION,
    }))
}

fn whole(value: &Value, what: &str, min: i64, max: i64) -> Result<i64> {
    value
        .as_i64()
        .filter(|n| (min..=max).contains(n))
        .ok_or_else(|| {
            CoreError::Json(format!(
                "{what} must be a whole number from {min} to {max}"
            ))
        })
}

fn optional_whole(map: &Map<String, Value>, name: &str, min: i64) -> Result<Option<i64>> {
    match map.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => whole(value, name, min, MAX_SAFE_INTEGER).map(Some),
    }
}

fn is_lower_hex(text: &str) -> bool {
    text.len() % 2 == 0
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The display settings of a request, and how many bytes of colour profile
/// come first in the data.
fn read_display(value: &Value) -> Result<(Display<'static>, usize)> {
    const NAMES: &[&str] = &[
        "orientation",
        "iccProfileLength",
        "gamma",
        "chromaticity",
        "srgb",
        "transparency",
    ];
    let map = value
        .as_object()
        .ok_or_else(|| refuse("\"display\" must be an object"))?;
    if map.keys().any(|k| !NAMES.contains(&k.as_str())) {
        return Err(CoreError::Json(format!(
            "\"display\" holds a member it does not know. It takes: {}",
            NAMES.join(", ")
        )));
    }
    let orientation = match map.get("orientation") {
        None | Some(Value::Null) => None,
        Some(value) => Some(whole(
            value,
            "orientation",
            -MAX_SAFE_INTEGER,
            MAX_SAFE_INTEGER,
        )?),
    };
    let icc_length = optional_whole(map, "iccProfileLength", 0)?.unwrap_or(0);
    let chromaticity = match map.get("chromaticity") {
        None | Some(Value::Null) => None,
        Some(Value::Array(values)) if values.len() == 8 => Some(
            values
                .iter()
                .map(|v| whole(v, "a chromaticity value", 0, MAX_SAFE_INTEGER))
                .collect::<Result<Vec<i64>>>()?,
        ),
        Some(_) => {
            return Err(refuse(
                "\"chromaticity\" is a list of eight whole numbers",
            ))
        }
    };
    let transparency = match map.get("transparency") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if is_lower_hex(text) => Some(Value::String(text.clone())),
        Some(Value::Array(values)) if values.len() <= 4096 => Some(Value::Array(
            values
                .iter()
                .map(|v| whole(v, "a transparency value", 0, MAX_SAFE_INTEGER).map(Value::from))
                .collect::<Result<Vec<Value>>>()?,
        )),
        Some(value) if value.is_i64() || value.is_u64() => Some(Value::from(whole(
            value,
            "transparency",
            0,
            MAX_SAFE_INTEGER,
        )?)),
        Some(_) => {
            return Err(refuse(
                "\"transparency\" is a whole number, a list of them, or the palette's alpha \
                 bytes in lower-case hex",
            ))
        }
    };
    Ok((
        Display {
            orientation,
            icc_profile: None,
            gamma: optional_whole(map, "gamma", 0)?,
            chromaticity,
            srgb: optional_whole(map, "srgb", 0)?,
            transparency,
        },
        usize::try_from(icc_length).unwrap_or(usize::MAX),
    ))
}

/// `{"fn": "pixelDigest", "version": 2 | 3, "frames": [{"mode", "width",
/// "height", "length"}], "display"?: {...}}`, with the bytes beside it, to
/// `{"digest", "version"}`.
///
/// `display` is for version 3 only, and needed there. It holds what the
/// picture's first frame carries, each null or left out when it carries
/// none: `orientation` (the EXIF orientation, -1 when it is not a whole
/// number), `iccProfileLength` (the colour profile's bytes come first in the
/// data), `gamma` and `chromaticity` (the PNG values as the file stores
/// them), `srgb` (the PNG rendering intent) and `transparency` (a whole
/// number, a list of them, or the palette's alpha bytes in lower-case hex).
pub(crate) fn pixel_digest_bytes(request: &Value, data: &[u8]) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = crate::rule_request::object(request, &["fn", "version", "frames", "display"])?;
    let version = map
        .get("version")
        .and_then(Value::as_u64)
        .filter(|v| *v == 2 || *v == 3)
        .ok_or_else(|| refuse("\"version\" must be 2 or 3"))? as u8;
    let (display, mut offset) = match map.get("display") {
        None | Some(Value::Null) => (None, 0),
        Some(value) => {
            let (display, icc_length) = read_display(value)?;
            (Some(display), icc_length)
        }
    };
    if offset > data.len() {
        return Err(refuse("the colour profile is longer than the data"));
    }
    let display = display.map(|d| Display {
        icc_profile: Some(&data[..offset]),
        ..d
    });
    let listed = map
        .get("frames")
        .and_then(Value::as_array)
        .ok_or_else(|| refuse("\"frames\" must be a list"))?;
    if listed.is_empty() || listed.len() > MAX_FRAMES {
        return Err(refuse("a picture has from 1 to 100000 frames"));
    }
    let mut frames = Vec::with_capacity(listed.len());
    for item in listed {
        let frame = crate::rule_request::object(item, &["mode", "width", "height", "length"])?;
        let mode = frame
            .get("mode")
            .and_then(Value::as_str)
            .ok_or_else(|| refuse("a frame's \"mode\" must be a string"))?;
        let side = |name: &str| {
            whole(
                frame.get(name).unwrap_or(&Value::Null),
                name,
                0,
                i64::from(u32::MAX),
            )
            .map(|n| n as u32)
        };
        let (width, height) = (side("width")?, side("height")?);
        let length = frame
            .get("length")
            .and_then(Value::as_u64)
            .ok_or_else(|| refuse("a frame's \"length\" must be a whole number"))?;
        let end = usize::try_from(length)
            .ok()
            .and_then(|n| offset.checked_add(n))
            .filter(|end| *end <= data.len())
            .ok_or_else(|| refuse("the frames are longer than the data"))?;
        frames.push(Frame {
            mode,
            width,
            height,
            pixels: &data[offset..end],
        });
        offset = end;
    }
    if offset != data.len() {
        return Err(refuse(
            "the data is longer than the colour profile and the frames",
        ));
    }
    let digest = pixel_digest(version, display.as_ref(), &frames)?;
    Ok(serde_json::json!({"digest": digest, "version": version}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn file_digest_is_labelled() {
        let mut h = Sha256::new();
        h.update(b"vouch-protocol/media-file/v4\x00abc");
        assert_eq!(file_digest(b"abc"), hex::encode(h.finalize()));
        assert_ne!(file_digest(b"abc"), file_digest(b"abd"));
    }

    #[test]
    fn version_and_display_must_agree() {
        let px = [0u8; 3];
        let frame = [Frame {
            mode: "RGB",
            width: 1,
            height: 1,
            pixels: &px,
        }];
        assert!(pixel_digest(2, Some(&Display::default()), &frame).is_err());
        assert!(pixel_digest(3, None, &frame).is_err());
        assert!(pixel_digest(4, None, &frame).is_err());
        assert!(pixel_digest(2, None, &[]).is_err());
        assert!(pixel_digest(2, None, &frame).is_ok());
        assert_ne!(
            pixel_digest(2, None, &frame).unwrap(),
            pixel_digest(3, Some(&Display::default()), &frame).unwrap()
        );
    }

    #[test]
    fn frames_must_fit_their_mode() {
        let px = [0u8; 5];
        let frame = |mode, width, height, pixels| Frame {
            mode,
            width,
            height,
            pixels,
        };
        assert!(pixel_digest(2, None, &[frame("RGB", 1, 2, &px)]).is_err());
        assert!(pixel_digest(2, None, &[frame("P", 5, 1, &px)]).is_err());
        assert!(pixel_digest(2, None, &[frame("PA", 1, 1, &px[..2])]).is_err());
        assert!(pixel_digest(2, None, &[frame("1", 9, 1, &px[..2])]).is_ok());
        assert!(pixel_digest(2, None, &[frame("1", 9, 1, &px[..1])]).is_err());
        assert!(pixel_digest(2, None, &[frame("BGR;15", 7, 7, &px)]).is_ok());
        assert!(pixel_digest(2, None, &[frame("R G B", 1, 1, &px[..3])]).is_err());
        assert!(pixel_digest(2, None, &[frame("", 1, 1, &px[..3])]).is_err());
    }

    #[test]
    fn the_data_must_be_used_exactly() {
        let frames = json!([{"mode": "L", "width": 2, "height": 1, "length": 2}]);
        let ok = json!({"fn": "pixelDigest", "version": 2, "frames": frames});
        assert!(pixel_digest_bytes(&ok, &[1, 2]).is_ok());
        assert!(pixel_digest_bytes(&ok, &[1, 2, 3]).is_err());
        assert!(pixel_digest_bytes(&ok, &[1]).is_err());
        let with_icc = json!({"fn": "pixelDigest", "version": 3, "frames": frames,
            "display": {"iccProfileLength": 3}});
        assert!(pixel_digest_bytes(&with_icc, &[9, 9, 9, 1, 2]).is_ok());
        assert!(pixel_digest_bytes(&with_icc, &[9, 1, 2]).is_err());
        let huge = json!({"fn": "pixelDigest", "version": 2,
            "frames": [{"mode": "L", "width": 1, "height": 1, "length": u64::MAX}]});
        assert!(pixel_digest_bytes(&huge, &[1]).is_err());
        let extra = json!({"fn": "pixelDigest", "version": 2, "frames": frames, "x": 1});
        assert!(pixel_digest_bytes(&extra, &[1, 2]).is_err());
        let v2_display = json!({"fn": "pixelDigest", "version": 2, "frames": frames,
            "display": {}});
        assert!(pixel_digest_bytes(&v2_display, &[1, 2]).is_err());
    }

    #[test]
    fn an_empty_profile_is_no_profile() {
        let frames = json!([{"mode": "L", "width": 1, "height": 1, "length": 1}]);
        let none = json!({"fn": "pixelDigest", "version": 3, "frames": frames, "display": {}});
        let empty = json!({"fn": "pixelDigest", "version": 3, "frames": frames,
            "display": {"iccProfileLength": 0, "orientation": 1}});
        assert_eq!(
            pixel_digest_bytes(&none, &[7]).unwrap(),
            pixel_digest_bytes(&empty, &[7]).unwrap()
        );
        let turned = json!({"fn": "pixelDigest", "version": 3, "frames": frames,
            "display": {"orientation": 6}});
        assert_ne!(
            pixel_digest_bytes(&none, &[7]).unwrap(),
            pixel_digest_bytes(&turned, &[7]).unwrap()
        );
    }

    #[test]
    fn display_settings_are_checked() {
        let frames = json!([{"mode": "L", "width": 1, "height": 1, "length": 1}]);
        for display in [
            json!({"gamma": -1}),
            json!({"gamma": 1.5}),
            json!({"chromaticity": [1, 2, 3]}),
            json!({"transparency": "ABCD"}),
            json!({"transparency": "abc"}),
            json!({"transparency": true}),
            json!({"transparency": [1, -2]}),
            json!({"srgb": "0"}),
            json!({"orientation": 9007199254740992u64}),
            json!({"colour": 1}),
            json!([]),
        ] {
            let request = json!({"fn": "pixelDigest", "version": 3, "frames": frames,
                "display": display});
            assert!(pixel_digest_bytes(&request, &[7]).is_err(), "{display}");
        }
    }
}
