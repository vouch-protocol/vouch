//! A credential, a live pass and a session proof in the body of a web request.
//!
//! A header holds only so much: one call signed with two keys is larger than
//! nginx takes by default. So a request with a JSON body may carry all three
//! there, in one member at the top of the object:
//!
//! ```json
//! {"vouchProtocol": {"credential": {...}, "livePass": {...}, "sessionProof": {...}},
//!  "amount": 5}
//! ```
//!
//! The credential cannot cover its own text. It signs the SHA-256 of the
//! other members, in their one canonical form (RFC 8785). So two bodies with
//! one hash must hold the same values to every reader: a name given twice,
//! and a number that readers round differently, are refused.

use crate::prelude::*;

use serde_json::{json, Value};

use crate::error::{CoreError, Result};

/// The member of a JSON body that carries what a header would.
pub const BODY_MEMBER: &str = "vouchProtocol";

/// The names [`BODY_MEMBER`] may hold, and the header of each.
pub const BODY_PROOFS: &[(&str, &str)] = &[
    ("credential", "Vouch-Credential"),
    ("livePass", "Vouch-Live-Pass"),
    ("sessionProof", "Vouch-Session-Proof"),
];

/// Why a body with [`BODY_MEMBER`] is refused whose member is not the one object.
pub const DETAIL_BODY_MEMBER: &str =
    "vouchProtocol in the body holds credential, livePass and sessionProof, each a JSON object";

/// Why a body with [`BODY_MEMBER`] is refused that readers may read differently.
pub const DETAIL_BODY_TEXT: &str =
    "a body that carries vouchProtocol must be plain JSON, with each name once and each whole \
     number within 64 bits";

/// Why a request that brings proofs in its body and in a header is refused.
pub const DETAIL_TWO_PLACES: &str =
    "the request carries vouchProtocol in its body and a Vouch Protocol header too: send one of them";

/// Why a body is refused on a route that takes a credential from the body,
/// where the signature leaves the body out, and the body is not plain JSON.
pub const DETAIL_BODY_NOT_JSON: &str =
    "this route also takes a credential from the body, so the body must be plain JSON in UTF-8";

/// Why a request without a credential is refused on a route where the guard
/// does not look for one in the body.
pub const DETAIL_BODY_NOT_READ: &str =
    "the guard does not look for a credential in the body on this route";

/// What a request body says about its proofs.
#[derive(Debug, Clone, PartialEq)]
pub enum BodyProofs {
    /// The body is not a JSON object with [`BODY_MEMBER`] at its top.
    None,
    /// The proofs, each as an object (a session proof may be a list of
    /// two), and the canonical text of the other
    /// members: what the credential's resource hashes.
    Found {
        /// The members of [`BODY_MEMBER`].
        proofs: serde_json::Map<String, Value>,
        /// The body without them, as RFC 8785 writes it.
        rest: String,
    },
}

/// Read the proofs in a request's body. `Err` is the detail of the refusal.
pub fn read(body: &str) -> core::result::Result<BodyProofs, &'static str> {
    // Most bodies end here, unread. A name can be written with escapes.
    let plain = body.contains(BODY_MEMBER);
    if !plain && !body.contains("\\u") {
        return Ok(BodyProofs::None);
    }
    let strict = crate::authority_state::parse_json_no_duplicates(body);
    let Ok(mut value) = strict else {
        // Another reader may still find the member in it.
        return match crate::jcs::parse_deep(body) {
            Ok(loose) if loose.get(BODY_MEMBER).is_none() => Ok(BodyProofs::None),
            Ok(_) => Err(DETAIL_BODY_TEXT),
            // No JSON to this reader: a form, a file, or text that breaks off.
            Err(_) if plain && names_the_member(body) => Err(DETAIL_BODY_TEXT),
            Err(_) => Ok(BodyProofs::None),
        };
    };
    let Some(members) = value.as_object_mut() else {
        return Ok(BodyProofs::None);
    };
    let Some(found) = members.remove(BODY_MEMBER) else {
        return Ok(BodyProofs::None);
    };
    let Value::Object(proofs) = found else {
        return Err(DETAIL_BODY_MEMBER);
    };
    let known = |name: &str| BODY_PROOFS.iter().any(|(known, _)| *known == name);
    // A session proof with two signatures is a list of two proofs.
    let fits = |name: &str, v: &Value| match name {
        "sessionProof" => crate::session_proof::is_proof(v),
        _ => v.is_object(),
    };
    if !proofs.iter().all(|(name, v)| known(name) && fits(name, v)) {
        return Err(DETAIL_BODY_MEMBER);
    }
    if crate::audit_trail::first_wide_float(&value).is_some() {
        return Err(DETAIL_BODY_TEXT);
    }
    Ok(BodyProofs::Found {
        proofs,
        rest: crate::jcs::canonicalize_to_string(&value),
    })
}

/// [`read`] for a body that the credential in a header does not cover. The
/// handler may find the member where [`read`] finds none, so a body that is
/// not JSON is refused, and so is the member's name in other letter case.
pub fn read_whole(body: &str) -> core::result::Result<BodyProofs, &'static str> {
    if !body.is_empty() {
        let Ok(value) = crate::jcs::parse_deep(body) else {
            return Err(DETAIL_BODY_NOT_JSON);
        };
        let names = value.as_object().into_iter().flat_map(|o| o.keys());
        let ours = crate::call_text::folded(BODY_MEMBER);
        for name in names {
            if name != BODY_MEMBER && crate::call_text::folded(name) == ours {
                return Err(DETAIL_BODY_MEMBER);
            }
        }
    }
    read(body)
}

/// Whether text that is no JSON to this reader starts as an object and writes
/// `"vouchProtocol":` somewhere, as a more lenient reader may find it.
fn names_the_member(body: &str) -> bool {
    let object = body
        .trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n'])
        .starts_with('{');
    let quoted = "\"vouchProtocol\"";
    object
        && body.match_indices(quoted).any(|(at, _)| {
            body[at + quoted.len()..]
                .trim_start_matches([' ', '\t', '\r', '\n'])
                .starts_with(':')
        })
}

/// `{"fn": "bodyProofs", "body": text, "whole"?: bool}` to `{"proofs": {...},
/// "rest": text}`, `{"proofs": null}` for a body that carries none, or
/// `{"problem": detail}`: [`read`], or [`read_whole`] with `whole`.
pub(crate) fn body_proofs_json(request: &Value) -> Result<Value> {
    let members = crate::rule_request::object(request, &["fn", "body", "whole"])?;
    let body = members
        .get("body")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("\"body\" must be text".into()))?;
    let found = match members.get("whole") {
        None | Some(Value::Bool(false)) => read(body),
        Some(Value::Bool(true)) => read_whole(body),
        Some(_) => return Err(CoreError::Json("\"whole\" must be true or false".into())),
    };
    Ok(match found {
        Err(problem) => json!({ "problem": problem }),
        Ok(BodyProofs::None) => json!({ "proofs": null }),
        Ok(BodyProofs::Found { proofs, rest }) => json!({"proofs": proofs, "rest": rest}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(body: &str) -> (Value, String) {
        match read(body) {
            Ok(BodyProofs::Found { proofs, rest }) => (Value::Object(proofs), rest),
            other => panic!("{body}: {other:?}"),
        }
    }

    #[test]
    fn the_proofs_come_out_and_the_rest_has_one_form() {
        let (proofs, rest) =
            found(r#"{ "b": 1.50, "vouchProtocol": {"credential": {"a": 1}}, "a": "\u0041" }"#);
        assert_eq!(proofs, json!({"credential": {"a": 1}}));
        assert_eq!(rest, r#"{"a":"A","b":1.5}"#);
        // The name written with an escape is the same name.
        let (_, rest) = found(r#"{"vouch\u0050rotocol": {}, "n": 9007199254740993}"#);
        assert_eq!(rest, r#"{"n":9007199254740993}"#);
        // Further down it is a member like any other, and stays signed.
        let (_, rest) = found(r#"{"vouchProtocol": {}, "x": {"vouchProtocol": 1}}"#);
        assert_eq!(rest, r#"{"x":{"vouchProtocol":1}}"#);
    }

    #[test]
    fn a_body_without_the_member_is_left_alone() {
        for body in [
            "",
            "amount=5",
            r#"{"amount": 5}"#,
            r#"{"amount": 5, "amount": 6, "note": "vouchProtocol"}"#,
            r#"{"x": {"vouchProtocol": {}}}"#,
            r#"[{"vouchProtocol": {}}]"#,
            r#""vouchProtocol""#,
            r"{\rtf1 caf\u233?}",
            "--x\r\nvouchProtocol\r\n",
        ] {
            assert_eq!(read(body), Ok(BodyProofs::None), "{body}");
        }
    }

    #[test]
    fn a_body_that_readers_may_read_differently_is_refused() {
        for body in [
            r#"{"vouchProtocol": {}, "vouchProtocol": {}}"#,
            r#"{"vouchProtocol": {}, "vouch\u0050rotocol": {}}"#,
            r#"{"vouchProtocol": {}, "a": 1, "a": 2}"#,
            r#"{"vouchProtocol": {}, "x": [{"a": 1, "a": 2}]}"#,
            r#"{"vouchProtocol": {}, "a": 18446744073709551616}"#,
            r#"{"vouchProtocol": {}, "a": 1.2345678901234567e19}"#,
            r#"{"vouchProtocol": {}, "a": NaN}"#,
            r#"{"vouchProtocol": {}, "a": "\ud800"}"#,
            "\u{feff}{\"vouchProtocol\": {}}",
        ] {
            assert_eq!(read(body), Err(DETAIL_BODY_TEXT), "{body}");
        }
    }

    #[test]
    fn a_body_no_signature_covers_must_be_json() {
        for body in ["", "{}", "[1]", "5", r#"{"a": 1, "a": 2}"#] {
            assert_eq!(read_whole(body), Ok(BodyProofs::None), "{body}");
        }
        for body in ["a=1", " ", "{", "\u{feff}{}", "{'a': 1}", "{\"a\": 1} x"] {
            assert_eq!(read_whole(body), Err(DETAIL_BODY_NOT_JSON), "{body:?}");
        }
        for name in ["VouchProtocol", "vouchprotocol", "vouch\\u0070rotocol"] {
            let body = format!(r#"{{"{name}": {{"credential": {{}}}}}}"#);
            assert_eq!(read_whole(&body), Err(DETAIL_BODY_MEMBER), "{name}");
        }
        let held = r#"{"vouchProtocol": {"credential": {}}, "a": 1}"#;
        assert_eq!(read_whole(held), read(held));
    }

    #[test]
    fn the_member_holds_only_what_it_may() {
        for held in [
            "null",
            "[]",
            r#""x""#,
            r#"{"credential": "{}"}"#,
            r#"{"livePass": null}"#,
            r#"{"credential": {}, "more": {}}"#,
        ] {
            let body = format!(r#"{{"vouchProtocol": {held}}}"#);
            assert_eq!(read(&body), Err(DETAIL_BODY_MEMBER), "{body}");
        }
    }
}
