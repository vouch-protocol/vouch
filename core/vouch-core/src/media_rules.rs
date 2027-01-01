//! The media rules as one JSON entry, and the ones that read a whole file or
//! sound beside the request.
//!
//! Nothing here opens a file, a picture or a connection.

use serde_json::Value;

use crate::error::{CoreError, Result};
use crate::rule_request::{rule_name, unknown_rule, with_secrets};
use crate::{
    attribution, badge, covenant, manifest_store, media_identity, media_pixels, media_record,
    provenance, sonic,
};

const RULES: &[&str] = &[
    "recordSign",
    "recordFinish",
    "recordStep",
    "suggestClaim",
    "identityBind",
    "manifest",
    "chain",
    "selfCheck",
    "c2paStep",
    "covenant",
    "covenantCheck",
    "provenanceSign",
    "provenanceVerify",
    "contextRoot",
    "outputDigest",
    "replayCheck",
    "attributionObserve",
    "attributionRecord",
    "attributionFinalize",
    "attributionVerify",
    "attributionBlame",
    "badge",
];

/// Every rule of this area as one JSON request, with the rule's name in `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    let answer = match rule_name(request)? {
        "recordSign" => media_record::record_sign_json(request),
        "recordFinish" => media_record::record_finish_json(request),
        "recordStep" => media_record::record_step_json(request),
        "suggestClaim" => media_record::suggest_claim_json(request),
        "identityBind" => media_identity::identity_bind_json(request),
        "manifest" => media_identity::manifest_json(request),
        "chain" => media_record::chain_json(request),
        "selfCheck" => media_identity::self_check_json(request),
        "c2paStep" => media_identity::c2pa_step_json(request),
        "covenant" => covenant::covenant_json(request),
        "covenantCheck" => covenant::covenant_check_json(request),
        "provenanceSign" => provenance::provenance_sign_json(request),
        "provenanceVerify" => provenance::provenance_verify_json(request),
        "contextRoot" => provenance::context_root_json(request),
        "outputDigest" => provenance::output_digest_json(request),
        "replayCheck" => provenance::replay_check_json(request),
        "attributionObserve" => attribution::attribution_observe_json(request),
        "attributionRecord" => attribution::attribution_record_json(request),
        "attributionFinalize" => attribution::attribution_finalize_json(request),
        "attributionVerify" => attribution::attribution_verify_json(request),
        "attributionBlame" => attribution::attribution_blame_json(request),
        "badge" => badge::badge_json(request),
        _ => unknown_rule(RULES),
    }?;
    Ok(crate::record_proof::say_one_signature(request, answer))
}

/// [`rules_json`] on a request text that may hold a secret. The text and the
/// parsed request are wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}

const BYTE_RULES: &[&str] = &[
    "fileDigest",
    "pixelDigest",
    "manifestStore",
    "watermarkEmbed",
    "watermarkDetect",
];

/// The rules that work on raw bytes: a small JSON request, and the bytes beside
/// it. `watermarkEmbed` also gives bytes back, as many as it got.
pub fn bytes_json(request: &Value, data: &[u8]) -> Result<(Value, Option<Vec<u8>>)> {
    let answer = match rule_name(request)? {
        "fileDigest" => media_pixels::file_digest_bytes(request, data)?,
        "pixelDigest" => media_pixels::pixel_digest_bytes(request, data)?,
        "manifestStore" => manifest_store::manifest_store_bytes(request, data)?,
        "watermarkDetect" => sonic::watermark_detect_bytes(request, data)?,
        "watermarkEmbed" => {
            let (answer, marked) = sonic::watermark_embed_bytes(request, data)?;
            if marked.len() != data.len() {
                return Err(CoreError::Json(
                    "the marked sound has another length than the sound".into(),
                ));
            }
            return Ok((answer, Some(marked)));
        }
        _ => return unknown_rule(BYTE_RULES),
    };
    Ok((answer, None))
}

/// [`bytes_json`] on the request's text.
pub fn bytes_json_text(request: &str, data: &[u8]) -> Result<(Value, Option<Vec<u8>>)> {
    bytes_json(
        &crate::authority_state::parse_json_no_duplicates(request)?,
        data,
    )
}
